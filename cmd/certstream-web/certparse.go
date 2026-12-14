package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 fingerprints are still shown by convention
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/tls"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
)

// CertDetails is a parsed certificate, for display.
type CertDetails struct {
	PEM        string      `json:"pem"`
	Precert    bool        `json:"precert"`
	Warnings   []string    `json:"warnings,omitempty"`
	Sections   []Section   `json:"sections"`
	Extensions []Extension `json:"extensions"`
}

// Section is a titled list of fields.
type Section struct {
	Title  string  `json:"title"`
	Fields []Field `json:"fields"`
}

// Field is one value; Values holds a list, Mono asks for a fixed-width font.
type Field struct {
	Name   string   `json:"name"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
	Mono   bool     `json:"mono,omitempty"`
}

type Extension struct {
	OID      string  `json:"oid"`
	Name     string  `json:"name"`
	Critical bool    `json:"critical"`
	Fields   []Field `json:"fields"`
}

var oidNames = map[string]string{
	"2.5.29.14":               "Subject Key Identifier",
	"2.5.29.15":               "Key Usage",
	"2.5.29.17":               "Subject Alternative Name",
	"2.5.29.18":               "Issuer Alternative Name",
	"2.5.29.19":               "Basic Constraints",
	"2.5.29.30":               "Name Constraints",
	"2.5.29.31":               "CRL Distribution Points",
	"2.5.29.32":               "Certificate Policies",
	"2.5.29.35":               "Authority Key Identifier",
	"2.5.29.37":               "Extended Key Usage",
	"1.3.6.1.5.5.7.1.1":       "Authority Information Access",
	"1.3.6.1.5.5.7.1.24":      "TLS Feature",
	"1.3.6.1.4.1.11129.2.4.2": "Signed Certificate Timestamps",
	"1.3.6.1.4.1.11129.2.4.3": "CT Precertificate Poison",
	"1.3.6.1.4.1.311.21.7":    "Microsoft Certificate Template",
	"1.3.6.1.4.1.311.21.10":   "Microsoft Application Policies",
	"1.3.6.1.5.5.7.1.3":       "Qualified Certificate Statements",
}

var policyNames = map[string]string{
	"2.23.140.1.1":            "Extended Validation (CA/B Forum)",
	"2.23.140.1.2.1":          "Domain Validated (CA/B Forum)",
	"2.23.140.1.2.2":          "Organization Validated (CA/B Forum)",
	"2.23.140.1.2.3":          "Individual Validated (CA/B Forum)",
	"2.23.140.1.31":           "Onion EV (CA/B Forum)",
	"2.5.29.32.0":             "Any Policy",
	"1.3.6.1.4.1.44947.1.1.1": "ISRG Domain Validated",
}

var ekuNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                        "Any",
	x509.ExtKeyUsageServerAuth:                 "TLS Web Server Authentication",
	x509.ExtKeyUsageClientAuth:                 "TLS Web Client Authentication",
	x509.ExtKeyUsageCodeSigning:                "Code Signing",
	x509.ExtKeyUsageEmailProtection:            "Email Protection",
	x509.ExtKeyUsageTimeStamping:               "Time Stamping",
	x509.ExtKeyUsageOCSPSigning:                "OCSP Signing",
	x509.ExtKeyUsageCertificateTransparency:    "Certificate Transparency precertificate signing",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto: "Microsoft Server Gated Crypto",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:  "Netscape Server Gated Crypto",
}

var keyUsageNames = []string{
	"Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
	"Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only",
}

var dnNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L",
	"2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
	"2.5.4.15": "businessCategory", "2.5.4.17": "postalCode", "2.5.4.42": "GN", "2.5.4.97": "organizationIdentifier",
	"1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL", "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST",
	"1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC", "1.2.840.113549.1.9.1": "emailAddress",
	"0.9.2342.19200300.100.1.25": "DC",
}

// dnFields lists a distinguished name's attributes in order.
func dnFields(n pkix.Name) []string {
	var out []string

	for _, a := range n.Names {
		key := a.Type.String()
		if s, ok := dnNames[key]; ok {
			key = s
		}

		out = append(out, fmt.Sprintf("%s=%v", key, a.Value))
	}

	return out
}

func colonHex(b []byte) string {
	s := strings.ToUpper(hex.EncodeToString(b))

	var out strings.Builder

	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}

		out.WriteString(s[i : i+2])
	}

	return out.String()
}

func wrapHex(b []byte) string {
	s := colonHex(b)

	var out strings.Builder

	for i := 0; i < len(s); i += 60 {
		out.WriteString(s[i:min(i+60, len(s))])
		out.WriteByte('\n')
	}

	return strings.TrimRight(out.String(), "\n")
}

// parseCert describes everything in a certificate. It tolerates the
// irregular certificates CT logs contain: anything that cannot be decoded
// is shown raw, with a warning.
func parseCert(der []byte) (*CertDetails, error) {
	cert, err := x509.ParseCertificate(der)
	if cert == nil {
		return nil, fmt.Errorf("not a parsable certificate: %w", err)
	}

	d := &CertDetails{PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	if err != nil {
		d.Warnings = append(d.Warnings, err.Error())
	}

	s256 := sha256.Sum256(der)
	s1 := sha1.Sum(der) //nolint:gosec
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	days := cert.NotAfter.Sub(cert.NotBefore).Hours() / 24
	status := "valid now"

	switch now := time.Now(); {
	case now.Before(cert.NotBefore):
		status = "not yet valid"
	case now.After(cert.NotAfter):
		status = fmt.Sprintf("expired %s ago", ago(now.Sub(cert.NotAfter)))
	}

	serial := cert.SerialNumber
	if serial == nil {
		serial = new(big.Int)
	}

	d.Sections = []Section{
		{Title: "Certificate", Fields: []Field{
			{Name: "Version", Value: fmt.Sprint(cert.Version)},
			{Name: "Serial number", Value: colonHex(serial.Bytes()), Mono: true},
			{Name: "Serial (decimal)", Value: serial.String(), Mono: true},
			{Name: "Signature algorithm", Value: cert.SignatureAlgorithm.String()},
		}},
		{Title: "Issuer", Fields: []Field{{Name: "Distinguished name", Values: dnFields(cert.Issuer), Mono: true}}},
		{Title: "Validity", Fields: []Field{
			{Name: "Not before", Value: cert.NotBefore.UTC().Format("2006-01-02 15:04:05 MST")},
			{Name: "Not after", Value: cert.NotAfter.UTC().Format("2006-01-02 15:04:05 MST")},
			{Name: "Lifetime", Value: fmt.Sprintf("%.0f days (%s)", days, status)},
		}},
		{Title: "Subject", Fields: []Field{{Name: "Distinguished name", Values: dnFields(cert.Subject), Mono: true}}},
		{Title: "Public key", Fields: keyFields(cert, spki[:])},
		{Title: "Fingerprints", Fields: []Field{
			{Name: "SHA-256", Value: colonHex(s256[:]), Mono: true},
			{Name: "SHA-1", Value: colonHex(s1[:]), Mono: true},
		}},
		{Title: "Signature", Fields: []Field{
			{Name: "Algorithm", Value: cert.SignatureAlgorithm.String()},
			{Name: "Value", Value: wrapHex(cert.Signature), Mono: true},
		}},
	}

	for _, ext := range cert.Extensions {
		oid := ext.Id.String()
		if oid == "1.3.6.1.4.1.11129.2.4.3" {
			d.Precert = true
		}

		name := oidNames[oid]
		if name == "" {
			name = "Unknown extension"
		}

		d.Extensions = append(d.Extensions, Extension{OID: oid, Name: name, Critical: ext.Critical, Fields: extFields(cert, oid, ext.Value)})
	}

	return d, nil
}

func ago(d time.Duration) string {
	if days := int(d.Hours() / 24); days >= 1 {
		return fmt.Sprintf("%d days", days)
	}

	return fmt.Sprintf("%d hours", int(d.Hours()))
}

func keyFields(cert *x509.Certificate, spki []byte) []Field {
	f := []Field{{Name: "Algorithm", Value: cert.PublicKeyAlgorithm.String()}}

	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		f = append(f,
			Field{Name: "Size", Value: fmt.Sprintf("%d bits", k.N.BitLen())},
			Field{Name: "Exponent", Value: fmt.Sprint(k.E)},
			Field{Name: "Modulus", Value: wrapHex(k.N.Bytes()), Mono: true})
	case *ecdsa.PublicKey:
		f = append(f,
			Field{Name: "Curve", Value: k.Curve.Params().Name},
			Field{Name: "Size", Value: fmt.Sprintf("%d bits", k.Curve.Params().BitSize)})
	case ed25519.PublicKey:
		f = append(f, Field{Name: "Key", Value: colonHex(k), Mono: true})
	}

	return append(f,
		Field{Name: "SPKI SHA-256", Value: colonHex(spki), Mono: true},
		Field{Name: "SPKI pin (base64)", Value: base64.StdEncoding.EncodeToString(spki), Mono: true})
}

// extFields decodes the extensions worth reading; others are shown as hex.
func extFields(cert *x509.Certificate, oid string, raw []byte) []Field {
	switch oid {
	case "2.5.29.17":
		var f []Field
		if len(cert.DNSNames) > 0 {
			f = append(f, Field{Name: fmt.Sprintf("DNS names (%d)", len(cert.DNSNames)), Values: cert.DNSNames, Mono: true})
		}

		if len(cert.IPAddresses) > 0 {
			ips := make([]string, len(cert.IPAddresses))
			for i, ip := range cert.IPAddresses {
				ips[i] = ip.String()
			}

			f = append(f, Field{Name: "IP addresses", Values: ips, Mono: true})
		}

		if len(cert.EmailAddresses) > 0 {
			f = append(f, Field{Name: "Email addresses", Values: cert.EmailAddresses, Mono: true})
		}

		if len(cert.URIs) > 0 {
			uris := make([]string, len(cert.URIs))
			for i, u := range cert.URIs {
				uris[i] = u.String()
			}

			f = append(f, Field{Name: "URIs", Values: uris, Mono: true})
		}

		if len(f) > 0 {
			return f
		}
	case "2.5.29.15":
		var uses []string

		for i, n := range keyUsageNames {
			if cert.KeyUsage&(1<<i) != 0 {
				uses = append(uses, n)
			}
		}

		return []Field{{Name: "Usages", Values: uses}}
	case "2.5.29.37":
		var uses []string

		for _, u := range cert.ExtKeyUsage {
			if n, ok := ekuNames[u]; ok {
				uses = append(uses, n)
			} else {
				uses = append(uses, fmt.Sprint(u))
			}
		}

		for _, u := range cert.UnknownExtKeyUsage {
			uses = append(uses, u.String())
		}

		return []Field{{Name: "Usages", Values: uses}}
	case "2.5.29.19":
		f := []Field{{Name: "CA", Value: fmt.Sprint(cert.IsCA)}}
		if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
			f = append(f, Field{Name: "Path length", Value: fmt.Sprint(cert.MaxPathLen)})
		}

		return f
	case "2.5.29.14":
		return []Field{{Name: "Key ID", Value: colonHex(cert.SubjectKeyId), Mono: true}}
	case "2.5.29.35":
		return []Field{{Name: "Key ID", Value: colonHex(cert.AuthorityKeyId), Mono: true}}
	case "2.5.29.31":
		return []Field{{Name: "URLs", Values: cert.CRLDistributionPoints, Mono: true}}
	case "1.3.6.1.5.5.7.1.1":
		var f []Field
		if len(cert.OCSPServer) > 0 {
			f = append(f, Field{Name: "OCSP", Values: cert.OCSPServer, Mono: true})
		}

		if len(cert.IssuingCertificateURL) > 0 {
			f = append(f, Field{Name: "CA issuers", Values: cert.IssuingCertificateURL, Mono: true})
		}

		if len(f) > 0 {
			return f
		}
	case "2.5.29.32":
		var pols []string

		for _, p := range cert.PolicyIdentifiers {
			s := p.String()
			if n, ok := policyNames[s]; ok {
				s += " (" + n + ")"
			}

			pols = append(pols, s)
		}

		return []Field{{Name: "Policies", Values: pols, Mono: true}}
	case "2.5.29.30":
		var f []Field

		add := func(name string, v []string) {
			if len(v) > 0 {
				f = append(f, Field{Name: name, Values: v, Mono: true})
			}
		}

		add("Permitted DNS", cert.PermittedDNSDomains)
		add("Excluded DNS", cert.ExcludedDNSDomains)
		add("Permitted email", cert.PermittedEmailAddresses)
		add("Excluded email", cert.ExcludedEmailAddresses)
		add("Permitted URI", cert.PermittedURIDomains)
		add("Excluded URI", cert.ExcludedURIDomains)

		if len(f) > 0 {
			return f
		}
	case "1.3.6.1.4.1.11129.2.4.3":
		return []Field{{Name: "Meaning", Value: "This is a precertificate: it cannot be used, and was logged before the final certificate was issued."}}
	case "1.3.6.1.4.1.11129.2.4.2":
		if f := sctFields(cert); f != nil {
			return f
		}
	case "1.3.6.1.5.5.7.1.24":
		var features []int
		if _, err := asn1.Unmarshal(raw, &features); err == nil {
			names := make([]string, len(features))
			for i, v := range features {
				names[i] = fmt.Sprint(v)
				if v == 5 {
					names[i] = "status_request (OCSP Must-Staple)"
				}
			}

			return []Field{{Name: "Features", Values: names}}
		}
	}

	return []Field{{Name: "Value (hex)", Value: wrapHex(raw[:min(len(raw), 2048)]), Mono: true}}
}

// sctFields lists the embedded Signed Certificate Timestamps.
func sctFields(cert *x509.Certificate) []Field {
	if len(cert.SCTList.SCTList) == 0 {
		return nil
	}

	var lines []string

	for _, s := range cert.SCTList.SCTList {
		var sct ct.SignedCertificateTimestamp
		if _, err := tls.Unmarshal(s.Val, &sct); err != nil {
			lines = append(lines, "unreadable SCT: "+err.Error())
			continue
		}

		t := time.UnixMilli(int64(sct.Timestamp)).UTC()
		lines = append(lines, fmt.Sprintf("%s  log %s", t.Format("2006-01-02 15:04:05.000"), base64.StdEncoding.EncodeToString(sct.LogID.KeyID[:])))
	}

	return []Field{{Name: fmt.Sprintf("SCTs (%d): time and log ID", len(lines)), Values: lines, Mono: true}}
}
