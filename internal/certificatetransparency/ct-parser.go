package certificatetransparency

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"

	ct "github.com/google/certificate-transparency-go"
	ctasn1 "github.com/google/certificate-transparency-go/asn1"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
	psl "golang.org/x/net/publicsuffix"
)

// CAOwners stores the mapping of Authority Key Identifier to CA Owner name from CCADB.
var CAOwners = make(map[string]string)

// parseData converts a *ct.RawLogEntry struct into a certstream.Data struct by copying some values and calculating others.
func parseData(entry *ct.RawLogEntry, operatorName, logName, ctURL string) (models.Data, error) {
	certLink := fmt.Sprintf("%s/ct/v1/get-entries?start=%d&end=%d", ctURL, entry.Index, entry.Index)

	// Create main data structure
	data := models.Data{
		CertIndex: uint64(entry.Index),
		CertLink:  certLink,
		Seen:      float64(time.Now().UnixMilli()) / 1_000,
		Source: models.Source{
			Name:          logName,
			URL:           ctURL,
			Operator:      operatorName,
			NormalizedURL: normalizeCtlogURL(ctURL),
		},
		UpdateType: "X509LogEntry",
	}

	// Parse the certificate straight from the entry rather than via
	// RawLogEntry.ToLogEntry, which always uses ct-go's slower parser; see
	// parseLeafCertificate. A precertificate entry carries the bare
	// TBSCertificate the log stores, with the submitted precertificate in
	// entry.Cert.
	var cert *x509.Certificate
	var isPrecert bool
	var parseErr error

	te := entry.Leaf.TimestampedEntry
	if te == nil {
		return models.Data{}, errors.New("could not parse entry: no timestamped entry")
	}

	switch te.EntryType {
	case ct.X509LogEntryType:
		if te.X509Entry == nil {
			return models.Data{}, errors.New("could not parse entry: x509 entry without a certificate")
		}

		cert, parseErr = parseLeafCertificate(te.X509Entry.Data, false)
		if parseErr != nil {
			return models.Data{}, fmt.Errorf("failed to parse certificate: %w", parseErr)
		}

	case ct.PrecertLogEntryType:
		if te.PrecertEntry == nil {
			return models.Data{}, errors.New("could not parse entry: precert entry without a TBSCertificate")
		}

		cert, parseErr = parseLeafCertificate(te.PrecertEntry.TBSCertificate, true)
		if parseErr != nil {
			return models.Data{}, fmt.Errorf("failed to parse precertificate: %w", parseErr)
		}

		isPrecert = true
	default:
		return models.Data{}, fmt.Errorf("could not parse entry: unknown entry type %v", te.EntryType)
	}

	// The entry is identified - AsDER, Fingerprint, SHA1, SHA256 - by the DER
	// the log published: the certificate, or for a precertificate the
	// submitted precertificate in entry.Cert rather than the TBSCertificate
	// that was parsed. See leafCertWithIdentity.
	data.LeafCert = leafCertWithIdentity(*cert, entry.Cert.Data)

	if isPrecert {
		// Since we use the TBSCertificate to parse the LeafCert, the PoisonByte indicator cannot be set by our parser.
		// According to RFC 6962 Section 3.2 the `"tbs_certificate" is the DER-encoded TBSCertificate (see [RFC5280])
		// component of the Precertificate -- that is, without the signature and the poison extension.`
		// Since the PoisonByte Extension `is to ensure that the Precertificate cannot be validated by a standard
		// X.509v3 client`, we can safely set it for each precertificate.
		data.LeafCert.Extensions.CTLPoisonByte = true
	}

	data.Chain, parseErr = parseCertificateChain(entry.Chain)
	if parseErr != nil {
		log.Println("Could not parse certificate chain: ", parseErr)
		return models.Data{}, parseErr
	}

	return data, nil
}

// parseCertificateChain returns an entry's certificate chain as []LeafCert.
func parseCertificateChain(entries []ct.ASN1Cert) ([]models.LeafCert, error) {
	chain := make([]models.LeafCert, len(entries))

	for i, chainEntry := range entries {
		// Issuer certificates repeat across effectively every entry, and parsing
		// them is the single largest per-entry cost. See chaincache.go.
		if cached, ok := lookupChainCert(chainEntry.Data); ok {
			chain[i] = cached
			continue
		}

		// Through parseLeafCertificate for the faster parser and, as importantly,
		// its handling of non-fatal errors: a chain certificate ct-go accepted
		// only leniently used to fail the whole entry.
		myCert, parseErr := parseLeafCertificate(chainEntry.Data, false)
		if parseErr != nil {
			log.Println("Error parsing certificate: ", parseErr)
			return nil, parseErr
		}

		leafCert := leafCertFromX509cert(*myCert)
		storeChainCert(chainEntry.Data, leafCert)
		chain[i] = leafCert
	}

	return chain, nil
}

// leafCertFromX509cert converts a x509.Certificate to the custom LeafCert data
// structure, identified by its own DER. Used for chain certificates; log
// entries use leafCertWithIdentity.
func leafCertFromX509cert(cert x509.Certificate) models.LeafCert {
	return leafCertWithIdentity(cert, cert.Raw)
}

// leafCertWithIdentity converts a certificate to LeafCert, taking AsDER,
// Fingerprint, SHA1 and SHA256 from identity rather than from cert.Raw.
//
// They differ for a precertificate entry, which is parsed from the bare
// TBSCertificate the log stores but identified by the precertificate that was
// submitted. Entry paths used to call leafCertFromX509cert, which hashed and
// base64-encoded cert.Raw, and then overwrote all four fields from the right
// bytes: every entry was base64-encoded twice, and every precertificate also
// hashed with SHA-1 and SHA-256 twice. Passing the identity in does each once.
func leafCertWithIdentity(cert x509.Certificate, identity []byte) models.LeafCert {
	leafCert := models.LeafCert{
		AllDomains:         cert.DNSNames,
		Extensions:         models.Extensions{},
		NotAfter:           cert.NotAfter.Unix(),
		NotBefore:          cert.NotBefore.Unix(),
		SerialNumber:       formatSerialNumber(cert.SerialNumber),
		SignatureAlgorithm: parseSignatureAlgorithm(cert.SignatureAlgorithm),
		IsCA:               cert.IsCA,
	}

	// The zero value of DomainsEntry.Data is nil, but we want an empty array - especially for json marshalling later.
	if leafCert.AllDomains == nil {
		leafCert.AllDomains = []string{}
	}

	leafCert.Subject = buildSubject(cert.Subject)
	if *leafCert.Subject.CN != "" && !leafCert.IsCA {
		domainAlreadyAdded := false
		// TODO check if CN matches domain regex
		for _, domain := range leafCert.AllDomains {
			if domain == *leafCert.Subject.CN {
				domainAlreadyAdded = true
				break
			}
		}

		if !domainAlreadyAdded {
			leafCert.AllDomains = append(leafCert.AllDomains, *leafCert.Subject.CN)
		}
	}

	leafCert.Issuer = buildSubject(cert.Issuer)

	leafCert.AsDER = base64.StdEncoding.EncodeToString(identity)
	leafCert.Fingerprint = calculateSHA1(identity)
	leafCert.SHA1 = leafCert.Fingerprint
	leafCert.SHA256 = calculateSHA256(identity)

	// TODO fix Extensions - check x509util.go
	for _, extension := range cert.Extensions {
		switch {
		case extension.Id.Equal(x509.OIDExtensionAuthorityKeyId):
			leafCert.Extensions.AuthorityKeyIdentifier = formatKeyIDShort(cert.AuthorityKeyId)
		case extension.Id.Equal(x509.OIDExtensionKeyUsage):
			keyUsage := keyUsageToString(cert.KeyUsage)
			leafCert.Extensions.KeyUsage = &keyUsage
		case extension.Id.Equal(x509.OIDExtensionSubjectKeyId):
			leafCert.Extensions.SubjectKeyIdentifier = formatKeyID(cert.SubjectKeyId)
		case extension.Id.Equal(x509.OIDExtensionBasicConstraints):
			isCA := strings.ToUpper(fmt.Sprintf("CA:%t", cert.IsCA))
			leafCert.Extensions.BasicConstraints = &isCA
		case extension.Id.Equal(x509.OIDExtensionSubjectAltName):
			var buf bytes.Buffer
			for _, name := range cert.DNSNames {
				commaAppend(&buf, "DNS:"+name)
			}

			for _, email := range cert.EmailAddresses {
				commaAppend(&buf, "email:"+email)
			}

			for _, ip := range cert.IPAddresses {
				commaAppend(&buf, "IP Address:"+ip.String())
			}

			subjectAltName := buf.String()
			leafCert.Extensions.SubjectAltName = &subjectAltName
		case extension.Id.Equal(x509.OIDExtensionAuthorityInfoAccess):
			var buf bytes.Buffer
			for _, issuer := range cert.IssuingCertificateURL {
				commaAppend(&buf, "URI:"+issuer)
			}

			for _, ocsp := range cert.OCSPServer {
				commaAppend(&buf, "URI:"+ocsp)
			}

			result := buf.String()
			leafCert.Extensions.AuthorityInfoAccess = &result
		case extension.Id.Equal(x509.OIDExtensionCTPoison):
			leafCert.Extensions.CTLPoisonByte = true
		case extension.Id.Equal(x509.OIDExtensionCertificatePolicies):
			var result string
			for _, policy := range cert.PolicyIdentifiers {
				// The current way of joining the string leaves us with a trailing newline,
				// but that's how the original certstream server does it too.
				result += fmt.Sprintf("Policy: %s\n", policy)
			}
			leafCert.Extensions.CertificatePolicies = &result
		}
	}

	// Parse key type and size
	leafCert.KeyType = parseKeyType(cert.PublicKeyAlgorithm, cert.PublicKey, cert.RawSubjectPublicKeyInfo)

	leafCert.ValidationType = validationType(&cert, leafCert.Subject.O != nil && *leafCert.Subject.O != "")

	// Determine cert type and count wildcards
	wildcardCount := 0
	for _, domain := range leafCert.AllDomains {
		if strings.Contains(domain, "*") {
			wildcardCount++
		}
	}

	if wildcardCount > 0 {
		leafCert.CertType = "Wildcard"
	} else if len(leafCert.AllDomains) > 2 {
		leafCert.CertType = "Multi"
	} else {
		leafCert.CertType = "Single"
	}

	leafCert.CertTypeExt.SANCount = len(leafCert.AllDomains)
	leafCert.CertTypeExt.WildcardSANCount = wildcardCount
	leafCert.CertTypeExt.SingleSANCount = leafCert.CertTypeExt.SANCount - leafCert.CertTypeExt.WildcardSANCount

	// Extract registered domains using PSL
	regDomainSlice := []string{}
	for _, domain := range leafCert.AllDomains {
		// Check if it's an IP address
		isIP := net.ParseIP(domain)
		if isIP == nil {
			// Extract eTLD+1 using PSL
			regDomain, err := psl.EffectiveTLDPlusOne(domain)
			if err != nil {
				regDomainSlice = append(regDomainSlice, domain)
			} else {
				regDomainSlice = append(regDomainSlice, regDomain)
			}
		} else {
			regDomainSlice = append(regDomainSlice, domain)
		}
	}

	// De-duplicate registered domains
	seenRegDomain := map[string]bool{}
	var regDomainResult []string
	for v := range regDomainSlice {
		if !seenRegDomain[regDomainSlice[v]] {
			seenRegDomain[regDomainSlice[v]] = true
			regDomainResult = append(regDomainResult, regDomainSlice[v])
		}
	}
	leafCert.AllRegDomains = regDomainResult

	// CA Owner lookup (will be populated by CCADB data)
	if len(cert.AuthorityKeyId) > 0 {
		leafAKI := *formatKeyIDShort(cert.AuthorityKeyId)
		caOwnerCheck, ok := CAOwners[leafAKI]
		if ok {
			leafCert.CAOwner = caOwnerCheck
		} else {
			leafCert.CAOwner = "unknown"
		}
	} else {
		leafCert.CAOwner = "unknown"
	}

	return leafCert
}

// buildSubject generates a Subject struct from the given pkix.Name.
func buildSubject(certSubject pkix.Name) models.Subject {
	subject := models.Subject{
		C:  parseName(certSubject.Country),
		CN: &certSubject.CommonName,
		L:  parseName(certSubject.Locality),
		O:  parseName(certSubject.Organization),
		OU: parseName(certSubject.OrganizationalUnit),
		// ST is stateOrProvinceName (2.5.4.8). It used to be filled from the
		// street address (2.5.4.9), which remains available in Aggregated.
		ST: parseName(certSubject.Province),
	}

	// Convert to JSON format for aggregated field, omitting the 'names' array
	n := ParseNameJSON(certSubject)
	n.Names = nil
	aggregatedJSON, _ := json.Marshal(n)
	jsonSubject := string(aggregatedJSON)
	subject.Aggregated = &jsonSubject

	return subject
}

// formatKeyID renders a key identifier as "keyid:" followed by colon-separated
// lowercase hex, e.g. keyid:01:a2:ff. See colonHex for why it is built
// directly.
func formatKeyID(keyID []byte) *string {
	digest := "keyid:" + colonHex(keyID, hexLower)

	return &digest
}

// formatKeyIDShort renders a key identifier as plain lowercase hex, the form
// CA owners are looked up by. hex.EncodeToString is already lowercase.
func formatKeyIDShort(keyID []byte) *string {
	digest := hex.EncodeToString(keyID)

	return &digest
}

func formatSerialNumber(serialNumber *big.Int) string {
	sn := fmt.Sprintf("%x", serialNumber)
	if len(sn)%2 == 1 {
		sn = "0" + sn
	}

	return sn
}

func parseName(input []string) *string {
	if input == nil {
		return nil
	}

	var result string
	for _, s := range input {
		if len(result) > 0 {
			result += ","
		}

		result += s
	}

	return &result
}

// CA/Browser Forum reserved certificate policy OIDs, one per validation level
// (Baseline Requirements 7.1.6.1), and the EV jurisdiction-of-incorporation
// country attribute.
var (
	oidPolicyDV                = ctasn1.ObjectIdentifier{2, 23, 140, 1, 2, 1}
	oidPolicyEV                = ctasn1.ObjectIdentifier{2, 23, 140, 1, 1}
	oidPolicyOV                = ctasn1.ObjectIdentifier{2, 23, 140, 1, 2, 2}
	oidPolicyIV                = ctasn1.ObjectIdentifier{2, 23, 140, 1, 2, 3}
	oidJurisdictionCountryName = ctasn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}
)

// validationPolicies lists the CA/B policy OIDs in precedence order, should a
// certificate assert more than one.
var validationPolicies = []struct {
	oid  ctasn1.ObjectIdentifier
	name string
}{
	{oidPolicyDV, "DV"},
	{oidPolicyEV, "EV"},
	{oidPolicyOV, "OV"},
	{oidPolicyIV, "IV"},
}

// validationType reports DV, OV, IV or EV for a certificate.
//
// For an end-entity certificate the CA/Browser Forum policy OID decides,
// matched exactly. Previously the policy list was formatted with %d -
// "[[2 23 140 1 2 1]]" - and searched for the dotted form, so no policy ever
// matched: IV certificates came out as OV or DV, and DV- or EV-policy
// certificates with an Organization but no EV jurisdiction attribute as OV.
//
// Without a CA/B policy the heuristics decide, as they always effectively did:
// the EV jurisdiction attribute means EV, otherwise an Organization means OV,
// otherwise DV. CA certificates always use the heuristics; intermediates often
// assert several levels' policies at once, so a policy verdict for them would
// be meaningless, and this leaves the chain's output unchanged.
func validationType(cert *x509.Certificate, hasOrganization bool) string {
	if !cert.IsCA {
		for _, p := range validationPolicies {
			for _, id := range cert.PolicyIdentifiers {
				if id.Equal(p.oid) {
					return p.name
				}
			}
		}
	}

	for _, name := range cert.Subject.Names {
		if name.Type.Equal(oidJurisdictionCountryName) {
			return "EV"
		}
	}

	if hasOrganization {
		return "OV"
	}

	return "DV"
}

// parseKeyType determines the public key algorithm and calculates key size.
// pub is the already-decoded key from x509.ParseCertificate; rawKey is the
// SubjectPublicKeyInfo DER, used only as a fallback when the certificate parser
// did not produce a typed key. Re-parsing the SPKI unconditionally cost about
// 10% of the per-entry CPU time for no new information.
func parseKeyType(keyAlg x509.PublicKeyAlgorithm, pub any, rawKey []byte) string {
	if pub == nil {
		if parsed, err := x509.ParsePKIXPublicKey(rawKey); err == nil {
			pub = parsed
		}
	}

	switch keyAlg {
	case 1: // RSA
		if rsaPub, ok := pub.(*rsa.PublicKey); ok {
			return "RSA" + strconv.Itoa(rsaPub.N.BitLen())
		}

		return "RSA"
	case 2: // DSA
		if dsaPub, ok := pub.(*dsa.PublicKey); ok {
			return "DSA" + strconv.Itoa(dsaPub.P.BitLen())
		}

		return "DSA"
	case 3: // ECDSA
		if ecdsaPub, ok := pub.(*ecdsa.PublicKey); ok {
			return "ECDSA" + strconv.Itoa(ecdsaPub.Curve.Params().BitSize)
		}

		return "ECDSA"
	default:
		return "Unknown"
	}
}

// JSONName represents a pkix.Name in JSON format.
type JSONName struct {
	CommonName         string        `json:"common_name,omitempty"`
	SerialNumber       string        `json:"serial_number,omitempty"`
	Country            string        `json:"country,omitempty"`
	Organization       string        `json:"organization,omitempty"`
	OrganizationalUnit string        `json:"organizational_unit,omitempty"`
	Locality           string        `json:"locality,omitempty"`
	Province           string        `json:"province,omitempty"`
	StreetAddress      string        `json:"street_address,omitempty"`
	PostalCode         string        `json:"postal_code,omitempty"`
	Names              []interface{} `json:"names,omitempty"`
}

// ParseNameJSON converts a pkix.Name to JSONName.
func ParseNameJSON(name pkix.Name) JSONName {
	n := JSONName{
		CommonName:         name.CommonName,
		SerialNumber:       name.SerialNumber,
		Country:            strings.Join(name.Country, ","),
		Organization:       strings.Join(name.Organization, ","),
		OrganizationalUnit: strings.Join(name.OrganizationalUnit, ","),
		Locality:           strings.Join(name.Locality, ","),
		Province:           strings.Join(name.Province, ","),
		StreetAddress:      strings.Join(name.StreetAddress, ","),
		PostalCode:         strings.Join(name.PostalCode, ","),
	}

	for i := range name.Names {
		n.Names = append(n.Names, name.Names[i].Value)
	}

	return n
}

// calculateHash takes a hash.Hash implementation and calculates the hash of the given data.
// It returns the hash in the format "XX:XX:XX:...".
const (
	hexLower = "0123456789abcdef"
	hexUpper = "0123456789ABCDEF"
)

// colonHex renders b as hex pairs separated by colons, in a single allocation.
//
// Fingerprints and key IDs are rendered for every entry. The previous code
// went through fmt.Sprintf("%02x"), strings.ToUpper and a byte-by-byte buffer
// for fingerprints, and built key IDs by repeated string concatenation - 25
// allocations for a 20-byte ID. Formatting cost as much as computing the
// SHA-1 and SHA-256 digests themselves. The output is unchanged;
// TestFingerprintFormattingUnchanged and TestKeyIDFormattingUnchanged compare
// it with the previous implementations.
func colonHex(b []byte, digits string) string {
	if len(b) == 0 {
		return ""
	}

	var sb strings.Builder

	sb.Grow(3*len(b) - 1)

	for i, v := range b {
		if i > 0 {
			sb.WriteByte(':')
		}

		sb.WriteByte(digits[v>>4])
		sb.WriteByte(digits[v&0x0f])
	}

	return sb.String()
}

// calculateSHA1 calculates the SHA1 fingerprint of the given data.
func calculateSHA1(data []byte) string {
	sum := sha1.Sum(data) //nolint:gosec

	return colonHex(sum[:], hexUpper)
}

// calculateSHA256 calculates the SHA256 fingerprint of the given data.
func calculateSHA256(data []byte) string {
	sum := sha256.Sum256(data)

	return colonHex(sum[:], hexUpper)
}

func parseSignatureAlgorithm(signatureAlgoritm x509.SignatureAlgorithm) string {
	switch signatureAlgoritm {
	case x509.MD2WithRSA:
		return "MD2WithRSA"
	case x509.MD5WithRSA:
		return "MD5WithRSA"
	case x509.SHA1WithRSA:
		return "SHA1WithRSA"
	case x509.SHA256WithRSA:
		return "SHA256WithRSA"
	case x509.SHA384WithRSA:
		return "SHA384WithRSA"
	case x509.SHA512WithRSA:
		return "SHA512WithRSA"
	case x509.SHA256WithRSAPSS:
		return "SHA256WithRSAPSS"
	case x509.SHA384WithRSAPSS:
		return "SHA384WithRSAPSS"
	case x509.SHA512WithRSAPSS:
		return "SHA512WithRSAPSS"
	case x509.DSAWithSHA1:
		return "DSAWithSHA1"
	case x509.DSAWithSHA256:
		return "DSAWithSHA256"
	case x509.ECDSAWithSHA1:
		return "ECDSAWithSHA1"
	case x509.ECDSAWithSHA256:
		return "ECDSAWithSHA256"
	case x509.ECDSAWithSHA384:
		return "ECDSAWithSHA384"
	case x509.ECDSAWithSHA512:
		return "ECDSAWithSHA512"
	case x509.PureEd25519:
		return "Ed25519"
	case x509.UnknownSignatureAlgorithm:
		fallthrough
	default:
		return "Unknown"
	}
}

// commaAppend lets you append a string with a comma prepended to a buffer.
func commaAppend(buf *bytes.Buffer, s string) {
	if buf.Len() > 0 {
		buf.WriteString(", ")
	}

	buf.WriteString(s)
}

func keyUsageToString(k x509.KeyUsage) string {
	var buf bytes.Buffer
	if k&x509.KeyUsageDigitalSignature != 0 {
		commaAppend(&buf, "Digital Signature")
	}

	if k&x509.KeyUsageContentCommitment != 0 {
		commaAppend(&buf, "Content Commitment")
	}

	if k&x509.KeyUsageKeyEncipherment != 0 {
		commaAppend(&buf, "Key Encipherment")
	}

	if k&x509.KeyUsageDataEncipherment != 0 {
		commaAppend(&buf, "Data Encipherment")
	}

	if k&x509.KeyUsageKeyAgreement != 0 {
		commaAppend(&buf, "Key Agreement")
	}

	if k&x509.KeyUsageCertSign != 0 {
		commaAppend(&buf, "Certificate Signing")
	}

	if k&x509.KeyUsageCRLSign != 0 {
		commaAppend(&buf, "CRL Signing")
	}

	if k&x509.KeyUsageEncipherOnly != 0 {
		commaAppend(&buf, "Encipher Only")
	}

	if k&x509.KeyUsageDecipherOnly != 0 {
		commaAppend(&buf, "Decipher Only")
	}

	return buf.String()
}

// ParseCertstreamEntry creates an Entry from a ct.RawLogEntry.
func ParseCertstreamEntry(rawEntry *ct.RawLogEntry, operatorName, logname, ctURL string) (models.Entry, error) {
	if rawEntry == nil {
		return models.Entry{}, errors.New("certstream entry is nil")
	}

	data, err := parseData(rawEntry, operatorName, logname, ctURL)
	if err != nil {
		return models.Entry{}, err
	}

	entry := models.Entry{
		Data:        data,
		MessageType: "certificate_update",
	}

	return entry, nil
}
