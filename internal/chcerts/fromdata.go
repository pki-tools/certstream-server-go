package chcerts

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

// FromData maps a certstream entry onto the table's columns. It returns
// false for entries the table would reject.
func FromData(d *models.Data) (Row, bool) {
	c := &d.LeafCert

	fingerprint, err := hex.DecodeString(strings.ReplaceAll(c.SHA256, ":", ""))
	if err != nil || len(fingerprint) != 32 {
		return Row{}, false // also catches the domains-only stream, which has no certificate fields
	}

	// Hex of the serial's magnitude; a negative serial (invalid, but it
	// happens) arrives malformed and is skipped.
	serial, err := hex.DecodeString(c.SerialNumber)
	if err != nil || len(serial) == 0 {
		return Row{}, false
	}

	if c.NotBefore < 0 || c.NotBefore > MaxDateTime || c.NotAfter < 0 || c.NotAfter > MaxDateTime {
		return Row{}, false
	}

	var issuerKI []byte
	if aki := c.Extensions.AuthorityKeyIdentifier; aki != nil {
		issuerKI, _ = hex.DecodeString(*aki) // left empty if malformed
	}

	keyType, keySize := splitKeyType(c.KeyType)

	r := Row{
		Fingerprint:   fingerprint,
		SerialNumber:  serial,
		CTLogURL:      d.Source.URL,
		CTLogIndex:    d.CertIndex,
		IssuerKI:      issuerKI,
		IssuerCN:      str(c.Issuer.CN),
		CAOwner:       c.CAOwner,
		NotBefore:     c.NotBefore,
		NotAfter:      c.NotAfter,
		SubjectC:      str(c.Subject.C),
		SubjectCN:     str(c.Subject.CN),
		SubjectO:      str(c.Subject.O),
		SubjectST:     str(c.Subject.ST),
		SubjectExtra:  subjectExtra(&c.Subject),
		KeyType:       keyType,
		KeySize:       keySize,
		SigAlg:        c.SignatureAlgorithm,
		SANIdentities: c.AllDomains,
		RegDomains:    c.AllRegDomains,
		SANCount:      Clamp16(c.CertTypeExt.SANCount),
		WildcardSANs:  Clamp16(c.CertTypeExt.WildcardSANCount),
		Validation:    ValidationType(c.ValidationType),
		CertType:      c.CertType,
		IsCA:          c.IsCA,
	}

	return r, true
}

// subjectExtra collects the subject attributes that have no column of their
// own. Locality and organizational unit come from the subject fields; street
// address, postal code and serial number are only in "aggregated".
func subjectExtra(s *models.Subject) map[string]string {
	extra := map[string]string{}

	if v := str(s.L); v != "" {
		extra["L"] = v
	}

	if v := str(s.OU); v != "" {
		extra["OU"] = v
	}

	if s.Aggregated != nil {
		var agg struct {
			StreetAddress string `json:"street_address"`
			PostalCode    string `json:"postal_code"`
			SerialNumber  string `json:"serial_number"`
		}

		if json.Unmarshal([]byte(*s.Aggregated), &agg) == nil {
			if agg.StreetAddress != "" {
				extra["street"] = agg.StreetAddress
			}

			if agg.PostalCode != "" {
				extra["postalCode"] = agg.PostalCode
			}

			if agg.SerialNumber != "" {
				extra["serialNumber"] = agg.SerialNumber
			}
		}
	}

	return extra
}

// splitKeyType splits certstream's key type, e.g. "RSA2048" or "ECDSA256",
// into the algorithm and the size. The size is 0 when certstream gives none,
// as for "Unknown".
func splitKeyType(s string) (string, int) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}

	size, err := strconv.Atoi(s[i:])
	if err != nil || i == 0 {
		return s, 0
	}

	return s[:i], Clamp16(size)
}

func str(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}
