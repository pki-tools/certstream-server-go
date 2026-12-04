package certificatetransparency

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdx509 "crypto/x509"
	stdpkix "crypto/x509/pkix"
	stdasn1 "encoding/asn1"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/certificate-transparency-go/x509"
)

// TestSubjectST pins what the subject's and issuer's "ST" field holds.
//
// In X.509 naming, ST is stateOrProvinceName (OID 2.5.4.8). buildSubject used
// to fill it from the street address (2.5.4.9) instead, so a consumer reading
// "ST" got "1 Example Street" rather than "Greater London". The street address
// remains available in the aggregated field, where it always was.
func TestSubjectST(t *testing.T) {
	cases := []struct {
		name     string
		province []string
		street   []string
		wantST   *string
	}{
		{"province and street", []string{"Greater London"}, []string{"1 Example Street"}, strPtr("Greater London")},
		{"province only", []string{"Bavaria"}, nil, strPtr("Bavaria")},
		{"street only", nil, []string{"1 Example Street"}, nil},
		// Expected value is read from the certificate itself below: Go's
		// encoder writes multiple values of one attribute in reverse order,
		// and ST must report the certificate's order, not the template's.
		{"several provinces", []string{"Ontario", "Quebec"}, nil, nil},
		{"neither", nil, nil, nil},
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := stdpkix.Name{CommonName: "x.example", Province: tc.province, StreetAddress: tc.street}
			tmpl := &stdx509.Certificate{
				SerialNumber: big.NewInt(1), Subject: name, Issuer: name,
				NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			}

			der, err := stdx509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}

			want := tc.wantST
			if len(tc.province) > 1 {
				want = encodedAttribute(t, der, stdasn1.ObjectIdentifier{2, 5, 4, 8})
			}

			for parser, parse := range map[string]func() *x509.Certificate{
				"stdlib": func() *x509.Certificate { return parseWithStdlib(der, false) },
				"ct-go":  func() *x509.Certificate { c, _ := parseWithCTGo(der, false); return c },
			} {
				lc := leafCertFromX509cert(*parse())

				for field, subj := range map[string]*string{"subject": lc.Subject.ST, "issuer": lc.Issuer.ST} {
					if !equalStrPtr(subj, want) {
						t.Errorf("%s parser, %s.ST = %s, want %s", parser, field, show(subj), show(want))
					}
				}

				// The street address must still be reported, in aggregated.
				var agg map[string]string
				if err := json.Unmarshal([]byte(*lc.Subject.Aggregated), &agg); err != nil {
					t.Fatal(err)
				}

				if len(tc.street) > 0 && agg["street_address"] != tc.street[0] {
					t.Errorf("%s parser: aggregated street_address = %q, want %q", parser, agg["street_address"], tc.street[0])
				}
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func equalStrPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}

	return *a == *b
}

func show(s *string) string {
	if s == nil {
		return "null"
	}

	return `"` + *s + `"`
}

// encodedAttribute returns every value of the attribute oid in a certificate's
// subject, in encoded order and comma-joined, decoded from the raw subject
// without going through either certificate parser.
func encodedAttribute(t *testing.T, der []byte, oid stdasn1.ObjectIdentifier) *string {
	t.Helper()

	cert, err := stdx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	var rdns stdpkix.RDNSequence
	if _, err := stdasn1.Unmarshal(cert.RawSubject, &rdns); err != nil {
		t.Fatal(err)
	}

	var values []string

	for _, set := range rdns {
		for _, atv := range set {
			if atv.Type.Equal(oid) {
				values = append(values, atv.Value.(string))
			}
		}
	}

	joined := strings.Join(values, ",")

	return &joined
}
