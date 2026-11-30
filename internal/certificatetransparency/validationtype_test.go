package certificatetransparency

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdx509 "crypto/x509"
	stdpkix "crypto/x509/pkix"
	stdasn1 "encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/google/certificate-transparency-go/x509"
)

// TestValidationType pins how an entry's validation type is decided.
//
// The CA/Browser Forum reserves a policy OID for each validation level, and
// for an end-entity certificate that OID decides. The previous code formatted
// the policy list with %d - "[[2 23 140 1 2 1]]" - and searched it for the
// dotted form, so no policy ever matched and every certificate fell through to
// the heuristics: IV certificates came out as OV (or DV without an
// Organization), and DV- or EV-policy certificates with an Organization but no
// EV jurisdiction attribute as OV.
//
// The heuristics - EV jurisdiction attribute, else Organization, else DV - now
// apply only when no CA/B policy is present, which reproduces exactly what
// those certificates got before. CA certificates keep the heuristics outright:
// intermediates often assert several levels' policies at once, so a policy
// verdict for them would be meaningless.
func TestValidationType(t *testing.T) {
	const (
		dv = "2.23.140.1.2.1"
		ov = "2.23.140.1.2.2"
		iv = "2.23.140.1.2.3"
		ev = "2.23.140.1.1"
	)

	cases := []struct {
		name         string
		policies     []string
		org          bool
		jurisdiction bool
		ca           bool
		want         string
	}{
		// The CA/B policy decides for end-entity certificates.
		{"DV policy, with Organization", []string{dv}, true, false, false, "DV"},
		{"DV policy, no Organization", []string{dv}, false, false, false, "DV"},
		{"OV policy", []string{ov}, true, false, false, "OV"},
		{"IV policy, individual (no Organization)", []string{iv}, false, false, false, "IV"},
		{"IV policy, with Organization", []string{iv}, true, false, false, "IV"},
		{"EV policy, no jurisdiction attribute", []string{ev}, true, false, false, "EV"},
		{"EV policy, with jurisdiction attribute", []string{ev}, true, true, false, "EV"},
		{"CA/B policy alongside a CA's own policy", []string{"1.3.6.1.4.1.44947.1.1.1", dv}, true, false, false, "DV"},

		// No CA/B policy: the heuristics, exactly as before.
		{"no policy, with Organization", nil, true, false, false, "OV"},
		{"no policy, no Organization", nil, false, false, false, "DV"},
		{"no policy, jurisdiction attribute", nil, true, true, false, "EV"},
		{"only a CA's own policy, no Organization", []string{"1.3.6.1.4.1.44947.1.1.1"}, false, false, false, "DV"},

		// Exact OID matching: a dotted-substring test would take these for
		// CA/B policies.
		{"OID extending the EV OID", []string{"2.23.140.1.11"}, true, false, false, "OV"},
		{"OID extending the DV OID", []string{"2.23.140.1.2.10"}, false, false, false, "DV"},

		// CA certificates keep the heuristics even with CA/B policies.
		{"intermediate asserting DV, OV and EV", []string{dv, ov, ev}, true, false, true, "OV"},
		{"intermediate without Organization", []string{dv}, false, false, true, "DV"},
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := &stdx509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      stdpkix.Name{CommonName: "x.example"},
				NotBefore:    time.Now(), NotAfter: time.Now().Add(time.Hour),
				IsCA: tc.ca, BasicConstraintsValid: tc.ca,
			}

			if tc.org {
				tmpl.Subject.Organization = []string{"Example Ltd"}
			}

			if tc.jurisdiction {
				tmpl.Subject.ExtraNames = []stdpkix.AttributeTypeAndValue{
					{Type: stdasn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}, Value: "US"},
				}
			}

			for _, p := range tc.policies {
				oid, err := stdx509.ParseOID(p)
				if err != nil {
					t.Fatal(err)
				}

				tmpl.Policies = append(tmpl.Policies, oid)
			}

			der, err := stdx509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}

			// Both parsers, so the result cannot depend on which one ran.
			for name, cert := range map[string]func() any{
				"stdlib": func() any { return parseWithStdlib(der, false) },
				"ct-go":  func() any { c, _ := parseWithCTGo(der, false); return c },
			} {
				c := cert()
				if c == nil {
					t.Fatalf("%s: certificate did not parse", name)
				}

				if got := leafCertFromX509cert(*asCTGo(c)).ValidationType; got != tc.want {
					t.Errorf("%s parser: ValidationType = %s, want %s", name, got, tc.want)
				}
			}
		})
	}
}

func asCTGo(v any) *x509.Certificate { return v.(*x509.Certificate) }
