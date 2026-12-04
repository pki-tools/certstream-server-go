package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

func TestSplitKeyType(t *testing.T) {
	cases := map[string]struct {
		typ  string
		size int
	}{
		"RSA2048":  {"RSA", 2048},
		"ECDSA256": {"ECDSA", 256},
		"RSA":      {"RSA", 0},
		"Unknown":  {"Unknown", 0},
		"":         {"", 0},
		"123":      {"123", 0},
	}

	for in, want := range cases {
		typ, size := splitKeyType(in)
		if typ != want.typ || size != want.size {
			t.Errorf("splitKeyType(%q) = %q, %d; want %q, %d", in, typ, size, want.typ, want.size)
		}
	}
}

func testData() models.Data {
	s := func(v string) *string { return &v }
	agg := `{"common_name":"example.com","street_address":"1 Main St","postal_code":"12345"}`

	return models.Data{
		CertIndex: 42,
		Source:    models.Source{URL: "https://log.example/"},
		LeafCert: models.LeafCert{
			SHA256:         strings.Repeat("AB:", 31) + "AB",
			SerialNumber:   "0a1b",
			NotBefore:      1700000000,
			NotAfter:       1710000000,
			KeyType:        "ECDSA256",
			ValidationType: "OV",
			AllDomains:     []string{"example.com"},
			Extensions:     models.Extensions{AuthorityKeyIdentifier: s("0102030405")},
			Subject: models.Subject{
				CN: s("example.com"), O: s("Example Ltd"), ST: s("Ontario"),
				L: s("Toronto"), Aggregated: &agg,
			},
			Issuer: models.Subject{CN: s("Example CA")},
		},
	}
}

func TestToRow(t *testing.T) {
	d := testData()

	r, ok := toRow(&d)
	if !ok {
		t.Fatal("valid entry rejected")
	}

	if !bytes.Equal(r.Fingerprint, bytes.Repeat([]byte{0xab}, 32)) || !bytes.Equal(r.IssuerKI, []byte{1, 2, 3, 4, 5}) ||
		r.SubjectST != "Ontario" || r.KeyType != "ECDSA" || r.KeySize != 256 || r.Validation != 2 || r.CTLogIndex != 42 {
		t.Errorf("unexpected row: %+v", r)
	}

	wantExtra := map[string]string{"L": "Toronto", "street": "1 Main St", "postalCode": "12345"}
	if len(r.SubjectExtra) != len(wantExtra) {
		t.Errorf("subject_extra = %v, want %v", r.SubjectExtra, wantExtra)
	}

	for k, v := range wantExtra {
		if r.SubjectExtra[k] != v {
			t.Errorf("subject_extra[%q] = %q, want %q", k, r.SubjectExtra[k], v)
		}
	}
}

// Rows that would break a CHECK constraint must be dropped, because one
// such row makes ClickHouse reject the whole batch.
func TestToRowRejects(t *testing.T) {
	cases := map[string]func(d *models.Data){
		"not_after in 2061":      func(d *models.Data) { d.LeafCert.NotAfter = maxNotAfter },
		"not_before > not_after": func(d *models.Data) { d.LeafCert.NotBefore = d.LeafCert.NotAfter + 1 },
		"not_before before 1970": func(d *models.Data) { d.LeafCert.NotBefore = -1 },
		"no fingerprint":         func(d *models.Data) { d.LeafCert.SHA256 = "" },
		"short fingerprint":      func(d *models.Data) { d.LeafCert.SHA256 = "AB:CD" },
		"no serial number":       func(d *models.Data) { d.LeafCert.SerialNumber = "" },
	}

	for name, mutate := range cases {
		d := testData()
		mutate(&d)

		if _, ok := toRow(&d); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
