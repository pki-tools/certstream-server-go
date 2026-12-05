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
		!bytes.Equal(r.SerialNumber, []byte{0x0a, 0x1b}) ||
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

// Entries the table cannot hold are skipped.
func TestToRowRejects(t *testing.T) {
	cases := map[string]func(d *models.Data){
		"not_after after 2106":   func(d *models.Data) { d.LeafCert.NotAfter = maxDateTime + 1 },
		"not_before before 1970": func(d *models.Data) { d.LeafCert.NotBefore = -1 },
		"no fingerprint":         func(d *models.Data) { d.LeafCert.SHA256 = "" },
		"short fingerprint":      func(d *models.Data) { d.LeafCert.SHA256 = "AB:CD" },
		"no serial number":       func(d *models.Data) { d.LeafCert.SerialNumber = "" },
		"negative serial number": func(d *models.Data) { d.LeafCert.SerialNumber = "0-1f" },
	}

	for name, mutate := range cases {
		d := testData()
		mutate(&d)

		if _, ok := toRow(&d); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDedup(t *testing.T) {
	d := newDedup(4) // two generations of two
	r := func(serial byte) *row { return &row{SerialNumber: []byte{serial}} }

	if d.seen(r(1)) || d.seen(r(2)) {
		t.Fatal("new serial numbers reported as seen")
	}

	if !d.seen(r(1)) || !d.seen(r(2)) {
		t.Fatal("repeat not detected")
	}

	// 1 and 2 are now the previous generation; 3 and 4 fill the current
	// one, which pushes 1 and 2 out.
	d.seen(r(3))
	if !d.seen(r(1)) {
		t.Fatal("previous generation forgotten too early")
	}

	d.seen(r(4))
	if d.seen(r(1)) {
		t.Fatal("serial number kept beyond the window")
	}

	// A failed insert forgets its serial numbers.
	x := r(9)
	d.seen(x)
	d.forget([]uint64{x.key})
	if d.seen(r(9)) {
		t.Fatal("forgotten serial number still reported as seen")
	}

	var off *dedup = newDedup(0)
	if off.seen(r(1)) || off.seen(r(1)) || off.size() != 0 {
		t.Fatal("disabled filter dropped a row")
	}
}
