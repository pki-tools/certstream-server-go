package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/parquet-go/parquet-go"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// exportRow mirrors the BigQuery export, with the dates as text and the
// arrays as plain repeated fields (no LIST wrapper), the other shapes the
// converter must accept besides those tested with real files.
type exportRow struct {
	NotBefore     string   `parquet:"not_before"`
	SerialNumber  string   `parquet:"serial_number"`
	NotAfter      string   `parquet:"not_after"`
	Fingerprint   int64    `parquet:"fingerprint_sha256"`
	CTLogURL      string   `parquet:"ct_log_url"`
	CTLogIndex    int64    `parquet:"ct_log_index"`
	IssuerKI      int64    `parquet:"issuser_ki"`
	IssuerCN      string   `parquet:"issuer_cn"`
	CAOwner       string   `parquet:"ca_owner"`
	SubjectCN     string   `parquet:"subject_cn"`
	SubjectC      string   `parquet:"subject_c"`
	SubjectST     string   `parquet:"subject_st"`
	SubjectO      string   `parquet:"subject_o"`
	SubjectExtra  string   `parquet:"subject_extra"`
	KeyType       int64    `parquet:"key_type"`
	KeySize       int64    `parquet:"key_size"`
	SigAlg        int64    `parquet:"sig_alg"`
	SANIdentities []string `parquet:"san_identities"`
	RegDomains    []string `parquet:"reg_domains"`
	SANCount      int64    `parquet:"san_count"`
	WildcardSANs  int64    `parquet:"wildcard_sans"`
	SingleSANs    int64    `parquet:"single_sans"`
	CertType      string   `parquet:"cert_type"`
	Validation    string   `parquet:"validation_type"`
	IsCA          int64    `parquet:"is_ca"`
	Extra         string   `parquet:"something_else"`
}

func readAll(t *testing.T, rows []exportRow) ([]chcerts.Row, []error) {
	t.Helper()

	var buf bytes.Buffer
	if err := parquet.Write(&buf, rows); err != nil {
		t.Fatal(err)
	}

	fr, err := newFileReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}

	var (
		out  []chcerts.Row
		errs []error
	)

	for {
		var r chcerts.Row

		err := fr.next(&r)
		if errors.Is(err, io.EOF) {
			return out, errs
		}

		if err != nil {
			errs = append(errs, err)
			continue
		}

		out = append(out, r)
	}
}

func TestConvert(t *testing.T) {
	good := exportRow{
		NotBefore: "2026-03-03T00:00:00", SerialNumber: "00CAB90E00B4", NotAfter: "2027-04-03 23:59:59",
		CTLogURL: "crt.sh", CTLogIndex: 12345, IssuerCN: "Example CA", CAOwner: "Example",
		SubjectCN: "www.example.com", SubjectC: "", SubjectST: "", SubjectO: "Example Ltd",
		SubjectExtra:  `{"CN":"www.example.com","C":"GB","O":"Example Ltd","L":"London","OU":["Web","Ops"],"2.5.4.17":"N1 9GU","businessCategory":"Private Organization"}`,
		SANIdentities: []string{"www.example.com", "*.example.com"}, RegDomains: []string{"example.com"},
		SANCount: 2, WildcardSANs: 1, SingleSANs: 1, CertType: "Wildcard", Validation: "ov",
	}

	noSANs := good
	noSANs.SerialNumber = "01"
	noSANs.SANIdentities, noSANs.RegDomains = nil, nil

	badSerial := good
	badSerial.SerialNumber = "not hex"

	badDate := good
	badDate.NotBefore = "yesterday"

	rows, errs := readAll(t, []exportRow{good, noSANs, badSerial, badDate})

	if len(rows) != 2 || len(errs) != 2 {
		t.Fatalf("got %d rows and %d errors (%v), want 2 and 2", len(rows), len(errs), errs)
	}

	for _, err := range errs {
		if !errors.Is(err, errSkip) {
			t.Errorf("error %v does not mark a skipped row", err)
		}
	}

	r := rows[0]

	if r.NotBefore != 1772496000 || r.NotAfter != 1806796799 {
		t.Errorf("dates = %d, %d", r.NotBefore, r.NotAfter)
	}

	if !bytes.Equal(r.SerialNumber, []byte{0xca, 0xb9, 0x0e, 0x00, 0xb4}) {
		t.Errorf("serial = %x, want leading 00 dropped", r.SerialNumber)
	}

	if r.Fingerprint != nil || r.IssuerKI != nil || r.KeyType != "" || r.SigAlg != "" || r.IsCA {
		t.Errorf("unknown fields not left empty: %+v", r)
	}

	if r.CTLogURL != "crt.sh" || r.CTLogIndex != 12345 || r.Validation != 2 || r.SANCount != 2 || r.WildcardSANs != 1 {
		t.Errorf("unexpected row: %+v", r)
	}

	if !reflect.DeepEqual(r.SANIdentities, good.SANIdentities) || !reflect.DeepEqual(r.RegDomains, good.RegDomains) {
		t.Errorf("arrays = %v, %v", r.SANIdentities, r.RegDomains)
	}

	// C was empty in its column, so it is taken from the JSON.
	if r.SubjectC != "GB" || r.SubjectO != "Example Ltd" {
		t.Errorf("subject columns = %q, %q", r.SubjectC, r.SubjectO)
	}

	want := map[string]string{"L": "London", "OU": "Web,Ops", "postalCode": "N1 9GU", "businessCategory": "Private Organization"}
	if !reflect.DeepEqual(r.SubjectExtra, want) {
		t.Errorf("subject_extra = %v, want %v", r.SubjectExtra, want)
	}

	if len(rows[1].SANIdentities) != 0 || len(rows[1].RegDomains) != 0 {
		t.Errorf("empty arrays read as %v, %v", rows[1].SANIdentities, rows[1].RegDomains)
	}
}

func TestSerialBytes(t *testing.T) {
	cases := map[string][]byte{
		"0a1b":         {0x0a, 0x1b},
		"A1B":          {0x0a, 0x1b},
		"00ff":         {0xff},
		"00:FF:01":     {0xff, 0x01},
		"0x1234":       {0x12, 0x34},
		"00":           {0x00},
		"0000000000ab": {0xab},
	}

	for in, want := range cases {
		got, err := serialBytes(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("serialBytes(%q) = %x, %v; want %x", in, got, err, want)
		}
	}

	for _, bad := range []string{"", "xyz", "-1f"} {
		if _, err := serialBytes(bad); err == nil {
			t.Errorf("serialBytes(%q) accepted", bad)
		}
	}
}

func TestSubjectExtra(t *testing.T) {
	r := &chcerts.Row{SubjectCN: "a"}

	if got := subjectExtra(`not json`, r); !reflect.DeepEqual(got, map[string]string{"raw": "not json"}) {
		t.Errorf("non-JSON: %v", got)
	}

	got := subjectExtra(`{"commonName":"b","localityName":"Paris","streetAddress":"1 Rue","emailAddress":"x@y","empty":""}`, r)
	if r.SubjectCN != "a" {
		t.Error("a column already set was overwritten from the JSON")
	}

	want := map[string]string{"L": "Paris", "street": "1 Rue", "emailAddress": "x@y"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The export's keys are OIDs written with dashes.
func TestSubjectExtraDashedOIDs(t *testing.T) {
	r := &chcerts.Row{SubjectCN: "www.example.com", SubjectO: "Example Ltd"}

	got := subjectExtra(`{
		"2-5-4-3": "www.example.com", "2-5-4-10": "Example Ltd", "2-5-4-6": "US", "2-5-4-8": "Delaware",
		"CN": "www.example.com", "O": "Example Ltd", "C": "US", "ST": "Delaware",
		"2-5-4-7": "Wilmington", "L": "Wilmington",
		"2-5-4-11": ["IT", "Web"],
		"2-5-4-5": "1234567",
		"2-5-4-15": "Private Organization",
		"2-5-4-9": "1 Main St", "2-5-4-17": "19801",
		"1-3-6-1-4-1-311-60-2-1-1": "Wilmington",
		"1-3-6-1-4-1-311-60-2-1-2": "Delaware",
		"1-3-6-1-4-1-311-60-2-1-3": "US",
		"1-2-840-113549-1-9-1": "admin@example.com",
		"0-9-2342-19200300-100-1-25": "example",
		"2-5-4-97": "NTRUS-1234567",
		"1-2-3-4-5": "unknown attribute",
		"someName": "kept as is"
	}`, r)

	want := map[string]string{
		"L":                               "Wilmington",
		"OU":                              "IT,Web",
		"serialNumber":                    "1234567",
		"businessCategory":                "Private Organization",
		"street":                          "1 Main St",
		"postalCode":                      "19801",
		"jurisdictionLocalityName":        "Wilmington",
		"jurisdictionStateOrProvinceName": "Delaware",
		"jurisdictionCountryName":         "US",
		"emailAddress":                    "admin@example.com",
		"DC":                              "example",
		"organizationIdentifier":          "NTRUS-1234567",
		"1-2-3-4-5":                       "unknown attribute",
		"someName":                        "kept as is",
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	// C and ST were empty in their columns, so they come from the JSON.
	if r.SubjectC != "US" || r.SubjectST != "Delaware" || r.SubjectCN != "www.example.com" {
		t.Errorf("columns = %+v", r)
	}
}

func TestSubjectAttrTable(t *testing.T) {
	seen := map[string]bool{}

	for _, a := range subjectAttrs {
		if seen[a.oid] {
			t.Errorf("OID %s listed twice", a.oid)
		}

		seen[a.oid] = true

		if (a.key == "") == (a.column == nil) {
			t.Errorf("OID %s needs exactly one of key and column", a.oid)
		}

		if got := lookupSubjectAttr(strings.ReplaceAll(a.oid, ".", "-")); got == nil || got.oid != a.oid {
			t.Errorf("OID %s not found in dashed form", a.oid)
		}
	}
}

// testdata/clickhouse-row-groups.parquet was written by ClickHouse with
// three row groups of 1,000 rows and page indexes, and no row group
// Ordinal. parquet-go v0.25.1 used to fail at row 1,001 with "Seek:
// invalid offset" on such files.
func TestReadAllRowGroups(t *testing.T) {
	f, err := os.Open("testdata/clickhouse-row-groups.parquet")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	fr, err := newFileReader(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}

	if n := len(fr.file.RowGroups()); n != 3 {
		t.Fatalf("fixture has %d row groups, want 3", n)
	}

	var (
		r chcerts.Row
		n int
	)

	for {
		err := fr.next(&r)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatalf("row %d: %v", n+1, err)
		}

		n++

		if r.CTLogIndex != uint64(n-1) {
			t.Fatalf("row %d has ct_log_index %d", n, r.CTLogIndex)
		}
	}

	if n != 3000 {
		t.Fatalf("read %d rows, want 3000", n)
	}
}
