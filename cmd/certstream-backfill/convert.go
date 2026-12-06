package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/deprecated"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// field identifies a column of the source data. Columns are matched on the
// first element of the leaf's path, so a list column matches however it is
// nested (san_identities, san_identities.list.element, ...).
type field int

const (
	fNone field = iota
	fNotBefore
	fNotAfter
	fSerial
	fFingerprint
	fLogURL
	fLogIndex
	fIssuerKI
	fIssuerCN
	fCAOwner
	fSubjectCN
	fSubjectC
	fSubjectST
	fSubjectO
	fSubjectExtra
	fKeyType
	fKeySize
	fSigAlg
	fSANs
	fRegDomains
	fSANCount
	fWildcardSANs
	fCertType
	fValidation
	fIsCA
	numFields
)

// fieldNames maps source column names (lower-cased) to fields.
var fieldNames = map[string]field{
	"not_before":         fNotBefore,
	"not_after":          fNotAfter,
	"serial_number":      fSerial,
	"fingerprint_sha256": fFingerprint,
	"ct_log_url":         fLogURL,
	"ct_log_index":       fLogIndex,
	"issuer_ki":          fIssuerKI,
	"issuser_ki":         fIssuerKI, // as spelled in the BigQuery table
	"issuer_cn":          fIssuerCN,
	"ca_owner":           fCAOwner,
	"subject_cn":         fSubjectCN,
	"subject_c":          fSubjectC,
	"subject_st":         fSubjectST,
	"subject_o":          fSubjectO,
	"subject_extra":      fSubjectExtra,
	"subject":            fSubjectExtra,
	"key_type":           fKeyType,
	"key_size":           fKeySize,
	"sig_alg":            fSigAlg,
	"san_identities":     fSANs,
	"reg_domains":        fRegDomains,
	"san_count":          fSANCount,
	"wildcard_sans":      fWildcardSANs,
	"single_sans":        fNone, // computed by ClickHouse from san_count and wildcard_sans
	"cert_type":          fCertType,
	"validation_type":    fValidation,
	"is_ca":              fIsCA,
}

// column is how one leaf column of a file is read.
type column struct {
	field  field
	toTime func(parquet.Value) (int64, error) // for the date fields
}

// fileReader reads the rows of one Parquet file as chcerts.Row values.
type fileReader struct {
	file    *parquet.File
	columns []column // by leaf column index
	info    []string // how each column was mapped, for -dry-run and the log

	rowGroup int
	rows     parquet.Rows
	buf      []parquet.Row
	pos, n   int
}

func newFileReader(r io.ReaderAt, size int64) (*fileReader, error) {
	f, err := parquet.OpenFile(r, size)
	if err != nil {
		return nil, err
	}

	fr := &fileReader{file: f, buf: make([]parquet.Row, 512)}
	schema := f.Schema()
	found := map[field]bool{}

	for _, path := range schema.Columns() {
		leaf, _ := schema.Lookup(path...)
		name := strings.ToLower(path[0])
		typ := leaf.Node.Type()
		desc := fmt.Sprintf("%s (%s", strings.Join(path, "."), typ.Kind())

		if lt := typ.LogicalType(); lt != nil {
			desc += " " + lt.String()
		}

		desc += ")"

		f, known := fieldNames[name]
		col := column{field: f}

		switch {
		case !known:
			desc += ": not used"
		case f == fNone:
			desc += ": not used (computed by ClickHouse)"
		default:
			found[f] = true

			if f == fNotBefore || f == fNotAfter {
				col.toTime, err = timeConverter(typ)
				if err != nil {
					return nil, fmt.Errorf("column %s: %w", strings.Join(path, "."), err)
				}
			}
		}

		fr.columns = append(fr.columns, col)
		fr.info = append(fr.info, desc)
	}

	for _, req := range []struct {
		f    field
		name string
	}{{fNotBefore, "not_before"}, {fNotAfter, "not_after"}, {fSerial, "serial_number"}} {
		if !found[req.f] {
			return nil, fmt.Errorf("no %s column", req.name)
		}
	}

	return fr, nil
}

// timeConverter returns how to turn a date column's values into Unix
// seconds. BigQuery DATETIME has no time zone; it is taken as UTC.
func timeConverter(typ parquet.Type) (func(parquet.Value) (int64, error), error) {
	switch typ.Kind() {
	case parquet.ByteArray:
		return func(v parquet.Value) (int64, error) { return parseTime(string(v.ByteArray())) }, nil
	case parquet.Int96:
		return func(v parquet.Value) (int64, error) { return int96Seconds(v.Int96()), nil }, nil
	case parquet.Int32: // DATE: days since 1970
		return func(v parquet.Value) (int64, error) { return int64(v.Int32()) * 86400, nil }, nil
	case parquet.Int64:
		div := int64(0)

		if lt := typ.LogicalType(); lt != nil && lt.Timestamp != nil {
			switch u := lt.Timestamp.Unit; {
			case u.Millis != nil:
				div = 1e3
			case u.Micros != nil:
				div = 1e6
			case u.Nanos != nil:
				div = 1e9
			}
		} else if ct := typ.ConvertedType(); ct != nil {
			switch *ct {
			case deprecated.TimestampMillis:
				div = 1e3
			case deprecated.TimestampMicros:
				div = 1e6
			}
		}

		if div == 0 {
			return nil, errors.New("INT64 without a timestamp type; cannot tell its unit")
		}

		return func(v parquet.Value) (int64, error) { return floorDiv(v.Int64(), div), nil }, nil
	default:
		return nil, fmt.Errorf("cannot read a date from %s", typ.Kind())
	}
}

var timeLayouts = []string{
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05.999999999",
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999 MST",
	"2006-01-02",
}

func parseTime(s string) (int64, error) {
	s = strings.TrimSpace(s)
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Unix(), nil
		}
	}

	return 0, fmt.Errorf("unrecognised date %q", s)
}

// int96Seconds converts the deprecated INT96 timestamp: nanoseconds of the
// day in the low 64 bits and the Julian day number in the high 32.
func int96Seconds(i deprecated.Int96) int64 {
	nanos := int64(i[1])<<32 | int64(i[0])
	return (int64(i[2])-2440588)*86400 + nanos/1e9
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}

	return q
}

// errSkip marks a row that cannot be stored; the reason is in the error.
var errSkip = errors.New("skipped")

// next returns the next row. It returns io.EOF after the last row, and an
// error wrapping errSkip for a row that cannot be stored (reading can go
// on after it).
func (fr *fileReader) next(r *chcerts.Row) error {
	for fr.pos >= fr.n {
		if fr.rows == nil {
			if fr.rowGroup >= len(fr.file.RowGroups()) {
				return io.EOF
			}

			fr.rows = fr.file.RowGroups()[fr.rowGroup].Rows()
			fr.rowGroup++
		}

		n, err := fr.rows.ReadRows(fr.buf)
		fr.pos, fr.n = 0, n

		if errors.Is(err, io.EOF) {
			fr.rows.Close()
			fr.rows = nil
		} else if err != nil {
			return err
		}
	}

	row := fr.buf[fr.pos]
	fr.pos++

	return fr.convert(row, r)
}

// convert fills r from one Parquet row.
func (fr *fileReader) convert(row parquet.Row, r *chcerts.Row) error {
	*r = chcerts.Row{}

	var (
		have        [numFields]bool
		serial      string
		subjectJSON string
		sanCount    = -1
		wildcards   = -1
	)

	for _, v := range row {
		if v.IsNull() {
			continue
		}

		col := fr.columns[v.Column()]
		have[col.field] = true

		switch col.field {
		case fNotBefore, fNotAfter:
			t, err := col.toTime(v)
			if err != nil {
				return fmt.Errorf("%w: %v", errSkip, err)
			}

			if col.field == fNotBefore {
				r.NotBefore = t
			} else {
				r.NotAfter = t
			}
		case fSerial:
			serial = str(v)
		case fFingerprint:
			r.Fingerprint = bytesValue(v, 32)
		case fLogURL:
			r.CTLogURL = str(v)
		case fLogIndex:
			r.CTLogIndex = uint64(max(0, integer(v)))
		case fIssuerKI:
			r.IssuerKI = bytesValue(v, 0)
		case fIssuerCN:
			r.IssuerCN = str(v)
		case fCAOwner:
			r.CAOwner = str(v)
		case fSubjectCN:
			r.SubjectCN = str(v)
		case fSubjectC:
			r.SubjectC = str(v)
		case fSubjectST:
			r.SubjectST = str(v)
		case fSubjectO:
			r.SubjectO = str(v)
		case fSubjectExtra:
			subjectJSON = str(v)
		case fKeyType:
			r.KeyType = codeOrString(v)
		case fKeySize:
			r.KeySize = int(max(0, integer(v)))
		case fSigAlg:
			r.SigAlg = codeOrString(v)
		case fSANs:
			r.SANIdentities = append(r.SANIdentities, str(v))
		case fRegDomains:
			r.RegDomains = append(r.RegDomains, str(v))
		case fSANCount:
			sanCount = int(integer(v))
		case fWildcardSANs:
			wildcards = int(integer(v))
		case fCertType:
			r.CertType = str(v)
		case fValidation:
			r.Validation = chcerts.ValidationType(str(v))
		case fIsCA:
			r.IsCA = integer(v) != 0
		}
	}

	if !have[fNotBefore] || !have[fNotAfter] {
		return fmt.Errorf("%w: no not_before or not_after", errSkip)
	}

	if r.NotBefore < 0 || r.NotBefore > chcerts.MaxDateTime || r.NotAfter < 0 || r.NotAfter > chcerts.MaxDateTime {
		return fmt.Errorf("%w: date outside 1970-2106", errSkip)
	}

	var err error

	r.SerialNumber, err = serialBytes(serial)
	if err != nil {
		return fmt.Errorf("%w: %v", errSkip, err)
	}

	if sanCount < 0 {
		sanCount = len(r.SANIdentities)
	}

	if wildcards < 0 {
		wildcards = 0
		for _, s := range r.SANIdentities {
			if strings.HasPrefix(s, "*.") {
				wildcards++
			}
		}
	}

	r.SANCount, r.WildcardSANs = sanCount, wildcards

	if subjectJSON != "" {
		r.SubjectExtra = subjectExtra(subjectJSON, r)
	}

	return nil
}

// serialBytes turns a hex serial number into the bytes certstream-clickhouse
// stores, so both give the same key for a certificate: the magnitude with no
// leading zero bytes (crt.sh, like DER, keeps a leading 00 when the top bit
// is set). Colons, spaces and a 0x prefix are ignored.
func serialBytes(s string) ([]byte, error) {
	s = strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")

	if s == "" {
		return nil, errors.New("no serial number")
	}

	if len(s)%2 == 1 {
		s = "0" + s
	}

	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("serial number %q is not hex", s)
	}

	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}

	return b, nil
}

// subjectAliases maps subject attribute names, as they may appear in the
// subject JSON, to the keys certstream-clickhouse uses in subject_extra.
// The ones mapped to "" have their own columns and are left out.
var subjectAliases = map[string]string{
	"cn": "", "commonname": "", "common_name": "", "2.5.4.3": "",
	"c": "", "countryname": "", "country": "", "2.5.4.6": "",
	"st": "", "s": "", "stateorprovincename": "", "state": "", "province": "",
	"stateorprovince": "", "state_or_province": "", "2.5.4.8": "",
	"o": "", "organizationname": "", "organization": "", "organisation": "", "2.5.4.10": "",
	"l": "L", "localityname": "L", "locality": "L", "2.5.4.7": "L",
	"ou": "OU", "organizationalunitname": "OU", "organizational_unit": "OU",
	"organizationalunit": "OU", "2.5.4.11": "OU",
	"street": "street", "streetaddress": "street", "street_address": "street", "2.5.4.9": "street",
	"postalcode": "postalCode", "postal_code": "postalCode", "2.5.4.17": "postalCode",
	"serialnumber": "serialNumber", "serial_number": "serialNumber", "2.5.4.5": "serialNumber",
	"emailaddress": "emailAddress", "email_address": "emailAddress", "email": "emailAddress",
	"1.2.840.113549.1.9.1": "emailAddress",
}

// subjectFill says which column an attribute fills when the column is
// empty in the source.
var subjectFill = map[string]func(r *chcerts.Row) *string{
	"cn": func(r *chcerts.Row) *string { return &r.SubjectCN }, "commonname": func(r *chcerts.Row) *string { return &r.SubjectCN },
	"common_name": func(r *chcerts.Row) *string { return &r.SubjectCN }, "2.5.4.3": func(r *chcerts.Row) *string { return &r.SubjectCN },
	"c": func(r *chcerts.Row) *string { return &r.SubjectC }, "countryname": func(r *chcerts.Row) *string { return &r.SubjectC },
	"country": func(r *chcerts.Row) *string { return &r.SubjectC }, "2.5.4.6": func(r *chcerts.Row) *string { return &r.SubjectC },
	"st": func(r *chcerts.Row) *string { return &r.SubjectST }, "stateorprovincename": func(r *chcerts.Row) *string { return &r.SubjectST },
	"province": func(r *chcerts.Row) *string { return &r.SubjectST }, "2.5.4.8": func(r *chcerts.Row) *string { return &r.SubjectST },
	"o": func(r *chcerts.Row) *string { return &r.SubjectO }, "organizationname": func(r *chcerts.Row) *string { return &r.SubjectO },
	"organization": func(r *chcerts.Row) *string { return &r.SubjectO }, "2.5.4.10": func(r *chcerts.Row) *string { return &r.SubjectO },
}

// subjectExtra turns the subject JSON into subject_extra: every attribute
// except CN, C, ST and O, which have their own columns (and are filled from
// the JSON when the source left the column empty). Known attribute names
// are renamed to the keys certstream-clickhouse uses (L, OU, street,
// postalCode, serialNumber, emailAddress); others are kept as they are.
// Multiple values are joined with ",". JSON that is not an object is kept
// whole under "raw".
func subjectExtra(s string, r *chcerts.Row) map[string]string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(s), &obj); err != nil {
		stats.subjectUnparsed.Add(1)

		return map[string]string{"raw": s}
	}

	extra := map[string]string{}

	for k, v := range obj {
		val := jsonString(v)
		if val == "" {
			continue
		}

		lk := strings.ToLower(strings.TrimSpace(k))

		if fill, ok := subjectFill[lk]; ok && *fill(r) == "" {
			*fill(r) = val
		}

		key, known := subjectAliases[lk]

		switch {
		case !known:
			key = k
		case key == "":
			continue
		}

		if prev, dup := extra[key]; dup {
			val = prev + "," + val
		}

		extra[key] = val
	}

	return extra
}

func jsonString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			if s := jsonString(e); s != "" {
				parts = append(parts, s)
			}
		}

		return strings.Join(parts, ",")
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// str returns a value as a string.
func str(v parquet.Value) string {
	switch v.Kind() {
	case parquet.ByteArray, parquet.FixedLenByteArray:
		return string(v.ByteArray())
	case parquet.Int32, parquet.Int64:
		return strconv.FormatInt(integer(v), 10)
	default:
		return v.String()
	}
}

// integer returns a value as an integer; text that is not a number gives 0.
func integer(v parquet.Value) int64 {
	switch v.Kind() {
	case parquet.Int32:
		return int64(v.Int32())
	case parquet.Int64:
		return v.Int64()
	case parquet.Boolean:
		if v.Boolean() {
			return 1
		}

		return 0
	case parquet.Float:
		return int64(math.Round(float64(v.Float())))
	case parquet.Double:
		return int64(math.Round(v.Double()))
	case parquet.ByteArray, parquet.FixedLenByteArray:
		n, _ := strconv.ParseInt(strings.TrimSpace(string(v.ByteArray())), 10, 64)
		return n
	default:
		return 0
	}
}

// codeOrString reads key_type or sig_alg: 0 (unknown in the source) gives
// an empty string, another number its decimal digits, and text is kept.
func codeOrString(v parquet.Value) string {
	switch v.Kind() {
	case parquet.ByteArray, parquet.FixedLenByteArray:
		return string(v.ByteArray())
	default:
		if n := integer(v); n != 0 {
			return strconv.FormatInt(n, 10)
		}

		return ""
	}
}

// bytesValue reads a byte column (fingerprint, issuer key ID). A number,
// as in the source where these are 0, gives nothing. Text is decoded as hex
// (colons allowed); raw bytes are used as they are. want > 0 requires that
// many bytes.
func bytesValue(v parquet.Value, want int) []byte {
	var b []byte

	switch v.Kind() {
	case parquet.ByteArray, parquet.FixedLenByteArray:
		raw := v.ByteArray()
		if h, err := hex.DecodeString(strings.ReplaceAll(string(raw), ":", "")); err == nil {
			b = h
		} else {
			b = append([]byte(nil), raw...)
		}
	default:
		return nil
	}

	if want > 0 && len(b) != want {
		return nil
	}

	return b
}

// logColumns writes how each source column is read.
func (fr *fileReader) logColumns(name string) {
	log.Printf("%s: %d rows; columns:", name, fr.file.NumRows())

	for _, s := range fr.info {
		log.Printf("  %s", s)
	}
}
