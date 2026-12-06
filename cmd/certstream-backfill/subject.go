package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// subjectAttr is a subject attribute that can appear in the subject JSON.
type subjectAttr struct {
	oid string
	// key is the name it is stored under in subject_extra: the name
	// certstream-clickhouse uses where it has one (L, OU, street,
	// postalCode, serialNumber), else the attribute's usual short name.
	// Empty for CN, C, ST and O, which have their own columns and are left
	// out of subject_extra.
	key string
	// column is the column CN, C, ST or O fills when the export left it
	// empty.
	column func(r *chcerts.Row) *string
	// names are other ways the attribute may be named, besides key and oid.
	names []string
}

func cn(r *chcerts.Row) *string { return &r.SubjectCN }
func c(r *chcerts.Row) *string  { return &r.SubjectC }
func st(r *chcerts.Row) *string { return &r.SubjectST }
func o(r *chcerts.Row) *string  { return &r.SubjectO }

// subjectAttrs are the attributes recognised: X.520 (2.5.4.x), email,
// domain component and user ID, the EV jurisdiction attributes and a few
// PKCS #9 ones. Others are stored under the name they had.
var subjectAttrs = []subjectAttr{
	// Their own columns.
	{oid: "2.5.4.3", column: cn, names: []string{"CN", "commonName", "common_name"}},
	{oid: "2.5.4.6", column: c, names: []string{"C", "countryName", "country"}},
	{oid: "2.5.4.8", column: st, names: []string{"ST", "S", "stateOrProvinceName", "state", "province", "stateOrProvince", "state_or_province"}},
	{oid: "2.5.4.10", column: o, names: []string{"O", "organizationName", "organization", "organisation"}},

	// X.520.
	{oid: "2.5.4.7", key: "L", names: []string{"localityName", "locality"}},
	{oid: "2.5.4.11", key: "OU", names: []string{"organizationalUnitName", "organizationalUnit", "organizational_unit"}},
	{oid: "2.5.4.9", key: "street", names: []string{"streetAddress", "street_address"}},
	{oid: "2.5.4.17", key: "postalCode", names: []string{"postal_code"}},
	{oid: "2.5.4.5", key: "serialNumber", names: []string{"serial_number"}},
	{oid: "2.5.4.4", key: "SN", names: []string{"surname"}},
	{oid: "2.5.4.42", key: "GN", names: []string{"givenName"}},
	{oid: "2.5.4.43", key: "initials"},
	{oid: "2.5.4.44", key: "generationQualifier"},
	{oid: "2.5.4.12", key: "title"},
	{oid: "2.5.4.13", key: "description"},
	{oid: "2.5.4.15", key: "businessCategory"},
	{oid: "2.5.4.16", key: "postalAddress"},
	{oid: "2.5.4.18", key: "postOfficeBox"},
	{oid: "2.5.4.20", key: "telephoneNumber"},
	{oid: "2.5.4.41", key: "name"},
	{oid: "2.5.4.45", key: "x500UniqueIdentifier", names: []string{"uniqueIdentifier"}},
	{oid: "2.5.4.46", key: "dnQualifier"},
	{oid: "2.5.4.51", key: "houseIdentifier"},
	{oid: "2.5.4.65", key: "pseudonym"},
	{oid: "2.5.4.97", key: "organizationIdentifier"},

	// Others common in certificate subjects.
	{oid: "1.2.840.113549.1.9.1", key: "emailAddress", names: []string{"email", "email_address"}},
	{oid: "1.2.840.113549.1.9.2", key: "unstructuredName"},
	{oid: "1.2.840.113549.1.9.8", key: "unstructuredAddress"},
	{oid: "0.9.2342.19200300.100.1.25", key: "DC", names: []string{"domainComponent"}},
	{oid: "0.9.2342.19200300.100.1.1", key: "UID", names: []string{"userId"}},

	// EV jurisdiction (CA/Browser Forum EV Guidelines).
	{oid: "1.3.6.1.4.1.311.60.2.1.1", key: "jurisdictionLocalityName", names: []string{"jurisdictionL"}},
	{oid: "1.3.6.1.4.1.311.60.2.1.2", key: "jurisdictionStateOrProvinceName", names: []string{"jurisdictionST"}},
	{oid: "1.3.6.1.4.1.311.60.2.1.3", key: "jurisdictionCountryName", names: []string{"jurisdictionC"}},
}

// subjectAttrsByName finds an attribute by lower-cased name or dotted OID.
var subjectAttrsByName = func() map[string]*subjectAttr {
	m := map[string]*subjectAttr{}

	for i := range subjectAttrs {
		a := &subjectAttrs[i]

		m[a.oid] = a
		if a.key != "" {
			m[strings.ToLower(a.key)] = a
		}

		for _, n := range a.names {
			m[strings.ToLower(n)] = a
		}
	}

	return m
}()

// dashedOID matches an OID written with dashes, as in the export
// ("2-5-4-3" for 2.5.4.3).
var dashedOID = regexp.MustCompile(`^[0-9]+(-[0-9]+)+$`)

// lookupSubjectAttr finds the attribute a JSON key names: an OID with
// dashes or dots, or a name in any case.
func lookupSubjectAttr(key string) *subjectAttr {
	k := strings.TrimSpace(key)
	if dashedOID.MatchString(k) {
		k = strings.ReplaceAll(k, "-", ".")
	}

	return subjectAttrsByName[strings.ToLower(k)]
}

// subjectExtra turns the subject JSON into subject_extra. Keys are
// translated through subjectAttrs. CN, C, ST and O are left out, since they
// have their own columns, but fill a column the export left empty. Keys not
// recognised are kept as they are. Multiple values are joined with ",".
// JSON that is not an object is kept whole under "raw".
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

		key := k

		if a := lookupSubjectAttr(k); a != nil {
			if a.column != nil {
				if col := a.column(r); *col == "" {
					*col = val
				}

				continue
			}

			key = a.key
		}

		if prev, dup := extra[key]; dup {
			if slices.Contains(strings.Split(prev, ","), val) {
				continue // the same value under two names, such as 2-5-4-7 and L
			}

			val = prev + "," + val
		}

		extra[key] = val
	}

	return extra
}
