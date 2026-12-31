package chcerts

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
)

// DefaultIgnore is used when no -ignore flag is given. Google issues these
// certificates to measure CT logs' merge delay; they are test traffic.
var DefaultIgnore = []string{"issuer_cn=Merge Delay Intermediate 1"}

// ignoreFields are the fields an -ignore rule can match. Each returns the
// row's values for that field; a rule matches if any of them equals its
// value. reg_domain is compared without regard to case, the rest exactly.
var ignoreFields = map[string]func(r *Row) []string{
	"issuer_cn":  func(r *Row) []string { return []string{r.IssuerCN} },
	"ca_owner":   func(r *Row) []string { return []string{r.CAOwner} },
	"subject_cn": func(r *Row) []string { return []string{r.SubjectCN} },
	"subject_o":  func(r *Row) []string { return []string{r.SubjectO} },
	"ct_log_url": func(r *Row) []string { return []string{r.CTLogURL} },
	"reg_domain": func(r *Row) []string { return r.RegDomains },
}

// IgnoreFlagUsage describes the -ignore flag.
const IgnoreFlagUsage = "ignore certificates where `field=value`; repeat for more rules, none for no rules " +
	"(fields: issuer_cn, ca_owner, subject_cn, subject_o, ct_log_url, reg_domain)"

// IgnoreRule is one field=value rule.
type IgnoreRule struct {
	field, value string
	values       func(r *Row) []string
	count        *atomic.Int64 // certificates ignored by this rule
}

func (r IgnoreRule) String() string { return r.field + "=" + r.value }

// Count is how many certificates the rule has ignored.
func (r IgnoreRule) Count() int64 { return r.count.Load() }

// IgnoreRules implements flag.Value for the repeatable -ignore flag. The
// first -ignore given replaces the default rules; "-ignore none" leaves
// none.
type IgnoreRules struct {
	rules []IgnoreRule
	set   bool // an -ignore flag was given
}

// NewIgnoreRules returns the default rules, which the first -ignore flag
// replaces.
func NewIgnoreRules() *IgnoreRules {
	ir := &IgnoreRules{}
	for _, d := range DefaultIgnore {
		if err := ir.Set(d); err != nil {
			panic(err)
		}
	}

	ir.set = false

	return ir
}

// Rules returns the rules in force.
func (ir *IgnoreRules) Rules() []IgnoreRule { return ir.rules }

func (ir *IgnoreRules) String() string {
	if ir == nil {
		return ""
	}

	s := make([]string, len(ir.rules))
	for i, r := range ir.rules {
		s[i] = r.String()
	}

	return strings.Join(s, ", ")
}

func (ir *IgnoreRules) Set(v string) error {
	if !ir.set {
		ir.rules, ir.set = nil, true
	}

	if v == "none" {
		return nil
	}

	field, value, ok := strings.Cut(v, "=")
	field = strings.TrimSpace(field)

	values, known := ignoreFields[field]
	if !ok || !known || value == "" {
		fields := make([]string, 0, len(ignoreFields))
		for f := range ignoreFields {
			fields = append(fields, f)
		}

		slices.Sort(fields)

		return fmt.Errorf("want field=value with field one of %s, or none", strings.Join(fields, ", "))
	}

	if field == "reg_domain" {
		value = strings.ToLower(value)
	}

	ir.rules = append(ir.rules, IgnoreRule{field: field, value: value, values: values, count: new(atomic.Int64)})

	return nil
}

// Match reports whether r matches a rule, and counts it against the first
// rule it matches.
func (ir *IgnoreRules) Match(r *Row) bool {
	if ir == nil {
		return false
	}

	for _, rule := range ir.rules {
		for _, v := range rule.values(r) {
			if rule.field == "reg_domain" {
				v = strings.ToLower(v)
			}

			if v == rule.value {
				rule.count.Add(1)
				return true
			}
		}
	}

	return false
}
