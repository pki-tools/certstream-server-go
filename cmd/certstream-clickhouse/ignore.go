package main

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
)

// defaultIgnore is used when no -ignore flag is given. Google issues these
// certificates to measure CT logs' merge delay; they are test traffic.
var defaultIgnore = []string{"issuer_cn=Merge Delay Intermediate 1"}

// ignoreFields are the fields an -ignore rule can match. Each returns the
// row's values for that field; a rule matches if any of them equals its
// value. reg_domain is compared without regard to case, the rest exactly.
var ignoreFields = map[string]func(r *row) []string{
	"issuer_cn":  func(r *row) []string { return []string{r.IssuerCN} },
	"ca_owner":   func(r *row) []string { return []string{r.CAOwner} },
	"subject_cn": func(r *row) []string { return []string{r.SubjectCN} },
	"subject_o":  func(r *row) []string { return []string{r.SubjectO} },
	"ct_log_url": func(r *row) []string { return []string{r.CTLogURL} },
	"reg_domain": func(r *row) []string { return r.RegDomains },
}

type ignoreRule struct {
	field, value string
	values       func(r *row) []string
	count        *atomic.Int64 // certificates ignored by this rule
}

func (r ignoreRule) String() string { return r.field + "=" + r.value }

// ignoreRules implements flag.Value for the repeatable -ignore flag. The
// first -ignore given replaces the default rules; "-ignore none" leaves
// none.
type ignoreRules struct {
	rules []ignoreRule
	set   bool // an -ignore flag was given
}

func (ir *ignoreRules) String() string {
	if ir == nil {
		return ""
	}

	s := make([]string, len(ir.rules))
	for i, r := range ir.rules {
		s[i] = r.String()
	}

	return strings.Join(s, ", ")
}

func (ir *ignoreRules) Set(v string) error {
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

	ir.rules = append(ir.rules, ignoreRule{field: field, value: value, values: values, count: new(atomic.Int64)})

	return nil
}

// newIgnoreRules returns the default rules, which the first -ignore flag
// replaces.
func newIgnoreRules() *ignoreRules {
	ir := &ignoreRules{}
	for _, d := range defaultIgnore {
		if err := ir.Set(d); err != nil {
			panic(err)
		}
	}

	ir.set = false

	return ir
}

// match reports whether r matches a rule, and counts it against the first
// rule it matches.
func (ir *ignoreRules) match(r *row) bool {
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

// promLabel escapes s for use as a Prometheus label value.
func promLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}
