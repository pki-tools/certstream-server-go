package chcerts

import "testing"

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

func TestDedup(t *testing.T) {
	d := NewDedup(4) // two generations of two
	seen := func(serial byte) bool { _, dup := d.Seen([]byte{serial}); return dup }

	if seen(1) || seen(2) {
		t.Fatal("new serial numbers reported as seen")
	}

	if !seen(1) || !seen(2) {
		t.Fatal("repeat not detected")
	}

	// 1 and 2 are now the previous generation; 3 and 4 fill the current
	// one, which pushes 1 and 2 out.
	seen(3)
	if !seen(1) {
		t.Fatal("previous generation forgotten too early")
	}

	seen(4)
	if seen(1) {
		t.Fatal("serial number kept beyond the window")
	}

	// A failed insert forgets its serial numbers.
	key, _ := d.Seen([]byte{9})
	d.Forget([]uint64{key})
	if seen(9) {
		t.Fatal("forgotten serial number still reported as seen")
	}

	off := NewDedup(0)
	_, dup1 := off.Seen([]byte{1})
	_, dup2 := off.Seen([]byte{1})
	if dup1 || dup2 || off.Size() != 0 {
		t.Fatal("disabled filter dropped a row")
	}
}

func TestIgnoreRules(t *testing.T) {
	ir := NewIgnoreRules()
	if got := ir.String(); got != "issuer_cn=Merge Delay Intermediate 1" {
		t.Fatalf("default rules = %q", got)
	}

	merge := &Row{IssuerCN: "Merge Delay Intermediate 1"}
	other := &Row{IssuerCN: "R11", RegDomains: []string{"example.com"}}

	if !ir.Match(merge) || ir.Match(other) {
		t.Fatal("default rule matched wrongly")
	}

	if ir.Rules()[0].Count() != 1 {
		t.Fatalf("rule count = %d, want 1", ir.Rules()[0].Count())
	}

	// The first -ignore replaces the defaults; later ones add to it.
	if err := ir.Set("ca_owner=Test CA"); err != nil {
		t.Fatal(err)
	}

	if err := ir.Set("reg_domain=Example.COM"); err != nil {
		t.Fatal(err)
	}

	if ir.Match(merge) {
		t.Error("default rule still applied after -ignore was given")
	}

	if !ir.Match(other) {
		t.Error("reg_domain rule did not match, ignoring case")
	}

	if !ir.Match(&Row{CAOwner: "Test CA"}) || ir.Match(&Row{CAOwner: "test ca"}) {
		t.Error("ca_owner must match exactly")
	}

	for _, bad := range []string{"issuer_cn", "nosuchfield=x", "issuer_cn=", "=x"} {
		if err := ir.Set(bad); err == nil {
			t.Errorf("Set(%q) accepted", bad)
		}
	}

	none := NewIgnoreRules()
	if err := none.Set("none"); err != nil || len(none.Rules()) != 0 || none.Match(merge) {
		t.Error("-ignore none should leave no rules")
	}

}
