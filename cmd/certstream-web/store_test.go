package main

import (
	"testing"
	"time"
)

func TestSignIn(t *testing.T) {
	s, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := normalizeEmail("not an address"); err == nil {
		t.Error("bad address accepted")
	}

	email, _ := normalizeEmail("Alice <Alice@Example.COM>")
	if email != "alice@example.com" {
		t.Fatalf("normalizeEmail: %q", email)
	}

	if err := s.Invite(email, "test"); err != nil {
		t.Fatal(err)
	}

	tok, _ := s.NewLoginToken(email, time.Minute)

	if got, err := s.PeekLoginToken(tok); err != nil || got != email {
		t.Fatalf("peek: %q %v", got, err)
	}

	sess, got, err := s.UseLoginToken(tok, "test", time.Hour)
	if err != nil || got != email {
		t.Fatalf("use: %q %v", got, err)
	}

	if _, _, err := s.UseLoginToken(tok, "test", time.Hour); err == nil {
		t.Error("link used twice")
	}

	if u, err := s.SessionUser(sess); err != nil || u != email {
		t.Fatalf("session: %q %v", u, err)
	}

	if _, err := s.SessionUser(sess + "x"); err == nil {
		t.Error("wrong session accepted")
	}

	old, _ := s.NewLoginToken(email, -time.Second)
	if _, err := s.PeekLoginToken(old); err == nil {
		t.Error("expired link accepted")
	}

	unused, _ := s.NewLoginToken(email, time.Minute)

	if err := s.Revoke(email); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SessionUser(sess); err == nil {
		t.Error("session survived revoke")
	}

	if _, err := s.PeekLoginToken(unused); err == nil {
		t.Error("link survived revoke")
	}

	if ok, _ := s.activeUser(email); ok {
		t.Error("revoked user active")
	}

	_ = s.Invite(email, "test")
	if ok, _ := s.activeUser(email); !ok {
		t.Error("re-invited user not active")
	}

	if err := s.Revoke("nobody@example.com"); err == nil {
		t.Error("revoked unknown user")
	}

	if n, _ := s.recentLinks(email, time.Now().Add(-time.Hour)); n != 3 {
		t.Errorf("recentLinks: %d", n)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, time.Minute)
	if !l.allow("a") || !l.allow("a") || l.allow("a") || !l.allow("b") {
		t.Error("limiter")
	}
}

func TestXLSXHelpers(t *testing.T) {
	for i, want := range map[int]string{0: "A", 25: "Z", 26: "AA", 701: "ZZ", 702: "AAA"} {
		if got := colName(i); got != want {
			t.Errorf("colName(%d) = %s", i, got)
		}
	}

	if v, ok := excelDate("1970-01-02 12:00:00"); !ok || v != "25570.5" {
		t.Errorf("excelDate: %s %v", v, ok)
	}

	if kindOf("Nullable(UInt64)") != kindNumber || kindOf("DateTime('UTC')") != kindDate || kindOf("LowCardinality(String)") != kindText {
		t.Error("kindOf")
	}
}
