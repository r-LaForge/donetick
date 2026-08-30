package auth

import "testing"

func TestEmailAllowlistDisabledWhenEmpty(t *testing.T) {
	for _, raw := range []string{"", "   ", ",, ;"} {
		a := NewEmailAllowlist(raw)
		if a.Enabled() {
			t.Fatalf("expected allowlist disabled for %q", raw)
		}
		if !a.IsAllowed("anyone@example.com") || !a.IsAllowed("") {
			t.Fatalf("disabled allowlist should permit everything (%q)", raw)
		}
	}
}

func TestEmailAllowlistMatching(t *testing.T) {
	a := NewEmailAllowlist("Alice@Example.com, bob@other.org;@corp.net *@team.io")
	if !a.Enabled() {
		t.Fatal("expected allowlist enabled")
	}

	allowed := []string{
		"alice@example.com",
		"ALICE@EXAMPLE.COM",
		"  alice@example.com  ",
		"bob@other.org",
		"anyone@corp.net",
		"someone@team.io",
	}
	for _, e := range allowed {
		if !a.IsAllowed(e) {
			t.Errorf("expected %q to be allowed", e)
		}
	}

	denied := []string{
		"",
		"mallory@example.org",
		"alice@example.com.evil.com",
		"bob@corp.net.attacker.io",
		"nodomain",
		"trailing@",
		"@corp.net",
	}
	for _, e := range denied {
		if a.IsAllowed(e) {
			t.Errorf("expected %q to be denied", e)
		}
	}
}

func TestEmailAllowlistNewlineSeparated(t *testing.T) {
	a := NewEmailAllowlist("alice@example.com\nbob@example.com\n")
	if a.Entries() != 2 {
		t.Fatalf("expected 2 entries, got %d", a.Entries())
	}
	if !a.IsAllowed("bob@example.com") {
		t.Error("expected newline-separated entry to be allowed")
	}
}
