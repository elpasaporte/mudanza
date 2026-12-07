package naming_test

import (
	"strings"
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/naming"
)

func TestSite(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]string{
		"https://www.Example.com:8443/login?x=1": "example.com",
		"example.org/path":                       "example.org",
		"http://sub.example.net":                 "sub.example.net",
		"android://hash==@com.example.app/":      "com.example.app",
		"android://com.example.www":              "com.example.www",
		"":                                       "",
		"   ":                                    "",
		"https://":                               "",
		"http://[::1]:80/":                       "__1",
	} {
		if got := naming.Site(raw); got != want {
			t.Errorf("Site(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()

	cases := []struct{ url, title, user, want string }{
		{"https://www.example.com/", "Example", "alice@example.com", "websites/example.com/alice@example.com"},
		{"", "My Old  Forum", "bob", "websites/my-old-forum/bob"},
		{"https://example.com", "", "", "websites/example.com/account"},
		{"", "", "", "websites/untitled/account"},
		{"https://example.com", "", "a/b\\c:d", "websites/example.com/a_b_c_d"},
		{"https://example.com", "", "..", "websites/example.com/account"},
	}
	for _, c := range cases {
		if got := naming.Login(naming.DefaultPrefix, c.url, c.title, c.user); got != c.want {
			t.Errorf("Login(%q, %q, %q) = %q, want %q", c.url, c.title, c.user, got, c.want)
		}
	}
}

func TestPasskey(t *testing.T) {
	t.Parallel()

	if got := naming.Passkey("Example.COM", "alice", "Alice", nil); got != "passkeys/example.com/alice" {
		t.Errorf("by user name: %q", got)
	}

	if got := naming.Passkey("example.com", " ", "Alice A.", nil); got != "passkeys/example.com/Alice A" {
		t.Errorf("by display name: %q", got)
	}

	if got := naming.Passkey("example.com", "", "", []byte{0xfb, 0xff}); got != "passkeys/example.com/-_8" {
		t.Errorf("by credential ID: %q", got)
	}

	long := naming.Passkey("example.com", "", "", make([]byte, 64))
	if !strings.HasPrefix(long, "passkeys/example.com/") || len(long) != len("passkeys/example.com/")+43 {
		t.Errorf("by hashed credential ID: %q", long)
	}
}

func TestSegment(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"con":                     "_con",
		"LPT1.txt":                "_LPT1.txt",
		"a\tb\x00c":               "abc",
		"x<y>|z?*\"":              "x_y__z___",
		strings.Repeat("é", 60):   strings.Repeat("é", 50),
		" .hidden. ":              "hidden",
		"user name with  spaces ": "user name with  spaces",
	} {
		if got := naming.Segment(in); got != want {
			t.Errorf("Segment(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPrefix(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"":               "websites",
		"/":              "websites",
		"/imported/web/": "imported/web",
		"a//../b":        "a/b",
		"websites":       "websites",
	} {
		if got := naming.Prefix(in); got != want {
			t.Errorf("Prefix(%q) = %q, want %q", in, got, want)
		}
	}
}
