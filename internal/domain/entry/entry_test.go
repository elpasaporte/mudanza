package entry_test

import (
	"slices"
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

func login() entry.Login {
	return entry.Login{
		Title:    "Example",
		URL:      "https://www.example.com/login",
		Username: "alice@example.com",
		Password: secret.Bytes("hunter2"),
		OTP:      secret.Bytes("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP"),
		Fields: []entry.Field{
			{Key: "Security Question", Value: secret.Bytes("blue")},
			{Key: "empty", Value: secret.Bytes(" ")},
			{Key: "recovery: codes", Value: secret.Bytes("one\ntwo\n")},
		},
		Notes: secret.Bytes("first line\nsecond line\n\n"),
	}
}

func TestText(t *testing.T) {
	t.Parallel()

	l := login()
	want := "hunter2\n" +
		"url: https://www.example.com/login\n" +
		"username: alice@example.com\n" +
		"security-question: blue\n" +
		"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\n" +
		"first line\nsecond line\n" +
		"recovery--codes:\none\ntwo\n"

	if got := l.Text(); string(got) != want {
		t.Errorf("Text =\n%s\nwant\n%s", got, want)
	}

	bare := entry.Login{Title: "x", Password: secret.Bytes("pw")}
	if got := bare.Text(); string(got) != "pw\n" {
		t.Errorf("bare Text = %q", got)
	}
}

func TestWipe(t *testing.T) {
	t.Parallel()

	l := login()
	pw, field := l.Password, l.Fields[0].Value
	l.Wipe()

	if string(pw) != "\x00\x00\x00\x00\x00\x00\x00" || string(field) != "\x00\x00\x00\x00" {
		t.Errorf("Wipe left %q %q", pw, field)
	}
}

func TestEntries(t *testing.T) {
	t.Parallel()

	imp := entry.Import{
		Logins: []entry.Login{
			login(),
			{Title: "Nothing"},
			{Title: "Broken", Password: secret.Bytes("a\nb")},
			{Title: "Only a field", Fields: []entry.Field{{Key: "pin", Value: secret.Bytes("1234")}}},
		},
		Passkeys: []entry.Passkey{
			{Title: "Example", Name: "passkeys/example.com/alice", Line: secret.Bytes(`{"n":1}`)},
			{Title: "Other", Name: "passkeys/other.example/bob", Line: secret.Bytes(`{"n":2}`)},
			{Title: "Example 2", Name: "passkeys/example.com/alice", Line: secret.Bytes(`{"n":3}`)},
		},
	}

	entries := imp.Entries("websites")

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name)
	}

	want := []string{
		"websites/example.com/alice@example.com",
		"websites/only-a-field/account",
		"passkeys/example.com/alice",
		"passkeys/other.example/bob",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("names = %q, want %q", names, want)
	}

	alice := entries[2]
	if alice.Kind != entry.KindPasskey || !slices.Equal(alice.Titles, []string{"Example", "Example 2"}) {
		t.Errorf("passkey entry = %+v", alice)
	}

	if string(alice.Body) != "\npasskey: {\"n\":1}\npasskey: {\"n\":3}\n" {
		t.Errorf("passkey body = %q", alice.Body)
	}

	if len(imp.Skipped) != 2 || imp.Skipped[0].Title != "Nothing" || imp.Skipped[1].Title != "Broken" {
		t.Errorf("skipped = %+v", imp.Skipped)
	}

	imp.Wipe()

	if string(imp.Passkeys[0].Line) != "\x00\x00\x00\x00\x00\x00\x00" {
		t.Errorf("Import.Wipe left %q", imp.Passkeys[0].Line)
	}
}

func TestKey(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"  Account  ID ": "account-id", "a:b": "a-b", " ": "field"} {
		if got := entry.Key(in); got != want {
			t.Errorf("Key(%q) = %q, want %q", in, got, want)
		}
	}
}
