// Package entry holds what an import reads and what it writes: logins and
// passkeys taken from an export, and the gopass entries made of them.
//
// A login is written in gopass's key-value shape, which pasaporte-android and
// puente read: the password on the first line, then url and username, then
// the export's other fields as "key: value" lines, then the otpauth:// line,
// then the notes. A passkey entry has an empty first line and one
// "passkey: <json>" line per passkey, as gopass 1.17.6 writes it.
package entry

import (
	"bytes"
	"cmp"
	"slices"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/naming"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

// Kind tells a login entry from a passkey entry.
type Kind string

const (
	// KindLogin is a password, its account and its one-time code.
	KindLogin Kind = "login"
	// KindPasskey is the passkeys of one account at one site.
	KindPasskey Kind = "passkey"
)

const (
	keyURL      = "url"
	keyUsername = "username"
	keyPasskey  = "passkey"
	separator   = ": "
)

// Field is a custom field of an export.
type Field struct {
	Key   string
	Value secret.Bytes
}

// Login is one account of an export.
type Login struct {
	// Title is the item's name in the export. It names the item in a report
	// and, without a URL, the folder of the entry.
	Title    string
	URL      string
	Username string
	Password secret.Bytes
	// OTP is an otpauth:// URI.
	OTP    secret.Bytes
	Fields []Field
	Notes  secret.Bytes
}

// Wipe clears the secrets of the login.
func (l *Login) Wipe() {
	secret.Wipe(l.Password, l.OTP, l.Notes)

	for _, f := range l.Fields {
		f.Value.Wipe()
	}
}

// Empty reports whether the login holds nothing worth an entry.
func (l *Login) Empty() bool {
	return l.Password.Blank() && l.OTP.Blank() && l.Notes.Blank() && l.Username == "" &&
		!slices.ContainsFunc(l.Fields, func(f Field) bool { return !f.Value.Blank() })
}

// Problem returns why the login cannot be written, or an empty string.
func (l *Login) Problem() string {
	if bytes.ContainsAny(l.Password, "\r\n") {
		return "the password has a line break, and gopass keeps the password on one line"
	}

	if strings.ContainsAny(l.URL+l.Username, "\r\n") {
		return "the URL or the username has a line break"
	}

	return ""
}

// Text returns the plaintext of the login's entry, a new buffer the caller
// wipes.
func (l *Login) Text() secret.Bytes {
	out := secret.Append(nil, l.Password)
	out = secret.AppendByte(out, '\n')

	if l.URL != "" {
		out = line(out, keyURL, []byte(l.URL))
	}

	if l.Username != "" {
		out = line(out, keyUsername, []byte(l.Username))
	}

	var long []Field

	for _, f := range l.Fields {
		if f.Value.Blank() {
			continue
		}

		if bytes.ContainsAny(f.Value, "\r\n") {
			long = append(long, f)

			continue
		}

		out = line(out, Key(f.Key), f.Value)
	}

	if !l.OTP.Blank() {
		out = secret.Append(out, bytes.TrimSpace(l.OTP))
		out = secret.AppendByte(out, '\n')
	}

	if notes := bytes.Trim(l.Notes, "\r\n"); len(notes) > 0 {
		out = secret.Append(out, notes)
		out = secret.AppendByte(out, '\n')
	}

	// A value of several lines has no key-value form: it goes after the
	// notes, below its key.
	for _, f := range long {
		out = secret.Append(out, Key(f.Key)+":\n")
		out = secret.Append(out, bytes.Trim(f.Value, "\r\n"))
		out = secret.AppendByte(out, '\n')
	}

	return out
}

// Key makes a field name a key gopass reads back as the same key: trimmed,
// one line, no colon, in lower case, with dashes for spaces.
func Key(name string) string {
	key := strings.Join(strings.Fields(strings.ToLower(name)), "-")
	key = strings.ReplaceAll(key, ":", "-")

	return cmp.Or(key, "field")
}

func line(out secret.Bytes, key string, value []byte) secret.Bytes {
	out = secret.Append(out, key+separator)
	out = secret.Append(out, value)

	return secret.AppendByte(out, '\n')
}

// Passkey is one passkey of an export, converted to gopass's line.
type Passkey struct {
	// Title is the item's name in the export.
	Title string
	// Name is the entry the passkey goes to, passkeys/<rp-id>/<account>.
	Name string
	// Line is the JSON of the "passkey:" line.
	Line secret.Bytes
}

// Skipped is an item of the export that is not imported, and why.
type Skipped struct {
	Title  string
	Reason string
}

// Import is what an importer read from an export.
type Import struct {
	Logins   []Login
	Passkeys []Passkey
	Skipped  []Skipped
}

// Skip records an item that is not imported.
func (i *Import) Skip(title, reason string) {
	i.Skipped = append(i.Skipped, Skipped{Title: title, Reason: reason})
}

// Wipe clears every secret the import holds.
func (i *Import) Wipe() {
	for n := range i.Logins {
		i.Logins[n].Wipe()
	}

	for _, p := range i.Passkeys {
		p.Line.Wipe()
	}
}

// Entry is one gopass entry to write.
type Entry struct {
	Name string
	Kind Kind
	// Titles are the export's items the entry comes from.
	Titles []string
	Body   secret.Bytes
}

// Entries turns the import into entries: each login below prefix, and the
// passkeys of one account together in one entry, in the order of the
// export. Logins that cannot be written or hold nothing are added to the
// import's skipped items. The caller wipes the bodies.
func (i *Import) Entries(prefix string) []Entry {
	out := make([]Entry, 0, len(i.Logins)+len(i.Passkeys))

	for n := range i.Logins {
		l := &i.Logins[n]

		if problem := l.Problem(); problem != "" {
			i.Skip(l.Title, problem)

			continue
		}

		if l.Empty() {
			i.Skip(l.Title, "it holds no password, username, one-time code or notes")

			continue
		}

		out = append(out, Entry{
			Name:   naming.Login(prefix, l.URL, l.Title, l.Username),
			Kind:   KindLogin,
			Titles: []string{l.Title},
			Body:   l.Text(),
		})
	}

	return append(out, i.passkeyEntries()...)
}

// passkeyEntries groups the passkeys by entry name, as gopass keeps every
// passkey of an account in one entry.
func (i *Import) passkeyEntries() []Entry {
	var out []Entry

	index := map[string]int{}

	for _, p := range i.Passkeys {
		n, ok := index[p.Name]
		if !ok {
			n = len(out)
			index[p.Name] = n
			out = append(out, Entry{Name: p.Name, Kind: KindPasskey, Titles: nil, Body: secret.AppendByte(nil, '\n')})
		}

		e := &out[n]
		if !slices.Contains(e.Titles, p.Title) {
			e.Titles = append(e.Titles, p.Title)
		}

		e.Body = secret.Append(e.Body, keyPasskey+separator)
		e.Body = secret.Append(e.Body, p.Line)
		e.Body = secret.AppendByte(e.Body, '\n')
	}

	return out
}
