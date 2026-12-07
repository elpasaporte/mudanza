// Package importer reads the exports of other password managers into logins
// and passkeys. Every reader takes the whole file as bytes and keeps secrets
// in byte slices; the caller wipes the file and the import afterwards.
package importer

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
)

// ErrFormat is returned for a format name mudanza does not know.
var ErrFormat = errors.New("unknown format")

// ErrNotExport is returned for a file that is not an export of the format.
var ErrNotExport = errors.New("not an export of this format")

// The field a one-time-code seed goes to when it is neither an otpauth://
// URI nor a base32 secret, such as Steam's steam:// codes.
const fieldOTP = "otp"

// The usual column and field names of a login.
const (
	nameURL      = "url"
	nameUsername = "username"
	namePassword = "password"
)

// Read reads one export.
type Read func(data []byte) (*entry.Import, error)

// Format is an export format mudanza reads.
type Format struct {
	Name  string
	Usage string
	Read  Read
}

// Formats are the formats mudanza reads, by name.
func Formats() []Format {
	return []Format{
		{Name: "bitwarden", Usage: "Bitwarden JSON export, unencrypted (logins, TOTP, passkeys)", Read: Bitwarden},
		{Name: "1password", Usage: "1Password 1PUX export (logins, passwords, TOTP)", Read: OnePassword},
		{Name: "apple", Usage: "Apple Passwords or Safari CSV export (logins, TOTP)", Read: Apple},
		{Name: "google", Usage: "Google Password Manager CSV export (logins)", Read: Google},
		{Name: "cxf", Usage: "FIDO Credential Exchange Format 1.x JSON, unencrypted (logins, TOTP, passkeys)", Read: CXF},
	}
}

// Names are the names of the formats.
func Names() []string {
	names := make([]string, 0, len(Formats()))
	for _, f := range Formats() {
		names = append(names, f.Name)
	}

	return names
}

// Lookup returns the format with the name.
func Lookup(name string) (Format, error) {
	i := slices.IndexFunc(Formats(), func(f Format) bool { return f.Name == name })
	if i < 0 {
		return Format{}, fmt.Errorf("%w %q: use one of %s", ErrFormat, name, strings.Join(Names(), ", "))
	}

	return Formats()[i], nil
}
