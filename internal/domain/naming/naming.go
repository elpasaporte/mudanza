// Package naming turns what an export says about an account into the name of
// a gopass entry, following the layout pasaporte-android and puente read:
// websites/<domain>/<username> for a login and passkeys/<rp-id>/<account> for
// a passkey.
package naming

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"unicode"
)

const (
	// DefaultPrefix is the folder logins go to.
	DefaultPrefix = "websites"
	// PasskeyPrefix is the folder passkeys go to, gopass's default
	// passkey.prefix.
	PasskeyPrefix = "passkeys"
	// NoUsername is the last element of a login that has no username.
	NoUsername = "account"
	// NoSite is the middle element of a login that has neither a URL nor a
	// title.
	NoSite = "untitled"

	androidScheme = "android"
	wwwPrefix     = "www."
	// maxNameLen is gopass's limit in bytes for a name made from a user.
	maxNameLen = 100
	// credentialIDLen is the length of the credential IDs gopass makes.
	credentialIDLen = 32
)

// Site returns the domain a URL belongs to: the host in lower case, without
// "www." and without a port. An Android app link
// (android://<hash>@<package>/) gives the package name. An address without a
// scheme is read as https. An empty string means there is no usable host.
func Site(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	host := strings.ToLower(u.Hostname())
	if u.Scheme != androidScheme {
		host = strings.TrimPrefix(host, wwwPrefix)
	}

	return Segment(host)
}

// Login returns the entry name of a login: <prefix>/<site>/<username>. The
// site comes from the URL; without one, from the title in lower case with
// dashes for spaces, the way a site with no stable domain is named.
func Login(prefix, rawURL, title, username string) string {
	site := Site(rawURL)
	if site == "" {
		site = Segment(strings.Join(strings.Fields(strings.ToLower(title)), "-"))
	}

	if site == "" {
		site = NoSite
	}

	user := Segment(username)
	if user == "" {
		user = NoUsername
	}

	return join(prefix, site, user)
}

// Passkey returns the entry name of a passkey: passkeys/<rp-id>/<account>,
// with the account named as gopass names it.
func Passkey(rpID, userName, displayName string, credentialID []byte) string {
	return join(PasskeyPrefix, strings.ToLower(rpID), passkeyAccount(userName, displayName, credentialID))
}

// passkeyAccount is gopass's accountName: the user name, else the display
// name, else the credential ID in base64url, hashed when it is longer than
// the IDs gopass makes.
func passkeyAccount(userName, displayName string, credentialID []byte) string {
	for _, candidate := range []string{userName, displayName} {
		if name := Segment(candidate); name != "" {
			return name
		}
	}

	if len(credentialID) > credentialIDLen {
		sum := sha256.Sum256(credentialID)

		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	return base64.RawURLEncoding.EncodeToString(credentialID)
}

// Segment is gopass's sanitizeName (pkg/passkey, gopass 1.17.6): text that is
// safe as one element of an entry name on every platform, or an empty string
// when nothing usable is left.
func Segment(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '/' || r == '\\':
			return '_'
		case strings.ContainsRune(`<>:"|?*`, r):
			// reserved in file names on Windows
			return '_'
		case unicode.IsControl(r) || !unicode.IsPrint(r):
			return -1
		case unicode.IsSpace(r):
			return ' '
		default:
			return r
		}
	}, s)

	if len(s) > maxNameLen {
		s = strings.ToValidUTF8(s[:maxNameLen], "")
	}

	// Leading dots would hide the entry or, as "..", leave the folder.
	// Windows does not allow trailing dots and spaces.
	s = strings.TrimLeft(s, ". ")
	s = strings.TrimRight(s, ". ")

	// Windows reserves the names of devices, with any extension.
	device, _, _ := strings.Cut(strings.ToUpper(s), ".")
	switch strings.TrimRight(device, " ") {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		s = "_" + s
	}

	return s
}

// Prefix cleans a folder given on the command line: no slashes around it and
// each element sanitized. An empty result means the default.
func Prefix(raw string) string {
	var parts []string

	for part := range strings.SplitSeq(raw, "/") {
		if s := Segment(part); s != "" {
			parts = append(parts, s)
		}
	}

	if len(parts) == 0 {
		return DefaultPrefix
	}

	return strings.Join(parts, "/")
}

func join(parts ...string) string {
	return strings.Join(parts, "/")
}
