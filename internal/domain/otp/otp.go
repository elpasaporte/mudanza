// Package otp turns the one-time-code seed of an export into the otpauth://
// URI gopass, pasaporte-android and puente read from an entry.
package otp

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

// Scheme starts every URI this package makes or keeps.
const Scheme = "otpauth://"

const (
	defaultDigits    = 6
	defaultPeriod    = 30
	defaultAlgorithm = "SHA1"
)

// Params are the settings of a TOTP seed given as a bare secret. A zero
// value means the default: 6 digits, 30 seconds, SHA1.
type Params struct {
	Issuer    string
	Account   string
	Algorithm string
	Digits    int
	Period    int
}

// URI returns the otpauth:// URI of value, a new copy the caller wipes. A
// value that is a URI already is kept as it is; a base32 secret, with or
// without spaces and in any case, is wrapped in a TOTP URI with params. The
// second result is false when value is neither.
func URI(value secret.Bytes, params Params) (secret.Bytes, bool) {
	trimmed := bytes.TrimSpace(value)
	if bytes.HasPrefix(bytes.ToLower(trimmed), []byte(Scheme)) {
		return secret.Bytes(trimmed).Clone(), true
	}

	seed := base32Seed(trimmed)
	if seed == nil {
		return nil, false
	}

	defer seed.Wipe()

	label := url.PathEscape(params.Account)
	if params.Issuer != "" {
		label = url.PathEscape(params.Issuer) + ":" + label
	}

	out := secret.Append(nil, Scheme+"totp/"+label+"?secret=")
	out = secret.Append(out, seed)

	if q := query(params); q != "" {
		out = secret.AppendByte(out, '&')
		out = secret.Append(out, q)
	}

	return out, true
}

// query returns the parameters that differ from the defaults, encoded.
func query(params Params) string {
	q := url.Values{}
	if params.Issuer != "" {
		q.Set("issuer", params.Issuer)
	}

	if alg := strings.ToUpper(params.Algorithm); alg != "" && alg != defaultAlgorithm {
		q.Set("algorithm", alg)
	}

	if params.Digits > 0 && params.Digits != defaultDigits {
		q.Set("digits", strconv.Itoa(params.Digits))
	}

	if params.Period > 0 && params.Period != defaultPeriod {
		q.Set("period", strconv.Itoa(params.Period))
	}

	return q.Encode()
}

// base32Seed returns the secret in upper case without spaces or padding, or
// nil when it is not base32.
func base32Seed(value []byte) secret.Bytes {
	var out secret.Bytes

	for _, c := range value {
		if c == ' ' || c == '-' || c == '=' {
			continue
		}

		upper, ok := base32Char(c)
		if !ok {
			out.Wipe()

			return nil
		}

		out = secret.AppendByte(out, upper)
	}

	if len(out) == 0 {
		return nil
	}

	return out
}

// base32Char returns c in upper case, and false when it is not a base32
// character.
func base32Char(c byte) (byte, bool) {
	switch {
	case c >= 'a' && c <= 'z':
		return c - 'a' + 'A', true
	case c >= 'A' && c <= 'Z', c >= '2' && c <= '7':
		return c, true
	default:
		return 0, false
	}
}
