// Package secret holds the bytes of a secret: a password, a one-time-code
// seed, notes or a passkey line. They stay in byte slices, never strings, so
// that they can be cleared when they are no longer needed.
package secret

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
)

// Bytes is a secret value. The zero value is empty.
type Bytes []byte

// Wipe overwrites the bytes with zeros.
func (b Bytes) Wipe() {
	clear(b)
}

// Blank reports whether the value is empty or white space only.
func (b Bytes) Blank() bool {
	return len(bytes.TrimSpace(b)) == 0
}

// Clone returns a copy that the caller wipes on its own.
func (b Bytes) Clone() Bytes {
	if b == nil {
		return nil
	}

	return bytes.Clone(b)
}

// Trimmed returns the value without white space around it, as a new copy.
func (b Bytes) Trimmed() Bytes {
	return Bytes(bytes.TrimSpace(b)).Clone()
}

// UnmarshalJSON decodes a JSON string into bytes without making a Go string
// of it first. A JSON null is an empty value.
func (b *Bytes) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*b = nil

		return nil
	}

	out, err := jsontext.AppendUnquote(nil, data)
	if err != nil {
		clear(out)

		return fmt.Errorf("a secret must be a JSON string: %w", err)
	}

	*b = out

	return nil
}

// Wipe clears every value.
func Wipe(values ...Bytes) {
	for _, v := range values {
		v.Wipe()
	}
}

// growth is how much a buffer grows when Append runs out of room.
const growth = 2

// Append appends p to b like the built-in append, but clears the old array
// when it has to grow, so no stale copy of the secret is left behind.
func Append[P ~[]byte | ~string](b Bytes, p P) Bytes {
	if len(b)+len(p) > cap(b) {
		grown := make(Bytes, len(b), growth*(len(b)+len(p)))
		copy(grown, b)
		clear(b)
		b = grown
	}

	return append(b, p...)
}

// AppendByte appends one byte the way Append does.
func AppendByte(b Bytes, c byte) Bytes {
	return Append(b, []byte{c})
}
