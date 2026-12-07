package secret_test

import (
	"encoding/json"
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

func TestUnmarshalJSON(t *testing.T) {
	t.Parallel()

	var v struct {
		A secret.Bytes `json:"a"`
		B secret.Bytes `json:"b"`
		C secret.Bytes `json:"c"`
	}

	if err := json.Unmarshal([]byte(`{"a":"päss\n\"w\"","b":null}`), &v); err != nil {
		t.Fatal(err)
	}

	if string(v.A) != "päss\n\"w\"" || v.B != nil || v.C != nil {
		t.Errorf("decoded %q %q %q", v.A, v.B, v.C)
	}

	if err := json.Unmarshal([]byte(`{"a":1}`), &v); err == nil {
		t.Error("a number decoded as a secret")
	}
}

func TestAppendClearsWhatItOutgrows(t *testing.T) {
	t.Parallel()

	b := make(secret.Bytes, 0, 4)
	b = secret.Append(b, "abcd")
	old := b

	b = secret.Append(b, "ef")
	b = secret.AppendByte(b, 'g')

	if string(b) != "abcdefg" {
		t.Errorf("Append = %q", b)
	}

	if string(old) != "\x00\x00\x00\x00" {
		t.Errorf("the outgrown array still holds %q", old)
	}
}

func TestWipeAndBlank(t *testing.T) {
	t.Parallel()

	a, b := secret.Bytes("one"), secret.Bytes(" \n")
	if a.Blank() || !b.Blank() || !secret.Bytes(nil).Blank() {
		t.Error("Blank is wrong")
	}

	c := a.Clone()
	secret.Wipe(a, b)

	if string(a) != "\x00\x00\x00" || string(c) != "one" {
		t.Errorf("after Wipe %q, clone %q", a, c)
	}

	if string(secret.Bytes(" x ").Trimmed()) != "x" || secret.Bytes(nil).Clone() != nil {
		t.Error("Trimmed or Clone is wrong")
	}
}
