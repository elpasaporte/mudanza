package passkey_test

import (
	"errors"
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/secret"
	"github.com/elpasaporte/mudanza/internal/infra/passkey"
)

func TestFromCXFNotAPasskey(t *testing.T) {
	t.Parallel()

	_, err := passkey.FromCXF([]byte(`{"type":"basic-auth"}`), "x", 0)
	if !errors.Is(err, passkey.ErrNotPasskey) {
		t.Errorf("err = %v", err)
	}
}

// notBase64 is a key value that is not base64url.
const notBase64 = "not base64!"

func TestFromBitwardenRefuses(t *testing.T) {
	t.Parallel()

	guid := "00112233-4455-6677-8899-aabbccddeeff"

	//nolint:gosec // made-up passkeys that fail, not credentials
	for want, p := range map[error]passkey.Bitwarden{
		passkey.ErrCounter:      {CredentialID: guid, Counter: "3"},
		passkey.ErrCredentialID: {CredentialID: "0011"},
		passkey.ErrKey:          {CredentialID: "b64.AAEC", KeyValue: secret.Bytes(notBase64)},
	} {
		if _, err := passkey.FromBitwarden(&p, "x", 0); !errors.Is(err, want) {
			t.Errorf("%+v: err = %v, want %v", p, err, want)
		}
	}
}
