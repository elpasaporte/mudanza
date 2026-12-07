package importer_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/gopasspw/gopass/pkg/passkey"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/infra/importer"
)

// vectorsFile is formato's vectors (github.com/elpasaporte/formato, commit
// f3f959d), copied unchanged. Their keys are public test keys that anyone can
// derive again.
const vectorsFile = "testdata/gopass-1.17.6.json"

// vector holds the members of a formato vector this test reads.
type vector struct {
	Line             string `json:"line"`
	PrivateKey       string `json:"privateKey"`
	PublicKey        string `json:"publicKey"`
	Secret           string `json:"secret"`
	AttestedAuthData string `json:"attestedAuthData"`
	ClientDataJSON   string `json:"clientDataJSON"`
	AssertAuthData   string `json:"assertAuthData"`
	Signature        string `json:"signature"`
}

// line holds the members of a passkey line that a CXF passkey carries too.
type line struct {
	RPID            string `json:"rpId"`
	UserName        string `json:"userName"`
	UserDisplayName string `json:"userDisplayName"`
	UserHandle      string `json:"userHandle"`
	CredentialID    string `json:"credentialId"`
}

func vectors(t *testing.T) map[string]vector {
	t.Helper()

	data, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}

	var v map[string]vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}

	if len(v) != 3 {
		t.Fatalf("%d algorithms in the vectors", len(v))
	}

	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

// created is the creation date of formato's fixed passkeys.
func created() time.Time {
	return time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
}

// cxfOf is a CXF document that holds the vector's passkey, as another
// provider would export it.
func cxfOf(t *testing.T, v vector) []byte {
	t.Helper()

	var l line
	if err := json.Unmarshal([]byte(v.Line), &l); err != nil {
		t.Fatal(err)
	}

	credential := map[string]string{
		"type":            "passkey",
		"credentialId":    l.CredentialID,
		"rpId":            l.RPID,
		"username":        l.UserName,
		"userDisplayName": l.UserDisplayName,
		"userHandle":      l.UserHandle,
		"key":             base64.RawURLEncoding.EncodeToString(unhex(t, v.PrivateKey)),
	}

	return document(t, []item{{Title: "Example", CreationAt: created().Unix(), Credentials: []any{credential}}})
}

// bitwardenOf is a Bitwarden export that holds the vector's passkey.
func bitwardenOf(t *testing.T, v vector) []byte {
	t.Helper()

	var l line
	if err := json.Unmarshal([]byte(v.Line), &l); err != nil {
		t.Fatal(err)
	}

	fido := map[string]string{
		"credentialId":    "b64." + l.CredentialID,
		"keyType":         "public-key",
		"keyValue":        base64.RawURLEncoding.EncodeToString(unhex(t, v.PrivateKey)),
		"rpId":            l.RPID,
		"userHandle":      l.UserHandle,
		"userName":        l.UserName,
		"counter":         "0",
		"userDisplayName": l.UserDisplayName,
		"discoverable":    "true",
		"creationDate":    created().Format(time.RFC3339),
	}

	data, err := json.Marshal(map[string]any{
		"encrypted": false,
		"items": []any{map[string]any{
			"type":         1,
			"name":         "Example",
			"creationDate": created().Format(time.RFC3339),
			"login":        map[string]any{"uris": []any{}, "fido2Credentials": []any{fido}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// TestVectorsRoundTrip imports formato's passkeys from CXF and from Bitwarden
// and checks the entry against what gopass writes, then uses the imported
// passkey the way formato's tests check gopass: the authenticator data must
// match, and the signature must verify with the vector's public key.
func TestVectorsRoundTrip(t *testing.T) {
	t.Parallel()

	for alg, v := range vectors(t) {
		for format, read := range map[string]func() (*entry.Import, error){
			"cxf":       func() (*entry.Import, error) { return importer.CXF(cxfOf(t, v)) },
			"bitwarden": func() (*entry.Import, error) { return importer.Bitwarden(bitwardenOf(t, v)) },
		} {
			t.Run(alg+"/"+format, func(t *testing.T) {
				t.Parallel()

				imp, err := read()
				if err != nil {
					t.Fatal(err)
				}

				entries := imp.Entries("websites")
				if len(entries) != 1 || len(imp.Skipped) != 0 {
					t.Fatalf("entries %+v, skipped %+v", entries, imp.Skipped)
				}

				got := entries[0]
				if got.Name != "passkeys/example.com/alice" || got.Kind != entry.KindPasskey {
					t.Errorf("entry %q of kind %s", got.Name, got.Kind)
				}

				if string(got.Body) != v.Secret {
					t.Errorf("body\n got %q\nwant %q", got.Body, v.Secret)
				}

				if string(imp.Passkeys[0].Line) != v.Line {
					t.Errorf("line\n got %s\nwant %s", imp.Passkeys[0].Line, v.Line)
				}

				check(t, alg, imp.Passkeys[0].Line, v)
			})
		}
	}
}

// check signs with the imported passkey and verifies as a Relying Party does.
func check(t *testing.T, alg string, encoded []byte, v vector) {
	t.Helper()

	cred, err := passkey.Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}

	registers(t, cred, v)

	consent := passkey.Consent{Present: true, Verified: true}
	clientData := []byte(v.ClientDataJSON)
	hash := sha256.Sum256(clientData)

	assertion, err := cred.Assert(hash[:], consent)
	if err != nil {
		t.Fatal(err)
	}

	if hex.EncodeToString(assertion.AuthenticatorData) != v.AssertAuthData {
		t.Errorf("assertion authenticator data %x", assertion.AuthenticatorData)
	}

	if !verifies(t, unhex(t, v.PublicKey), assertion.AuthenticatorData, clientData, assertion.Signature) {
		t.Error("the signature does not verify")
	}

	// Ed25519 and RSA PKCS#1 v1.5 signatures are deterministic.
	if alg != "ES256" && hex.EncodeToString(assertion.Signature) != v.Signature {
		t.Errorf("signature %x differs from gopass's", assertion.Signature)
	}
}

// registers checks the public key and the authenticator data of a
// registration against gopass's.
func registers(t *testing.T, cred *passkey.Credential, v vector) {
	t.Helper()

	public, err := cred.PublicKey()
	if err != nil || hex.EncodeToString(public) != v.PublicKey {
		t.Errorf("public key %x, %v", public, err)
	}

	att, err := cred.Attest(passkey.Consent{Present: true, Verified: true})
	if err != nil || hex.EncodeToString(att.AuthenticatorData) != v.AttestedAuthData {
		t.Errorf("attested authenticator data %v", err)
	}
}

// verifies checks a WebAuthn assertion signature, as formato's tests do.
func verifies(t *testing.T, spki, authData, clientData, sig []byte) bool {
	t.Helper()

	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}

	hash := sha256.Sum256(clientData)
	signed := append(bytes.Clone(authData), hash[:]...)
	digest := sha256.Sum256(signed)

	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, digest[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(key, signed, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) == nil
	default:
		t.Fatalf("unexpected public key %T", pub)

		return false
	}
}
