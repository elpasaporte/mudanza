package importer_test

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/infra/importer"
)

func read(t *testing.T, name string) []byte {
	t.Helper()

	data, err := os.ReadFile("testdata/" + name) //nolint:gosec // a fixture of this package
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// bodies maps each entry's name to its plaintext.
func bodies(t *testing.T, imp *entry.Import) map[string]string {
	t.Helper()

	out := map[string]string{}
	for _, e := range imp.Entries("websites") {
		if _, ok := out[e.Name]; ok {
			t.Errorf("two entries named %s", e.Name)
		}

		out[e.Name] = string(e.Body)
	}

	return out
}

func expect(t *testing.T, got, want map[string]string) {
	t.Helper()

	for name, body := range want {
		if got[name] != body {
			t.Errorf("%s:\n got %q\nwant %q", name, got[name], body)
		}
	}

	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected entry %s", name)
		}
	}
}

func skipped(imp *entry.Import) []string {
	out := make([]string, 0, len(imp.Skipped))
	for _, s := range imp.Skipped {
		out = append(out, s.Title)
	}

	return out
}

func TestApple(t *testing.T) {
	t.Parallel()

	imp, err := importer.Apple(read(t, "apple.csv"))
	if err != nil {
		t.Fatal(err)
	}

	expect(t, bodies(t, imp), map[string]string{
		"websites/example.com/alice@example.com": "correct-horse-1\nurl: https://www.example.com/\n" +
			"username: alice@example.com\n" +
			"otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example\n" +
			"Made up for the tests.\nSecond line.\n",
		"websites/shop.example.net/bob": "pa,ss\"2\nurl: https://shop.example.net/login\nusername: bob\n",
		"websites/router/admin":         "router-pass-3\nusername: admin\n",
	})
}

func TestGoogle(t *testing.T) {
	t.Parallel()

	imp, err := importer.Google(read(t, "google.csv"))
	if err != nil {
		t.Fatal(err)
	}

	expect(t, bodies(t, imp), map[string]string{
		"websites/accounts.example.com/carol": "google-pass-1\nurl: https://accounts.example.com/signin\nusername: carol\n",
		"websites/com.example.app/dave": "app-pass-2\nurl: android://Zm9vYmFy@com.example.app/\n" +
			"username: dave\na note\n",
	})
}

func TestCSVOfAnotherFormat(t *testing.T) {
	t.Parallel()

	if _, err := importer.Google(read(t, "apple.csv")); err != nil {
		t.Errorf("an Apple CSV has Google's columns too, err = %v", err)
	}

	if _, err := importer.Apple([]byte("a,b\n1,2\n")); !errors.Is(err, importer.ErrNotExport) {
		t.Errorf("err = %v", err)
	}
}

func TestBitwarden(t *testing.T) {
	t.Parallel()

	imp, err := importer.Bitwarden(read(t, "bitwarden.json"))
	if err != nil {
		t.Fatal(err)
	}

	expect(t, bodies(t, imp), map[string]string{
		"websites/example.com/alice@example.com": "bw-pass-1\nurl: https://www.example.com/login\n" +
			"username: alice@example.com\nurl-2: https://example.org\npin: 0000\n" +
			"otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example\n" +
			"Made up for the tests.\n",
		"websites/game.example/erin": "bw-pass-2\nurl: https://game.example\nusername: erin\notp: steam://ABCDEFGH\n",
	})

	if got := skipped(imp); !slices.Equal(got, []string{"Wi-Fi notes", "Test card"}) {
		t.Errorf("skipped %q", got)
	}
}

func TestBitwardenEncrypted(t *testing.T) {
	t.Parallel()

	_, err := importer.Bitwarden([]byte(`{"encrypted":true,"passwordProtected":true,"data":"x"}`))
	if !errors.Is(err, importer.ErrEncrypted) {
		t.Errorf("err = %v", err)
	}

	if _, err := importer.Bitwarden([]byte("Title,URL\n")); !errors.Is(err, importer.ErrNotExport) {
		t.Errorf("a CSV as Bitwarden JSON: err = %v", err)
	}
}

// zipped is a 1PUX archive with data as its export.data.
func zipped(t *testing.T, data []byte) []byte {
	t.Helper()

	var buf bytes.Buffer

	w := zip.NewWriter(&buf)

	for name, content := range map[string][]byte{"export.attributes": []byte(`{"version":3}`), "export.data": data} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := f.Write(content); err != nil {
			t.Fatal(err)
		}
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func TestOnePassword(t *testing.T) {
	t.Parallel()

	imp, err := importer.OnePassword(zipped(t, read(t, "1password.json")))
	if err != nil {
		t.Fatal(err)
	}

	expect(t, bodies(t, imp), map[string]string{
		"websites/example.com/alice": "op-pass-1\nurl: https://www.example.com/\nusername: alice\n" +
			"recovery-code: rc-123\ncontact: alice@example.com\n" +
			"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\nMade up for the tests.\n",
		"websites/door-code/account": "op-pass-2\n",
	})

	if got := skipped(imp); !slices.Equal(got, []string{"Example", "Old login", "A note"}) {
		t.Errorf("skipped %q", got)
	}

	if _, err := importer.OnePassword([]byte("{}")); !errors.Is(err, importer.ErrNotExport) {
		t.Errorf("not a ZIP: err = %v", err)
	}
}

// item is an item of a CXF document made by a test.
type item struct {
	Title       string `json:"title"`
	CreationAt  int64  `json:"creationAt,omitempty"`
	Credentials []any  `json:"credentials"`
}

// document is a CXF document with the items.
func document(t *testing.T, items []item) []byte {
	t.Helper()

	data, err := json.Marshal(map[string]any{
		"version":             map[string]int{"major": 1, "minor": 0},
		"exporterRpId":        "exporter.example",
		"exporterDisplayName": "Example exporter",
		"timestamp":           0,
		"accounts": []any{map[string]any{
			"id": "AA", "username": "", "email": "", "collections": []any{}, "items": items,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func TestCXF(t *testing.T) {
	t.Parallel()

	imp, err := importer.CXF(read(t, "cxf.json"))
	if err != nil {
		t.Fatal(err)
	}

	expect(t, bodies(t, imp), map[string]string{
		"websites/example.com/alice": "cxf-pass-1\nurl: https://www.example.com/\nusername: alice\npin: 4321\n" +
			"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&issuer=Example\n" +
			"Made up for the tests.\n",
		"websites/com.example.app/bob": "cxf-pass-2\nurl: android://com.example.app\nusername: bob\n",
	})

	if got := skipped(imp); !slices.Equal(got, []string{"App only"}) {
		t.Errorf("skipped %q", got)
	}
}

func TestCXFVersion(t *testing.T) {
	t.Parallel()

	_, err := importer.CXF([]byte(`{"version":{"major":2,"minor":0},"accounts":[]}`))
	if !errors.Is(err, importer.ErrCXFVersion) {
		t.Errorf("err = %v", err)
	}
}

// pkcs8 is a fresh key of the curve, made for one test run.
func pkcs8(t *testing.T, curve elliptic.Curve) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return base64.RawURLEncoding.EncodeToString(der)
}

func passkeyCredential(rpID, user, key string) map[string]string {
	return map[string]string{
		"type":            "passkey",
		"credentialId":    base64.RawURLEncoding.EncodeToString([]byte(user + " credential")),
		"rpId":            rpID,
		"username":        user,
		"userDisplayName": user,
		"userHandle":      base64.RawURLEncoding.EncodeToString([]byte(user)),
		"key":             key,
	}
}

func TestCXFPasskeys(t *testing.T) {
	t.Parallel()

	data := document(t, []item{
		{Title: "P-256", Credentials: []any{passkeyCredential("example.com", "alice", pkcs8(t, elliptic.P256()))}},
		{Title: "Second", Credentials: []any{passkeyCredential("example.com", "alice", pkcs8(t, elliptic.P256()))}},
		{Title: "P-384", Credentials: []any{passkeyCredential("example.com", "bob", pkcs8(t, elliptic.P384()))}},
		{Title: "Bad RP", Credentials: []any{passkeyCredential("https://example.com", "carol", pkcs8(t, elliptic.P256()))}},
	})

	imp, err := importer.CXF(data)
	if err != nil {
		t.Fatal(err)
	}

	got := bodies(t, imp)
	body := got["passkeys/example.com/alice"]

	if len(got) != 1 || strings.Count(body, "\npasskey: {\"v\":1,\"rpId\":\"example.com\"") != 2 ||
		!strings.HasPrefix(body, "\npasskey: ") {
		t.Errorf("entries %q", got)
	}

	if titles := skipped(imp); !slices.Equal(titles, []string{"P-384", "Bad RP"}) {
		t.Errorf("skipped %q", titles)
	}

	for _, s := range imp.Skipped {
		if strings.Contains(s.Reason, "MI") || !strings.Contains(s.Reason, "passkey") {
			t.Errorf("reason %q", s.Reason)
		}
	}
}

func TestBitwardenPasskeys(t *testing.T) {
	t.Parallel()

	fido := func(id, counter, key string) map[string]string {
		return map[string]string{
			"credentialId": id, "keyValue": key, "rpId": "example.com", "userHandle": "dXNlcg",
			"userName": "alice", "counter": counter, "userDisplayName": "Alice",
		}
	}
	data, err := json.Marshal(map[string]any{"encrypted": false, "items": []any{
		map[string]any{"type": 1, "name": "Passkey only", "login": map[string]any{"fido2Credentials": []any{
			fido("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", "0", pkcs8(t, elliptic.P256())),
			fido("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5c", "7", pkcs8(t, elliptic.P256())),
			fido("not-a-guid", "0", pkcs8(t, elliptic.P256())),
			fido("b64.AQID", "0", "%%%"),
		}}},
	}})
	if err != nil {
		t.Fatal(err)
	}

	imp, err := importer.Bitwarden(data)
	if err != nil {
		t.Fatal(err)
	}

	got := bodies(t, imp)
	if len(got) != 1 || strings.Count(got["passkeys/example.com/alice"], "passkey: ") != 1 {
		t.Errorf("entries %q", got)
	}

	if !strings.Contains(got["passkeys/example.com/alice"], `"credentialId":"bxorPE1eT2CKmwwdLj9KWw"`) {
		t.Errorf("the GUID was not read as 16 bytes: %q", got)
	}

	if len(imp.Skipped) != 3 {
		t.Errorf("skipped %+v", imp.Skipped)
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()

	for _, name := range importer.Names() {
		if f, err := importer.Lookup(name); err != nil || f.Name != name || f.Read == nil {
			t.Errorf("Lookup(%q) = %+v, %v", name, f, err)
		}
	}

	if _, err := importer.Lookup("lastpass"); !errors.Is(err, importer.ErrFormat) {
		t.Errorf("err = %v", err)
	}
}
