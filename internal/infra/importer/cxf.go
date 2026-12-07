package importer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/otp"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
	"github.com/elpasaporte/mudanza/internal/infra/passkey"
)

// cxfMajor is the major version of the Credential Exchange Format mudanza
// reads: 1.0, https://fidoalliance.org/specs/cx/cxf-v1.0-ps-errata-20260309.html
const cxfMajor = 1

// ErrCXFVersion is returned for a document of another major version.
var ErrCXFVersion = errors.New("unsupported Credential Exchange Format version")

// The credential types of CXF 1.0 that mudanza imports.
const (
	cxfBasicAuth    = "basic-auth"
	cxfTOTP         = "totp"
	cxfNote         = "note"
	cxfCustomFields = "custom-fields"
	cxfPasskey      = "passkey"
)

type cxfDocument struct {
	Version struct {
		Major int `json:"major"`
		Minor int `json:"minor"`
	} `json:"version"`
	Accounts []struct {
		Items []cxfItem `json:"items"`
	} `json:"accounts"`
}

type cxfItem struct {
	CreationAt  int64             `json:"creationAt"`
	Title       string            `json:"title"`
	Scope       *cxfScope         `json:"scope"`
	Credentials []json.RawMessage `json:"credentials"`
}

type cxfScope struct {
	URLs        []string `json:"urls"`
	AndroidApps []struct {
		BundleID string `json:"bundleId"`
	} `json:"androidApps"`
}

// cxfField is an EditableField. Its value is a string of any field type.
type cxfField struct {
	FieldType string       `json:"fieldType"`
	Value     secret.Bytes `json:"value"`
	Label     string       `json:"label"`
}

// cxfCredential has the members of every credential type mudanza reads;
// which are set depends on Type.
type cxfCredential struct {
	Type string `json:"type"`
	// An EditableField in basic-auth, a string in totp.
	Username json.RawMessage `json:"username"`
	// basic-auth
	Password *cxfField `json:"password"`
	// totp
	Secret    secret.Bytes `json:"secret"`
	Period    int          `json:"period"`
	Digits    int          `json:"digits"`
	Algorithm string       `json:"algorithm"`
	Issuer    string       `json:"issuer"`
	// note
	Content *cxfField `json:"content"`
	// custom-fields
	Label  string     `json:"label"`
	Fields []cxfField `json:"fields"`
}

func (c *cxfCredential) wipe() {
	c.Secret.Wipe()

	for _, f := range []*cxfField{c.Password, c.Content} {
		if f != nil {
			f.Value.Wipe()
		}
	}

	for _, f := range c.Fields {
		f.Value.Wipe()
	}
}

// CXF reads an unencrypted Credential Exchange Format document. Each
// basic-auth credential of an item becomes a login, with the item's first
// URL, its TOTP, notes and custom fields; each passkey becomes a passkey
// entry through gopass's own CXF importer. Other credential types are
// reported.
func CXF(data []byte) (*entry.Import, error) {
	var doc cxfDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: reading the CXF JSON: %w", ErrNotExport, err)
	}

	if doc.Version.Major != cxfMajor {
		return nil, fmt.Errorf("%w %d.%d", ErrCXFVersion, doc.Version.Major, doc.Version.Minor)
	}

	imp := &entry.Import{Logins: nil, Passkeys: nil, Skipped: nil}

	for _, account := range doc.Accounts {
		for i := range account.Items {
			if err := cxfItemTo(imp, &account.Items[i]); err != nil {
				return nil, err
			}
		}
	}

	return imp, nil
}

// cxfItemTo adds the logins and passkeys of one item.
func cxfItemTo(imp *entry.Import, item *cxfItem) error {
	b := cxfBuilder{
		imp:    imp,
		item:   item,
		logins: nil,
		extra:  entry.Login{Title: "", URL: "", Username: "", Password: nil, OTP: nil, Fields: nil, Notes: nil},
	}

	for _, raw := range item.Credentials {
		var c cxfCredential

		err := json.Unmarshal(raw, &c)
		if err == nil {
			err = b.add(&c, raw)
		}

		c.wipe()

		if err != nil {
			return fmt.Errorf("%w: a credential of %q: %w", ErrNotExport, item.Title, err)
		}
	}

	imp.Logins = append(imp.Logins, merge(item, b.logins, &b.extra)...)

	return nil
}

// cxfBuilder collects the credentials of one item.
type cxfBuilder struct {
	imp    *entry.Import
	item   *cxfItem
	logins []entry.Login
	// extra holds the TOTP, notes and custom fields of the item.
	extra entry.Login
}

// add takes one credential; raw is its JSON.
func (b *cxfBuilder) add(c *cxfCredential, raw json.RawMessage) error {
	switch c.Type {
	case cxfBasicAuth:
		return b.basicAuth(c)
	case cxfTOTP:
		cxfTOTPTo(&b.extra, c, b.item.Title)
	case cxfNote:
		if len(b.extra.Notes) > 0 {
			b.extra.Notes = secret.AppendByte(b.extra.Notes, '\n')
		}

		if c.Content != nil {
			b.extra.Notes = secret.Append(b.extra.Notes, c.Content.Value)
		}
	case cxfCustomFields:
		for _, f := range c.Fields {
			b.extra.Fields = append(b.extra.Fields, entry.Field{Key: f.Label, Value: f.Value.Clone()})
		}
	case cxfPasskey:
		b.passkey(raw)
	default:
		b.imp.Skip(b.item.Title, "its "+c.Type+" credential; mudanza imports logins, TOTP, notes, custom fields and passkeys")
	}

	return nil
}

// basicAuth adds a login.
func (b *cxfBuilder) basicAuth(c *cxfCredential) error {
	var username *cxfField
	if err := unmarshalOptional(c.Username, &username); err != nil {
		return err
	}

	b.logins = append(b.logins, entry.Login{
		Title:    b.item.Title,
		URL:      b.item.url(),
		Username: username.text(),
		Password: c.Password.bytes(),
		OTP:      nil,
		Fields:   nil,
		Notes:    nil,
	})

	return nil
}

// passkey adds a passkey, or reports why gopass refused it.
func (b *cxfBuilder) passkey(raw json.RawMessage) {
	p, err := passkey.FromCXF(raw, b.item.Title, b.item.CreationAt)
	if err != nil {
		b.imp.Skip(b.item.Title, "its passkey: "+err.Error())

		return
	}

	b.imp.Passkeys = append(b.imp.Passkeys, p)
}

// merge puts the item's TOTP, notes and custom fields on its first login, or
// on a login of their own when the item has none.
func merge(item *cxfItem, logins []entry.Login, extra *entry.Login) []entry.Login {
	if extra.OTP == nil && extra.Notes == nil && extra.Fields == nil {
		return logins
	}

	if len(logins) == 0 {
		extra.Title = item.Title
		extra.URL = item.url()

		return []entry.Login{*extra}
	}

	first := &logins[0]
	first.OTP = extra.OTP
	first.Notes = extra.Notes
	first.Fields = extra.Fields

	if first.Username == "" {
		first.Username = extra.Username
	}

	return logins
}

func cxfTOTPTo(login *entry.Login, c *cxfCredential, title string) {
	var account string
	if err := unmarshalOptional(c.Username, &account); err != nil {
		account = ""
	}

	issuer := c.Issuer

	if issuer == "" {
		issuer = title
	}

	uri, ok := otp.URI(c.Secret, otp.Params{
		Issuer:    issuer,
		Account:   account,
		Algorithm: c.Algorithm,
		Digits:    c.Digits,
		Period:    c.Period,
	})

	switch {
	case !ok:
		login.Fields = append(login.Fields, entry.Field{Key: fieldOTP, Value: c.Secret.Clone()})
	case login.OTP == nil:
		login.OTP = uri
		login.Username = account
	default:
		login.Fields = append(login.Fields, entry.Field{Key: "otpauth", Value: uri})
	}
}

// url is the item's first URL, or its first Android app.
func (i *cxfItem) url() string {
	if i.Scope == nil {
		return ""
	}

	if len(i.Scope.URLs) > 0 {
		return i.Scope.URLs[0]
	}

	if len(i.Scope.AndroidApps) > 0 {
		return "android://" + i.Scope.AndroidApps[0].BundleID
	}

	return ""
}

// text is a field's value as a string, for a value that is no secret.
func (f *cxfField) text() string {
	if f == nil {
		return ""
	}

	return strings.TrimSpace(string(f.Value))
}

// bytes is a copy of a field's value.
func (f *cxfField) bytes() secret.Bytes {
	if f == nil {
		return nil
	}

	return f.Value.Clone()
}

// unmarshalOptional decodes a member that may be missing.
func unmarshalOptional[T any](raw json.RawMessage, v *T) error {
	if len(raw) == 0 {
		return nil
	}

	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("decoding %T: %w", *v, err)
	}

	return nil
}
