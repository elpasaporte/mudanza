package importer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/otp"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
	"github.com/elpasaporte/mudanza/internal/infra/passkey"
)

// ErrEncrypted is returned for an encrypted Bitwarden export.
var ErrEncrypted = errors.New("the Bitwarden export is encrypted; export it again as unencrypted JSON")

// Bitwarden's item and field types.
const (
	bitwardenLoginType = 1
	bitwardenNote      = 2
	bitwardenCard      = 3
	bitwardenIdentity  = 4
	bitwardenSSHKey    = 5
	bitwardenLinked    = 3
)

type bitwardenExport struct {
	Encrypted bool            `json:"encrypted"`
	Items     []bitwardenItem `json:"items"`
}

type bitwardenItem struct {
	Type         int              `json:"type"`
	Name         string           `json:"name"`
	Notes        secret.Bytes     `json:"notes"`
	Fields       []bitwardenField `json:"fields"`
	Login        *bitwardenLogin  `json:"login"`
	CreationDate string           `json:"creationDate"`
}

type bitwardenField struct {
	Name  string       `json:"name"`
	Value secret.Bytes `json:"value"`
	Type  int          `json:"type"`
}

type bitwardenLogin struct {
	URIs             []bitwardenURI      `json:"uris"`
	Username         string              `json:"username"`
	Password         secret.Bytes        `json:"password"`
	TOTP             secret.Bytes        `json:"totp"`
	Fido2Credentials []passkey.Bitwarden `json:"fido2Credentials"`
}

type bitwardenURI struct {
	URI string `json:"uri"`
}

// wipe clears what the decoder read and the import did not take over.
func (e *bitwardenExport) wipe() {
	for _, item := range e.Items {
		item.Notes.Wipe()

		for _, f := range item.Fields {
			f.Value.Wipe()
		}

		if item.Login != nil {
			secret.Wipe(item.Login.Password, item.Login.TOTP)

			for _, p := range item.Login.Fido2Credentials {
				p.KeyValue.Wipe()
			}
		}
	}
}

// Bitwarden reads Bitwarden's unencrypted JSON export. Logins come with their
// URIs, custom fields, TOTP and passkeys; other item types are reported.
func Bitwarden(data []byte) (*entry.Import, error) {
	var export bitwardenExport
	defer export.wipe()

	if err := json.Unmarshal(data, &export); err != nil {
		return nil, fmt.Errorf("%w: reading the Bitwarden JSON: %w", ErrNotExport, err)
	}

	if export.Encrypted {
		return nil, ErrEncrypted
	}

	imp := &entry.Import{Logins: nil, Passkeys: nil, Skipped: nil}

	for i := range export.Items {
		item := &export.Items[i]
		if item.Type != bitwardenLoginType || item.Login == nil {
			imp.Skip(item.Name, "a Bitwarden "+bitwardenType(item.Type)+"; mudanza imports logins")

			continue
		}

		bitwardenItemTo(imp, item)
	}

	return imp, nil
}

// firstExtraURL numbers the field of a login's second URI.
const firstExtraURL = 2

func bitwardenItemTo(imp *entry.Import, item *bitwardenItem) {
	login := bitwardenLoginOf(item)
	passkeys := item.Login.Fido2Credentials
	created := unix(item.CreationDate)

	for n := range passkeys {
		p, err := passkey.FromBitwarden(&passkeys[n], item.Name, created)
		if err != nil {
			imp.Skip(item.Name, "its passkey: "+err.Error())

			continue
		}

		imp.Passkeys = append(imp.Passkeys, p)
	}

	// An item that holds only a passkey makes no login entry.
	if login.Empty() && len(passkeys) > 0 {
		login.Wipe()

		return
	}

	imp.Logins = append(imp.Logins, login)
}

// bitwardenLoginOf copies the login of an item: its first URI, the others as
// fields, the TOTP and the custom fields.
func bitwardenLoginOf(item *bitwardenItem) entry.Login {
	l := item.Login
	login := entry.Login{
		Title:    item.Name,
		URL:      "",
		Username: l.Username,
		Password: l.Password.Clone(),
		OTP:      nil,
		Fields:   nil,
		Notes:    item.Notes.Clone(),
	}

	for n, u := range l.URIs {
		if n == 0 {
			login.URL = u.URI

			continue
		}

		key := nameURL + "-" + strconv.Itoa(n-1+firstExtraURL)
		login.Fields = append(login.Fields, entry.Field{Key: key, Value: secret.Bytes(u.URI)})
	}

	if !l.TOTP.Blank() {
		if uri, ok := otp.URI(l.TOTP, otp.Params{Issuer: item.Name, Account: l.Username}); ok {
			login.OTP = uri
		} else {
			login.Fields = append(login.Fields, entry.Field{Key: fieldOTP, Value: l.TOTP.Clone()})
		}
	}

	for _, f := range item.Fields {
		if f.Type != bitwardenLinked {
			login.Fields = append(login.Fields, entry.Field{Key: f.Name, Value: f.Value.Clone()})
		}
	}

	return login
}

func bitwardenType(t int) string {
	switch t {
	case bitwardenNote:
		return "secure note"
	case bitwardenCard:
		return "card"
	case bitwardenIdentity:
		return "identity"
	case bitwardenSSHKey:
		return "SSH key"
	default:
		return "item of type " + strconv.Itoa(t)
	}
}

// unix reads an RFC 3339 time as Unix seconds, or 0.
func unix(s string) int64 {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0
	}

	return t.Unix()
}
