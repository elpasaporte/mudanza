// Package passkey converts the passkeys of an export into gopass's passkey
// line with gopass's own pkg/passkey, so that the line is byte for byte what
// gopass 1.17.6 writes and reads.
//
// Every passkey goes through gopass's Credential Exchange Format importer:
// a CXF passkey as it is, a Bitwarden passkey after its members are mapped
// to CXF's. gopass checks the private key (PKCS#8, of an algorithm it
// supports: ES256, EdDSA or RS256) and the RP ID, and refuses what it cannot
// use.
package passkey

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gopasspw/gopass/pkg/passkey"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/naming"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

// ErrNotPasskey is returned for a credential gopass did not read as a
// passkey.
var ErrNotPasskey = errors.New("not a passkey")

// cxfType is the type member of a CXF passkey.
const cxfType = "passkey"

// document is a CXF document with one item that holds one credential, the
// smallest input gopass's importer takes.
type document struct {
	Version             version   `json:"version"`
	ExporterRPID        string    `json:"exporterRpId"`
	ExporterDisplayName string    `json:"exporterDisplayName"`
	Timestamp           int64     `json:"timestamp"`
	Accounts            []account `json:"accounts"`
}

type version struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
}

type account struct {
	ID          passkey.Base64URL `json:"id"`
	Username    string            `json:"username"`
	Email       string            `json:"email"`
	Collections []json.RawMessage `json:"collections"`
	Items       []item            `json:"items"`
}

type item struct {
	ID          passkey.Base64URL `json:"id"`
	CreationAt  int64             `json:"creationAt,omitempty"`
	Title       string            `json:"title"`
	Credentials []json.RawMessage `json:"credentials"`
}

// FromCXF converts one CXF passkey credential (its JSON) of the item titled
// title, created at creationAt (Unix seconds, 0 when unknown).
func FromCXF(credential json.RawMessage, title string, creationAt int64) (entry.Passkey, error) {
	doc, err := json.Marshal(document{
		Version:             version{Major: 1, Minor: 0},
		ExporterRPID:        "",
		ExporterDisplayName: "",
		Timestamp:           0,
		Accounts: []account{{
			ID:          passkey.Base64URL{0},
			Username:    "",
			Email:       "",
			Collections: []json.RawMessage{},
			Items: []item{{
				ID:          passkey.Base64URL{0},
				CreationAt:  creationAt,
				Title:       title,
				Credentials: []json.RawMessage{credential},
			}},
		}},
	})
	defer clear(doc)

	if err != nil {
		return entry.Passkey{}, fmt.Errorf("wrapping the passkey: %w", err)
	}

	creds, err := passkey.ImportCXF(bytes.NewReader(doc))
	if err != nil {
		return entry.Passkey{}, fmt.Errorf("gopass refused the passkey: %w", err)
	}

	if len(creds) != 1 {
		return entry.Passkey{}, ErrNotPasskey
	}

	cred := creds[0]

	line, err := cred.Encode()
	if err != nil {
		return entry.Passkey{}, fmt.Errorf("encoding the passkey: %w", err)
	}

	return entry.Passkey{
		Title: title,
		Name:  naming.Passkey(cred.RPID, cred.UserName, cred.UserDisplayName, cred.ID),
		Line:  line,
	}, nil
}

// Bitwarden is a passkey of a Bitwarden JSON export (login.fido2Credentials).
type Bitwarden struct {
	CredentialID    string       `json:"credentialId"`
	KeyType         string       `json:"keyType"`
	KeyAlgorithm    string       `json:"keyAlgorithm"`
	KeyCurve        string       `json:"keyCurve"`
	KeyValue        secret.Bytes `json:"keyValue"`
	RPID            string       `json:"rpId"`
	UserHandle      string       `json:"userHandle"`
	UserName        string       `json:"userName"`
	Counter         string       `json:"counter"`
	RPName          string       `json:"rpName"`
	UserDisplayName string       `json:"userDisplayName"`
	Discoverable    string       `json:"discoverable"`
	CreationDate    string       `json:"creationDate"`
}

// ErrCounter is returned for a passkey that counts its signatures: gopass's
// imported passkeys start at 0, which a site that saw a higher count may
// refuse.
var ErrCounter = errors.New("the passkey has a signature counter above 0, and an imported passkey starts at 0")

// ErrKey is returned for a key that is not base64url.
var ErrKey = errors.New("the key is not base64url")

// ErrCredentialID is returned for a credential ID Bitwarden did not write.
var ErrCredentialID = errors.New("the credential ID is neither a GUID nor b64.<base64url>")

// cxfPasskey is the CXF passkey credential.
type cxfPasskey struct {
	Type            string            `json:"type"`
	CredentialID    passkey.Base64URL `json:"credentialId"`
	RPID            string            `json:"rpId"`
	Username        string            `json:"username"`
	UserDisplayName string            `json:"userDisplayName"`
	UserHandle      passkey.Base64URL `json:"userHandle"`
	Key             passkey.Base64URL `json:"key"`
}

// FromBitwarden converts a Bitwarden passkey of the item titled title.
// Bitwarden keeps the key as base64url PKCS#8, the user handle as base64url,
// and the credential ID as a GUID or as "b64." and base64url.
func FromBitwarden(p *Bitwarden, title string, creationAt int64) (entry.Passkey, error) {
	if c := strings.TrimSpace(p.Counter); c != "" && c != "0" {
		return entry.Passkey{}, ErrCounter
	}

	id, err := credentialID(p.CredentialID)
	if err != nil {
		return entry.Passkey{}, err
	}

	handle, err := passkey.ParseBase64URL(p.UserHandle)
	if err != nil {
		return entry.Passkey{}, fmt.Errorf("the user handle: %w", err)
	}

	key, err := passkey.ParseBase64URL(string(bytes.TrimSpace(p.KeyValue)))
	defer clear(key)

	if err != nil {
		return entry.Passkey{}, ErrKey
	}

	raw, err := json.Marshal(cxfPasskey{
		Type:            cxfType,
		CredentialID:    id,
		RPID:            p.RPID,
		Username:        p.UserName,
		UserDisplayName: p.UserDisplayName,
		UserHandle:      handle,
		Key:             key,
	})
	defer clear(raw)

	if err != nil {
		return entry.Passkey{}, fmt.Errorf("mapping the passkey: %w", err)
	}

	return FromCXF(raw, title, creationAt)
}

// guidLen is the length of a GUID without its dashes, in hex.
const guidLen = 32

// credentialID decodes a credential ID as Bitwarden stores it.
func credentialID(s string) ([]byte, error) {
	if rest, ok := strings.CutPrefix(s, "b64."); ok {
		id, err := passkey.ParseBase64URL(rest)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCredentialID, err)
		}

		return id, nil
	}

	digits := strings.ReplaceAll(s, "-", "")
	if len(digits) != guidLen {
		return nil, ErrCredentialID
	}

	id, err := hex.DecodeString(digits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentialID, err)
	}

	return id, nil
}
