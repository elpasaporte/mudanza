package importer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/otp"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

// The file in a 1PUX archive that holds the items.
const onePasswordData = "export.data"

// 1Password's categories that hold a login, and its archived state.
const (
	onePasswordLogin    = "001"
	onePasswordPassword = "005"
	onePasswordArchived = "archived"
)

// onePasswordCategory names a category other than a login in a report.
func onePasswordCategory(uuid string) string {
	names := map[string]string{
		"002": "credit card", "003": "secure note", "004": "identity", "006": "document",
		"100": "software license", "101": "bank account", "102": "database", "103": "driver license",
		"104": "outdoor license", "105": "membership", "106": "passport", "107": "rewards program",
		"108": "social security number", "109": "wireless router", "110": "server", "111": "email account",
		"112": "API credential", "113": "medical record", "114": "SSH key", "115": "crypto wallet",
	}
	if name, ok := names[uuid]; ok {
		return name
	}

	return "category " + uuid
}

type onePasswordExport struct {
	Accounts []struct {
		Vaults []struct {
			Items []onePasswordItem `json:"items"`
		} `json:"vaults"`
	} `json:"accounts"`
}

type onePasswordItem struct {
	State        string             `json:"state"`
	CategoryUUID string             `json:"categoryUuid"`
	Details      onePasswordDetails `json:"details"`
	Overview     struct {
		Title string `json:"title"`
		URL   string `json:"url"`
		URLs  []struct {
			URL string `json:"url"`
		} `json:"urls"`
	} `json:"overview"`
}

type onePasswordDetails struct {
	LoginFields []struct {
		Value       secret.Bytes `json:"value"`
		Designation string       `json:"designation"`
	} `json:"loginFields"`
	NotesPlain secret.Bytes `json:"notesPlain"`
	Password   secret.Bytes `json:"password"`
	Sections   []struct {
		Fields []struct {
			Title string           `json:"title"`
			Value onePasswordValue `json:"value"`
		} `json:"fields"`
	} `json:"sections"`
}

// onePasswordValue is the value of a section field: an object with one
// member, named after the kind of the value.
type onePasswordValue struct {
	Kind  string
	Value secret.Bytes
}

// onePasswordText reports whether a value of the kind is a string mudanza
// keeps.
func onePasswordText(kind string) bool {
	switch kind {
	case "totp", "concealed", "string", nameURL, "phone", "email":
		return true
	default:
		return false
	}
}

// UnmarshalJSON reads the one member of the value. An email is a string in
// older exports and {"email_address": ...} in newer ones.
func (v *onePasswordValue) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return fmt.Errorf("a 1Password field value: %w", err)
	}

	defer func() {
		for _, raw := range members {
			clear(raw)
		}
	}()

	for kind, raw := range members {
		v.Kind = kind
		if !onePasswordText(kind) {
			continue
		}

		if kind == "email" && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			var email struct {
				Address secret.Bytes `json:"email_address"`
			}
			if err := json.Unmarshal(raw, &email); err != nil {
				return fmt.Errorf("a 1Password email: %w", err)
			}

			v.Value = email.Address

			return nil
		}

		if err := json.Unmarshal(raw, &v.Value); err != nil {
			return fmt.Errorf("a 1Password %s: %w", kind, err)
		}

		return nil
	}

	return nil
}

// wipe clears what the decoder read and the import did not take over.
func (e *onePasswordExport) wipe() {
	for _, account := range e.Accounts {
		for _, vault := range account.Vaults {
			for _, item := range vault.Items {
				d := item.Details
				secret.Wipe(d.NotesPlain, d.Password)

				for _, f := range d.LoginFields {
					f.Value.Wipe()
				}

				for _, s := range d.Sections {
					for _, f := range s.Fields {
						f.Value.Value.Wipe()
					}
				}
			}
		}
	}
}

// OnePassword reads a 1Password 1PUX export: a ZIP archive whose
// export.data holds every account, vault and item. Logins and passwords are
// imported with their one-time codes and section fields; archived items and
// other categories are reported. 1PUX holds no passkey keys.
func OnePassword(data []byte) (*entry.Import, error) {
	raw, err := onePasswordFile(data)
	defer clear(raw)

	if err != nil {
		return nil, err
	}

	var export onePasswordExport
	defer export.wipe()

	if err := json.Unmarshal(raw, &export); err != nil {
		return nil, fmt.Errorf("%w: reading %s: %w", ErrNotExport, onePasswordData, err)
	}

	imp := &entry.Import{Logins: nil, Passkeys: nil, Skipped: nil}

	for _, account := range export.Accounts {
		for _, vault := range account.Vaults {
			for i := range vault.Items {
				onePasswordItemTo(imp, &vault.Items[i])
			}
		}
	}

	return imp, nil
}

// onePasswordFile returns the bytes of export.data in the archive.
func onePasswordFile(data []byte) ([]byte, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: a 1PUX file is a ZIP archive: %w", ErrNotExport, err)
	}

	f, err := archive.Open(onePasswordData)
	if err != nil {
		return nil, fmt.Errorf("%w: the archive has no %s: %w", ErrNotExport, onePasswordData, err)
	}
	defer f.Close() //nolint:errcheck // a read-only file in memory has nothing to flush

	raw, err := io.ReadAll(f)
	if err != nil {
		clear(raw)

		return nil, fmt.Errorf("reading %s: %w", onePasswordData, err)
	}

	return raw, nil
}

func onePasswordItemTo(imp *entry.Import, item *onePasswordItem) {
	title := item.Overview.Title

	switch {
	case item.State == onePasswordArchived:
		imp.Skip(title, "archived in 1Password")

		return
	case item.CategoryUUID != onePasswordLogin && item.CategoryUUID != onePasswordPassword:
		imp.Skip(title, "a 1Password "+onePasswordCategory(item.CategoryUUID)+"; mudanza imports logins and passwords")

		return
	}

	login := onePasswordLoginOf(item)

	for _, section := range item.Details.Sections {
		for _, f := range section.Fields {
			onePasswordFieldTo(imp, &login, f.Title, f.Value)
		}
	}

	imp.Logins = append(imp.Logins, login)
}

// onePasswordLoginOf copies the title, URL, username, password and notes of
// an item.
func onePasswordLoginOf(item *onePasswordItem) entry.Login {
	d := &item.Details
	login := entry.Login{
		Title:    item.Overview.Title,
		URL:      item.Overview.URL,
		Username: "",
		Password: d.Password.Clone(),
		OTP:      nil,
		Fields:   nil,
		Notes:    d.NotesPlain.Clone(),
	}

	for _, f := range d.LoginFields {
		switch f.Designation {
		case nameUsername:
			login.Username = strings.TrimSpace(string(f.Value))
		case namePassword:
			login.Password.Wipe()
			login.Password = f.Value.Clone()
		}
	}

	if login.URL == "" && len(item.Overview.URLs) > 0 {
		login.URL = item.Overview.URLs[0].URL
	}

	return login
}

func onePasswordFieldTo(imp *entry.Import, login *entry.Login, title string, v onePasswordValue) {
	switch {
	case v.Kind == "totp" && login.OTP == nil:
		if uri, ok := otp.URI(v.Value, otp.Params{Issuer: login.Title, Account: login.Username}); ok {
			login.OTP = uri

			return
		}

		login.Fields = append(login.Fields, entry.Field{Key: fieldOTP, Value: v.Value.Clone()})
	case onePasswordText(v.Kind):
		login.Fields = append(login.Fields, entry.Field{Key: title, Value: v.Value.Clone()})
	case v.Kind != "":
		imp.Skip(login.Title, "its field "+title+" holds a 1Password "+v.Kind+", which mudanza does not import")
	}
}
