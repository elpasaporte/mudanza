package importer

import (
	"fmt"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/otp"
	"github.com/elpasaporte/mudanza/internal/infra/csvfile"
)

// columns names the columns of a CSV export; each lists the names a column
// may have, in lower case.
type columns struct {
	title, url, username, password, notes, otp []string
}

// Apple reads the CSV that Apple Passwords and Safari export: Title, URL,
// Username, Password, Notes, OTPAuth.
func Apple(data []byte) (*entry.Import, error) {
	return readCSV(data, "Apple Passwords", columns{
		title:    []string{"title"},
		url:      []string{nameURL},
		username: []string{nameUsername},
		password: []string{namePassword},
		notes:    []string{"notes"},
		otp:      []string{"otpauth"},
	})
}

// Google reads the CSV that Google Password Manager exports: name, url,
// username, password, note.
func Google(data []byte) (*entry.Import, error) {
	return readCSV(data, "Google Password Manager", columns{
		title:    []string{"name"},
		url:      []string{nameURL},
		username: []string{nameUsername},
		password: []string{namePassword},
		notes:    []string{"note", "notes"},
		otp:      nil,
	})
}

func readCSV(data []byte, source string, c columns) (*entry.Import, error) {
	table, err := csvfile.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("reading the %s CSV: %w", source, err)
	}
	defer table.Wipe()

	if !table.Has(c.url[0], c.username[0], c.password[0]) {
		return nil, fmt.Errorf("%w: the %s CSV has url, username and password columns", ErrNotExport, source)
	}

	imp := &entry.Import{Logins: nil, Passkeys: nil, Skipped: nil}

	for _, row := range table.Rows {
		login := entry.Login{
			Title:    table.Text(row, c.title...),
			URL:      table.Text(row, c.url...),
			Username: table.Text(row, c.username...),
			Password: table.Cell(row, c.password...).Clone(),
			OTP:      nil,
			Fields:   nil,
			Notes:    table.Cell(row, c.notes...).Clone(),
		}

		if seed := table.Cell(row, c.otp...); !seed.Blank() {
			uri, ok := otp.URI(seed, otp.Params{Issuer: login.Title, Account: login.Username})
			if ok {
				login.OTP = uri
			} else {
				login.Fields = append(login.Fields, entry.Field{Key: fieldOTP, Value: seed.Clone()})
			}
		}

		imp.Logins = append(imp.Logins, login)
	}

	return imp, nil
}
