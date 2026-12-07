package csvfile_test

import (
	"errors"
	"testing"

	"github.com/elpasaporte/mudanza/internal/infra/csvfile"
)

func TestParse(t *testing.T) {
	t.Parallel()

	data := []byte("\uFEFFTitle, URL ,Password,Notes\r\n" +
		"Plain,https://a.example,pw1,\r\n" +
		"\r\n" +
		"\"Quoted, with comma\",https://b.example,\"pa\"\"ss\",\"line one\r\nline two\"\n" +
		"Short,https://c.example\n" +
		"Last,https://d.example,pw4,end")

	table, err := csvfile.Parse(data)
	if err != nil {
		t.Fatal(err)
	}

	if !table.Has("title", "url", "password", "notes") || table.Has("otpauth") {
		t.Errorf("header = %v", table.Header)
	}

	rows(t, table)
}

// rows checks the rows of TestParse's table.
func rows(t *testing.T, table *csvfile.Table) {
	t.Helper()

	if len(table.Rows) != 4 {
		t.Fatalf("%d rows", len(table.Rows))
	}

	row := table.Rows[1]
	if table.Text(row, "title") != "Quoted, with comma" || string(table.Cell(row, "password")) != `pa"ss` ||
		string(table.Cell(row, "notes")) != "line one\nline two" {
		t.Errorf("quoted row = %q", row)
	}

	short, last := table.Rows[2], table.Rows[3]
	if table.Cell(short, "password") != nil || table.Cell(row, "missing", "url") == nil ||
		string(table.Cell(last, "notes")) != "end" {
		t.Errorf("short row, fallback column or last row without a newline is wrong: %q", table.Rows)
	}
}

func TestWipe(t *testing.T) {
	t.Parallel()

	table, err := csvfile.Parse([]byte("user,password\nalice,\"pa\"\"ss\"\n"))
	if err != nil {
		t.Fatal(err)
	}

	cell := table.Cell(table.Rows[0], "password")
	table.Wipe()

	if string(cell) != "\x00\x00\x00\x00\x00" {
		t.Errorf("Wipe left %q", cell)
	}
}

func TestParseUnclosedQuote(t *testing.T) {
	t.Parallel()

	_, err := csvfile.Parse([]byte("a,b\n\"open,x\n"))
	if !errors.Is(err, csvfile.ErrQuote) {
		t.Errorf("err = %v", err)
	}
}

func TestParseEmpty(t *testing.T) {
	t.Parallel()

	table, err := csvfile.Parse(nil)
	if err != nil || len(table.Rows) != 0 || len(table.Header) != 0 {
		t.Errorf("Parse(nil) = %+v, %v", table, err)
	}
}
