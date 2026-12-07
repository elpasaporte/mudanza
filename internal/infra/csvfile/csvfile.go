// Package csvfile reads a CSV export (RFC 4180) into byte slices, so that a
// password in a cell never becomes a Go string. encoding/csv returns strings,
// which cannot be cleared.
package csvfile

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

// ErrQuote is returned for a quoted cell that is not closed.
var ErrQuote = errors.New("a quoted cell is not closed")

// Table is a CSV file with a header.
type Table struct {
	// Header maps a column name, in lower case and trimmed, to its index.
	Header map[string]int
	// Rows are the cells of every line after the header. Each cell is a copy
	// the caller wipes with Wipe.
	Rows [][]secret.Bytes
}

// Cell returns the cell of row in the first column named, or nil.
func (t *Table) Cell(row []secret.Bytes, names ...string) secret.Bytes {
	for _, name := range names {
		if i, ok := t.Header[name]; ok && i < len(row) {
			return row[i]
		}
	}

	return nil
}

// Text returns a cell that is not a secret, such as a URL, as a string.
func (t *Table) Text(row []secret.Bytes, names ...string) string {
	return strings.TrimSpace(string(t.Cell(row, names...)))
}

// Has reports whether the header has every column.
func (t *Table) Has(names ...string) bool {
	for _, name := range names {
		if _, ok := t.Header[name]; !ok {
			return false
		}
	}

	return true
}

// Wipe clears every cell.
func (t *Table) Wipe() {
	for _, row := range t.Rows {
		for _, cell := range row {
			cell.Wipe()
		}
	}
}

// unixLines turns every \r\n of data into \n, in place, and returns the
// shorter slice. The bytes after it are cleared.
func unixLines(data []byte) []byte {
	n := 0

	for i, c := range data {
		if c == '\r' && i+1 < len(data) && data[i+1] == '\n' {
			continue
		}

		data[n] = c
		n++
	}

	clear(data[n:])

	return data[:n]
}

// Parse reads data, whose first line is the header. A byte order mark is
// skipped, lines end in \n or \r\n, and blank lines are ignored. Parse
// changes data in place; the caller still wipes it.
func Parse(data []byte) (*Table, error) {
	data = unixLines(bytes.TrimPrefix(data, []byte("\uFEFF")))

	rows, err := records(data)
	if err != nil {
		return nil, err
	}

	t := &Table{Header: map[string]int{}, Rows: nil}
	if len(rows) == 0 {
		return t, nil
	}

	for i, name := range rows[0] {
		key := strings.ToLower(strings.TrimSpace(string(name)))
		if _, ok := t.Header[key]; !ok {
			t.Header[key] = i
		}
	}

	t.Rows = rows[1:]

	return t, nil
}

// parser holds the state of records.
type parser struct {
	rows [][]secret.Bytes
	row  []secret.Bytes
	cell secret.Bytes
	// start is true at the start of a cell, where a quote opens a quoted
	// cell.
	start bool
}

func (p *parser) endCell() {
	p.row = append(p.row, p.cell)
	p.cell = nil
	p.start = true
}

func (p *parser) endRow() {
	p.endCell()

	if len(p.row) > 1 || len(p.row[0]) > 0 {
		p.rows = append(p.rows, p.row)
	}

	p.row = nil
}

// records splits data into rows of cells.
func records(data []byte) ([][]secret.Bytes, error) {
	p := parser{rows: nil, row: nil, cell: nil, start: true}

	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case p.start && c == '"':
			end, err := p.quoted(data, i+1)
			if err != nil {
				return nil, err
			}

			i = end - 1
		case c == ',':
			p.endCell()
		case c == '\n':
			p.endRow()
		default:
			p.cell = secret.AppendByte(p.cell, c)
			p.start = false
		}
	}

	if p.row != nil || len(p.cell) > 0 {
		p.endRow()
	}

	return p.rows, nil
}

// quoted reads a quoted cell into the cell and returns the index after its
// closing quote.
func (p *parser) quoted(data []byte, from int) (int, error) {
	end, value, err := quoted(data, from)
	if err != nil {
		return 0, fmt.Errorf("line %d: %w", len(p.rows)+1, err)
	}

	p.cell = secret.Append(p.cell, value)
	value.Wipe()
	p.start = false

	return end, nil
}

// quoted reads a quoted cell that starts at from, after its opening quote,
// and returns the index after the closing quote and the unescaped value.
func quoted(data []byte, from int) (int, secret.Bytes, error) {
	var value secret.Bytes

	for i := from; i < len(data); i++ {
		if data[i] != '"' {
			value = secret.AppendByte(value, data[i])

			continue
		}

		if i+1 < len(data) && data[i+1] == '"' {
			value = secret.AppendByte(value, '"')
			i++

			continue
		}

		return i + 1, value, nil
	}

	value.Wipe()

	return 0, nil, ErrQuote
}
