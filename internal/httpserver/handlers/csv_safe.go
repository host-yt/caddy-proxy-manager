package handlers

import "strings"

// csvSafe neutralizes spreadsheet formula injection: a cell beginning with
// =, +, -, @ (or a tab/CR that some apps strip to expose those) is executed as
// a formula by Excel/Sheets. Prefix such values with a single quote.
//
// Spreadsheets in semicolon locales (Excel's default there) split on ';' and
// ignore the comma dialect's quoting, so a ';' or line break inside a field
// also starts a cell there. Guard every such cell start, past any leading '"'.
func csvSafe(s string) string {
	var b strings.Builder
	cellStart := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if cellStart && c != '"' {
			switch c {
			case '=', '+', '-', '@', '\t', '\r':
				b.WriteByte('\'')
			}
			cellStart = false
		}
		b.WriteByte(c)
		if c == ';' || c == '\n' || c == '\r' {
			cellStart = true
		}
	}
	return b.String()
}

// csvSafeRow applies csvSafe to every field in place, then returns the slice.
func csvSafeRow(row []string) []string {
	for i := range row {
		row[i] = csvSafe(row[i])
	}
	return row
}
