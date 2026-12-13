package handlers

import "strings"

// csvSafe neutralizes spreadsheet formula injection: a cell beginning with
// =, +, -, @ (or a tab/CR that some apps strip to expose those) is executed as
// a formula by Excel/Sheets. Prefix such values with a single quote.
//
// encoding/csv does not quote on ';', yet spreadsheets in semicolon locales
// (Excel's default there) split on it, so every ';'-separated segment gets the
// same treatment, not just the start of the field.
func csvSafe(s string) string {
	if strings.Contains(s, ";") {
		parts := strings.Split(s, ";")
		for i := range parts {
			parts[i] = csvSafeCell(parts[i])
		}
		return strings.Join(parts, ";")
	}
	return csvSafeCell(s)
}

func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// csvSafeRow applies csvSafe to every field in place, then returns the slice.
func csvSafeRow(row []string) []string {
	for i := range row {
		row[i] = csvSafe(row[i])
	}
	return row
}
