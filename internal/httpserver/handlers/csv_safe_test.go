package handlers

import "testing"

func TestCSVSafeRow(t *testing.T) {
	for _, c := range []string{"=HYPERLINK(1)", "+1", "-1", "@SUM(1)", "\t=1", "\rx"} {
		if got := csvSafeRow([]string{c})[0]; got != "'"+c {
			t.Errorf("csvSafeRow(%q) = %q, want quoted", c, got)
		}
	}
	if got := csvSafeRow([]string{"Acme", ""}); got[0] != "Acme" || got[1] != "" {
		t.Errorf("benign cells changed: %q", got)
	}
}

// A ';'-dialect import splits unquoted fields on ';', so each segment must be
// neutralized; ordinary semicolons (User-Agent strings) stay untouched.
func TestCSVSafeSemicolonSegments(t *testing.T) {
	for in, want := range map[string]string{
		"tunnel;=HYPERLINK(1)":            "tunnel;'=HYPERLINK(1)",
		"=1;@2":                           "'=1;'@2",
		"a\n=1+1;z":                       "a\n'=1+1;z",
		"\r=1":                            "'\r'=1",
		`x;"=1+1`:                         `x;"'=1+1`,
		"Mozilla/5.0 (X11; Linux x86_64)": "Mozilla/5.0 (X11; Linux x86_64)",
	} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
