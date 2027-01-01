package view

import (
	"bytes"
	"strings"
	"testing"
)

// The theme bootstrap must be nonced, run in <head> and survive html/template
// unchanged; behaviour without it is a flash of the wrong theme.
func TestPanelLayoutsInlineThemeScript(t *testing.T) {
	admin, err := LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	app, err := LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	for name, exec := range map[string]func(*bytes.Buffer, any) error{
		"admin": func(b *bytes.Buffer, d any) error { return admin.t.ExecuteTemplate(b, "layout.html.tmpl", d) },
		"app":   func(b *bytes.Buffer, d any) error { return app.t.ExecuteTemplate(b, "layout.html.tmpl", d) },
	} {
		var buf bytes.Buffer
		// The data stub has only some fields, so execution stops in <body>.
		_ = exec(&buf, map[string]any{"Page": "x", "Data": map[string]any{"CSPNonce": "n0nce", "Lang": "pl", "Title": "x"}})
		head, _, _ := strings.Cut(buf.String(), "</head>")
		if want := `<script nonce="n0nce">` + themeJS + `</script>`; !strings.Contains(head, want) {
			t.Errorf("%s: <head> does not carry the nonced theme script verbatim", name)
		}
	}
}
