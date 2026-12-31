package i18n

import "strings"

// PageTitle translates an English page title set by a handler; anything
// without a catalog entry (already translated, or a domain name) passes through.
func PageTitle(lang, title string) string {
	slug := strings.Join(strings.FieldsFunc(strings.ToLower(title), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}), "_")
	key := "title." + slug
	if v := T(lang, key); v != key {
		return v
	}
	return title
}
