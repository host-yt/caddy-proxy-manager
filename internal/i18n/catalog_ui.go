package i18n

// Strings of the shared UI scripts (select.js, live.js); the layouts pass them
// to JS as data-* attributes on <body>.
func init() {
	register(map[string]string{
		"ui.search":           "Search...",
		"ui.no_results":       "No results",
		"ui.load_failed":      "Loading failed. Reload the page and try again.",
		"ui.selected":         "Selected: {n}",
		"ui.updated":          "List updated",
		"ui.select_row":       "Select at least one row.",
		"ui.confirm_mismatch": "Confirmation text did not match - cancelled.",
	}, map[string]string{
		"ui.search":           "Szukaj...",
		"ui.no_results":       "Brak wyników",
		"ui.load_failed":      "Nie udało się wczytać. Odśwież stronę i spróbuj ponownie.",
		"ui.selected":         "Zaznaczono: {n}",
		"ui.updated":          "Lista zaktualizowana",
		"ui.select_row":       "Zaznacz co najmniej jeden wiersz.",
		"ui.confirm_mismatch": "Wpisany tekst się nie zgadza - anulowano.",
	})
}
