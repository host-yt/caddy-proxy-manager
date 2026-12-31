package i18n

// Country and continent pickers.
func init() {
	register(map[string]string{
		"countries.label":           "Country",
		"countries.any":             "Any country",
		"countries.countries":       "Countries",
		"countries.continents":      "Continents",
		"countries.none_countries":  "No countries selected",
		"countries.none_continents": "No continents selected",
		"countries.search":          "Search by name or code...",
		"countries.clear":           "Clear all",
		"countries.remove":          "Remove {name}",
		"countries.tail_filter":     "Filters do not apply on their own during live tail. Click Filter to stop it and apply them.",
	}, map[string]string{
		"countries.label":           "Kraj",
		"countries.any":             "Dowolny kraj",
		"countries.countries":       "Kraje",
		"countries.continents":      "Kontynenty",
		"countries.none_countries":  "Nie wybrano krajów",
		"countries.none_continents": "Nie wybrano kontynentów",
		"countries.search":          "Szukaj po nazwie lub kodzie...",
		"countries.clear":           "Wyczyść wszystko",
		"countries.remove":          "Usuń: {name}",
		"countries.tail_filter":     "Podczas podglądu na żywo filtry nie działają od razu. Kliknij Filter, aby go zatrzymać i je zastosować.",
	})
}
