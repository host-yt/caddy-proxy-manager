package i18n

// Client portal strings.
func init() {
	register(map[string]string{
		"portal.search":           "Search",
		"portal.shown":            "Shown:",
		"portal.routes.search":    "Search domains or services",
		"portal.routes.count":     "Routes:",
		"portal.routes.no_match":  "No routes match your search",
		"portal.routes.show_all":  "Show all routes",
		"portal.routes.filter":    "Filter routes",
		"portal.services.filter":  "Filter services",
		"portal.tunnels.filter":   "Filter tunnels",
		"portal.tunnels.cap":      "This page lists the 200 newest tunnels at most.",
		"portal.keys.filter":      "Filter API tokens",
		"portal.route.new_title":  "New route",
		"portal.route.edit_title": "Edit route",
	}, map[string]string{
		"portal.search":           "Szukaj",
		"portal.shown":            "Widoczne:",
		"portal.routes.search":    "Szukaj domen lub usług",
		"portal.routes.count":     "Trasy:",
		"portal.routes.no_match":  "Żadna trasa nie pasuje do wyszukiwania",
		"portal.routes.show_all":  "Pokaż wszystkie trasy",
		"portal.routes.filter":    "Filtruj trasy",
		"portal.services.filter":  "Filtruj usługi",
		"portal.tunnels.filter":   "Filtruj tunele",
		"portal.tunnels.cap":      "Ta strona pokazuje najwyżej 200 najnowszych tuneli.",
		"portal.keys.filter":      "Filtruj tokeny API",
		"portal.route.new_title":  "Nowa trasa",
		"portal.route.edit_title": "Edycja trasy",
	})
}
