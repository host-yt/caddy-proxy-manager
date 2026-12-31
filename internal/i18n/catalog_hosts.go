package i18n

// Strings of the Hosts list and the add-host form. "Domain" is the computed
// parent domain; "Host groups" are the separate, manually assigned ones.
func init() {
	register(map[string]string{
		"hosts.view":             "List view",
		"hosts.view_grouped":     "Grouped by domain",
		"hosts.view_flat":        "Flat list",
		"hosts.domain":           "Domain",
		"hosts.back":             "All domains",
		"hosts.zone_hosts":       "Hosts",
		"hosts.scan_capped":      "Too many hosts to group them all. Grouped only the most recently changed",
		"hosts.scan_capped_hint": "Counts below cover only these. Search, open a domain or use the flat list to see the rest.",
		"hosts.zone_active":      "Active",
		"hosts.zone_failed":      "Failed",
		"hosts.zone_pending":     "Pending",
		"hosts.zone_select":      "Select shown hosts",
		"hosts.zone_add":         "Add host",
		"hosts.zone_show_all":    "Show all hosts",
		"hosts.zone_not_shown":   "Not shown here",
		"hosts.page":             "Page",
		"hosts.domains_total":    "Domains",
		"hosts.new_prefix_hint":  "Type the subdomain before the dot, or clear the dot to use the domain itself.",
	}, map[string]string{
		"hosts.view":             "Widok listy",
		"hosts.view_grouped":     "Według domen",
		"hosts.view_flat":        "Zwykła lista",
		"hosts.domain":           "Domena",
		"hosts.back":             "Wszystkie domeny",
		"hosts.zone_hosts":       "Hosty",
		"hosts.scan_capped":      "Za dużo hostów, aby pogrupować wszystkie. Pogrupowano tylko ostatnio zmienione",
		"hosts.scan_capped_hint": "Liczniki poniżej obejmują tylko je. Resztę znajdziesz przez wyszukiwanie, widok domeny lub płaską listę.",
		"hosts.zone_active":      "Aktywne",
		"hosts.zone_failed":      "Z błędem",
		"hosts.zone_pending":     "Oczekujące",
		"hosts.zone_select":      "Zaznacz widoczne hosty",
		"hosts.zone_add":         "Dodaj host",
		"hosts.zone_show_all":    "Pokaż wszystkie hosty",
		"hosts.zone_not_shown":   "Niewidoczne tutaj",
		"hosts.page":             "Strona",
		"hosts.domains_total":    "Domeny",
		"hosts.new_prefix_hint":  "Wpisz subdomenę przed kropką albo usuń kropkę, aby użyć samej domeny.",
	})
}
