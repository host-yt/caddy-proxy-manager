package i18n

// Per-key IP allowlist on both API key pages.
func init() {
	//nolint:gosec // UI texts that mention tokens and keys, no credentials
	register(map[string]string{
		"apikey_allow.col":           "Allowed addresses",
		"apikey_allow.any":           "Any address",
		"apikey_allow.edit":          "Change",
		"apikey_allow.save":          "Save addresses",
		"apikey_allow.label":         "Allowed IP addresses (optional)",
		"apikey_allow.help":          "One IPv4 or IPv6 address or CIDR range per line, up to 32. Leave empty to allow any address. If the caller can use both IPv4 and IPv6, list both.",
		"apikey_allow.your_ip":       "The panel currently sees this browser as",
		"apikey_allow.proxy_help":    "If the panel runs behind a proxy, APP_TRUSTED_PROXIES must be set correctly. Otherwise the panel sees the proxy's address instead of the caller's.",
		"apikey_allow.saved":         "Allowed addresses saved.",
		"apikey_allow.err_entry":     "Not a valid IP address or CIDR range: %s. Nothing was saved.",
		"apikey_allow.err_too_many":  "Too many addresses: a key can have at most %d. Nothing was saved.",
		"apikey_allow.err_missing":   "The list of allowed addresses was not sent. Nothing was saved.",
		"apikey_allow.err_not_found": "API key not found.",
		"apikey_allow.err_revoked":   "This key is revoked and can no longer be changed.",
		"apikey_allow.err_save":      "Could not save the allowed addresses. Try again.",
	}, map[string]string{
		"apikey_allow.col":           "Dozwolone adresy",
		"apikey_allow.any":           "Dowolny adres",
		"apikey_allow.edit":          "Zmień",
		"apikey_allow.save":          "Zapisz adresy",
		"apikey_allow.label":         "Dozwolone adresy IP (opcjonalnie)",
		"apikey_allow.help":          "Jeden adres IPv4 lub IPv6 albo zakres CIDR w wierszu, najwyżej 32. Puste pole oznacza dowolny adres. Jeśli klucz będzie używany przez IPv4 i IPv6, podaj oba adresy.",
		"apikey_allow.your_ip":       "Panel widzi teraz tę przeglądarkę pod adresem",
		"apikey_allow.proxy_help":    "Jeśli panel działa za proxy, zmienna APP_TRUSTED_PROXIES musi być poprawnie ustawiona. Inaczej panel zobaczy adres proxy zamiast adresu, z którego użyto klucza.",
		"apikey_allow.saved":         "Zapisano dozwolone adresy.",
		"apikey_allow.err_entry":     "To nie jest poprawny adres IP ani zakres CIDR: %s. Nic nie zapisano.",
		"apikey_allow.err_too_many":  "Za dużo adresów: klucz może mieć ich najwyżej %d. Nic nie zapisano.",
		"apikey_allow.err_missing":   "Nie przesłano listy dozwolonych adresów. Nic nie zapisano.",
		"apikey_allow.err_not_found": "Nie znaleziono klucza API.",
		"apikey_allow.err_revoked":   "Ten klucz jest unieważniony i nie można go już zmienić.",
		"apikey_allow.err_save":      "Nie udało się zapisać dozwolonych adresów. Spróbuj ponownie.",
	})
}
