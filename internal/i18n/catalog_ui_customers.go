package i18n

// Page leads of the customer pages of the admin panel.
func init() {
	register(map[string]string{
		"servers.sub":  "Backend machines that services forward traffic to.",
		"services.sub": "Each service gives a client a backend and a port range.",
	}, map[string]string{
		"servers.sub":  "Serwery, na które usługi przekazują ruch.",
		"services.sub": "Każda usługa daje klientowi serwer docelowy i zakres portów.",
	})
}
