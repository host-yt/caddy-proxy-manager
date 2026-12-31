package i18n

// Page leads of the customer pages of the admin panel.
func init() {
	register(map[string]string{
		"plans.sub":    "Limits and features that a service gets.",
		"resellers.sub": "Partners who manage their own clients under their own brand.",
		"servers.sub":  "Backend machines that services forward traffic to.",
		"services.sub": "Each service gives a client a backend and a port range.",
	}, map[string]string{
		"plans.sub":    "Limity i funkcje, które dostaje usługa.",
		"resellers.sub": "Partnerzy, którzy obsługują własnych klientów pod własną marką.",
		"servers.sub":  "Serwery, na które usługi przekazują ruch.",
		"services.sub": "Każda usługa daje klientowi serwer docelowy i zakres portów.",
	})
}
