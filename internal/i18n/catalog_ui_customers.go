package i18n

// Page leads of the customer pages of the admin panel.
func init() {
	register(map[string]string{
		"users.sub":    "Staff and portal accounts, their roles and client scope.",
		"api_keys.sub": "Keys for calling the API as your user.",
		"plans.sub":    "Limits and features that a service gets.",
		"resellers.sub": "Partners who manage their own clients under their own brand.",
		"servers.sub":  "Backend machines that services forward traffic to.",
		"services.sub": "Each service gives a client a backend and a port range.",
	}, map[string]string{
		"users.sub":    "Konta pracowników i klientów, ich role i zakres klientów.",
		"api_keys.sub": "Klucze do wywoływania API w imieniu Twojego konta.",
		"plans.sub":    "Limity i funkcje, które dostaje usługa.",
		"resellers.sub": "Partnerzy, którzy obsługują własnych klientów pod własną marką.",
		"servers.sub":  "Serwery, na które usługi przekazują ruch.",
		"services.sub": "Każda usługa daje klientowi serwer docelowy i zakres portów.",
	})
}
