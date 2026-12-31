package i18n

func init() {
	register(map[string]string{
		"nodes.title":          "Nodes",
		"nodes.desc":           "Caddy servers that receive traffic and serve your hosts.",
		"nodes.apply_wg":       "Apply WG config",
		"nodes.add_manual":     "Add node manually",
		"nodes.autojoin":       "Auto-join",
		"nodes.autojoin_title": "Auto-join - one-command node",
		"nodes.autojoin_help":  "Generates a one-time token and a curl command. The new node installs WireGuard, Docker and Caddy, joins the mesh and registers itself. The manager picks up the new peer within about 10 seconds.",
		"nodes.group":          "Node group",
		"nodes.name_hint":      "Name hint (optional)",
		"nodes.max_routes":     "Max routes",
		"nodes.priority":       "Priority",
		"nodes.generate":       "Generate join command",
		"nodes.close":          "Close",
		"nodes.cancel":         "Cancel",
	}, map[string]string{
		"nodes.title":          "Węzły",
		"nodes.desc":           "Serwery Caddy, które przyjmują ruch i obsługują Twoje hosty.",
		"nodes.apply_wg":       "Zastosuj konfigurację WG",
		"nodes.add_manual":     "Dodaj węzeł ręcznie",
		"nodes.autojoin":       "Automatyczne dołączenie",
		"nodes.autojoin_title": "Automatyczne dołączenie - węzeł jednym poleceniem",
		"nodes.autojoin_help":  "Tworzy jednorazowy token i polecenie curl. Nowy węzeł instaluje WireGuard, Dockera i Caddy, dołącza do sieci i sam się rejestruje. Panel zauważy go w ciągu około 10 sekund.",
		"nodes.group":          "Grupa węzłów",
		"nodes.name_hint":      "Podpowiedź nazwy (opcjonalnie)",
		"nodes.max_routes":     "Maks. liczba tras",
		"nodes.priority":       "Priorytet",
		"nodes.generate":       "Wygeneruj polecenie dołączenia",
		"nodes.close":          "Zamknij",
		"nodes.cancel":         "Anuluj",
	})
}
