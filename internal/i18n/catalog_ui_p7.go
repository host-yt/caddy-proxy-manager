package i18n

func init() {
	register(map[string]string{
		"ui.p7.alerts_sub":     "Alerts fire when a monitored condition trips, such as a node going offline or a certificate getting stuck.",
		"ui.p7.worldmap_sub":   "Visitor requests by country.",
		"ui.p7.map_sub":        "Clients, services, hosts, edge nodes and WireGuard peers at a glance.",
		"ui.p7.legacy_why":     "Why were they revoked?",
		"ui.p7.webhook_events": "Supported event types",
	}, map[string]string{
		"ui.p7.alerts_sub":     "Alerty uruchamiają się, gdy wystąpi monitorowany problem, np. węzeł przestaje działać albo certyfikat utknie.",
		"ui.p7.worldmap_sub":   "Żądania odwiedzających według krajów.",
		"ui.p7.map_sub":        "Klienci, usługi, hosty, węzły brzegowe i peery WireGuard w jednym miejscu.",
		"ui.p7.legacy_why":     "Dlaczego zostały cofnięte?",
		"ui.p7.webhook_events": "Obsługiwane typy zdarzeń",
	})
}
