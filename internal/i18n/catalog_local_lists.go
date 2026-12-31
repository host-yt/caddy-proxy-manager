package i18n

// Filter boxes of admin lists that are rendered whole and filtered in the browser.
func init() {
	register(map[string]string{
		"locallist.streams":       "Filter by port, backend, node or status...",
		"locallist.tunnels":       "Filter by name, client, node, IP or status...",
		"locallist.nodes":         "Filter by name, host, IP, group or health...",
		"locallist.manual_certs":  "Filter by name or common name...",
		"locallist.certs":         "Filter by domain, node, client or status...",
		"locallist.node_groups":   "Filter by name or mode...",
		"locallist.plans":         "Filter by name, kind or node group...",
		"locallist.servers":       "Filter by name, IP, owner or notes...",
		"locallist.mtls":          "Filter by subject, serial, role or status...",
		"locallist.dns_providers": "Filter by zone or provider...",
		"locallist.webhooks":      "Filter by name, URL or event...",
		"locallist.deliveries":    "Filter by event, status or error...",
		"locallist.access_groups": "Filter by group, client or member...",
		"locallist.status":        "Status",
		"locallist.select_all":    "Select all visible rows",
		"locallist.newest_500":    "Only the newest 500 tunnels are listed and searched.",
		"locallist.first_500":     "Only the first 500 certificates are listed and searched.",
	}, map[string]string{
		"locallist.streams":       "Filtruj po porcie, backendzie, węźle lub statusie...",
		"locallist.tunnels":       "Filtruj po nazwie, kliencie, węźle, IP lub statusie...",
		"locallist.nodes":         "Filtruj po nazwie, hoście, IP, grupie lub stanie...",
		"locallist.manual_certs":  "Filtruj po nazwie lub nazwie domenowej (CN)...",
		"locallist.certs":         "Filtruj po domenie, węźle, kliencie lub statusie...",
		"locallist.node_groups":   "Filtruj po nazwie lub trybie...",
		"locallist.plans":         "Filtruj po nazwie, rodzaju lub grupie węzłów...",
		"locallist.servers":       "Filtruj po nazwie, IP, właścicielu lub notatkach...",
		"locallist.mtls":          "Filtruj po podmiocie, numerze seryjnym, roli lub statusie...",
		"locallist.dns_providers": "Filtruj po strefie lub dostawcy...",
		"locallist.webhooks":      "Filtruj po nazwie, adresie URL lub zdarzeniu...",
		"locallist.deliveries":    "Filtruj po zdarzeniu, statusie lub błędzie...",
		"locallist.access_groups": "Filtruj po grupie, kliencie lub członku...",
		"locallist.status":        "Status",
		"locallist.select_all":    "Zaznacz wszystkie widoczne wiersze",
		"locallist.newest_500":    "Lista i wyszukiwanie obejmują tylko 500 najnowszych tuneli.",
		"locallist.first_500":     "Lista i wyszukiwanie obejmują tylko pierwsze 500 certyfikatów.",
	})
}
