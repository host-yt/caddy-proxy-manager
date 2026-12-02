package view

import (
	"strings"
	"testing"
)

// A pending node gets Approve, not Enable/Resync: both refuse until approval.
// A legacy enabled-but-unapproved row keeps Disable.
func TestNodesTemplateHidesEnableAndResyncForPendingNode(t *testing.T) {
	at, err := LoadAdminTemplates()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	var sb strings.Builder
	if err := at.t.ExecuteTemplate(&sb, "nodes", map[string]any{
		"CSRF": "x", "CSPNonce": "n",
		"Nodes": []map[string]any{
			{"ID": 1, "Name": "approved", "Approved": true, "Enabled": false},
			{"ID": 2, "Name": "pending", "Approved": false, "Enabled": false},
			{"ID": 3, "Name": "legacy", "Approved": false, "Enabled": true},
		},
		"Groups": []map[string]any{},
	}); err != nil {
		t.Fatalf("execute nodes: %v", err)
	}
	out := sb.String()
	for _, want := range []string{"/admin/nodes/1/toggle", "/admin/nodes/1/resync", "/admin/nodes/2/approve", "/admin/nodes/3/toggle"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"/admin/nodes/2/toggle", "/admin/nodes/2/resync", "/admin/nodes/3/resync", "/admin/nodes/1/approve"} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
}
