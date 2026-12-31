package handlers

import (
	"slices"
	"testing"
)

func TestMTLSPathRolesFailClosed(t *testing.T) {
	rules := []pathRule{{"/*", "user"}, {"/admin/*", "admin"}, {"/admin/public/*", "viewer"}, {"/ops*", "ops"}}
	for _, tc := range []struct {
		path, want string
	}{
		{"/admin/x", "admin"},
		{"/ADMIN/x", "admin"},
		{"/admin", "admin"},
		{"/ops/x", "ops"},
		{"/admin/Public/x", "admin"}, // strict reading still applies
	} {
		if got := mostSpecificRoles(tc.path, rules); !slices.Contains(got, tc.want) {
			t.Errorf("%s: roles %v lack %q", tc.path, got, tc.want)
		}
	}
	for _, bad := range []string{"admin/*", "/a/*/b", ""} {
		if validMTLSPathPattern(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
