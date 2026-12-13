package security

import (
	"net"
	"testing"
)

func TestIsDangerousProxyBackendCloudMetadata(t *testing.T) {
	for addr, want := range map[string]bool{
		"100.100.100.200":        true,
		"::ffff:100.100.100.200": true,
		"fd00:ec2::254":          true,
		"169.254.169.254":        true,
		"100.100.100.201":        false,
		"fd00:ec2::255":          false,
		"10.0.0.5":               false,
	} {
		if got := IsDangerousProxyBackend(net.ParseIP(addr)); got != want {
			t.Errorf("IsDangerousProxyBackend(%s) = %v, want %v", addr, got, want)
		}
	}
}
