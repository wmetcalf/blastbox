//go:build !darwin

package wire

import (
	"net"
	"time"
)

// IngressDialer uses the default routing table. Config rejects interface
// overrides outside macOS.
func IngressDialer(_ string, timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout}
}
