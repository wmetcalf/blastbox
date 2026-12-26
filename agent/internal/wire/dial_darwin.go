package wire

import (
	"fmt"
	"net"
	"syscall"
	"time"
)

// IngressDialer scopes only the private ingress socket. Resolve the interface on
// each connection so a sleep/wake cycle or VPN reconnect cannot stale its index.
func IngressDialer(name string, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if name == "" {
		return d
	}
	d.Control = func(network, address string, c syscall.RawConn) error {
		if network != "tcp4" {
			return fmt.Errorf("unexpected ingress network %s", network)
		}
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		var bindErr error
		err = c.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
		})
		if err != nil {
			return err
		}
		return bindErr
	}
	return d
}
