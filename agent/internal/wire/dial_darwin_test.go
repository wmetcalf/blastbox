package wire

import (
	"net"
	"testing"
	"time"
)

func TestBoundIngressSocket(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, name := range []string{"", "lo0", "missing999"} {
		d := IngressDialer(name, time.Second)
		conn, err := d.Dial("tcp", l.Addr().String())
		if conn != nil {
			conn.Close()
		}
		if (err != nil) != (name == "missing999") {
			t.Fatalf("%q: %v", name, err)
		}
	}
}
