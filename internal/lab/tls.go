package lab

import (
	"crypto/tls"
	"net"

	"github.com/brstic/stit/internal/relay"
)

func tlsListener(raw net.Listener, r *relay.Relay) net.Listener {
	return tls.NewListener(raw, r.ClientTLS())
}
