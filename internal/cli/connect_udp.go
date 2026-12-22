package cli

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/brstic/stit/internal/tunnel"
)

const (
	// udpQuiet ends the flow of a local program that has said and heard
	// nothing for so long: with datagrams nobody hangs up.
	udpQuiet = 2 * time.Minute
	// udpRetry is how long a program whose flow was refused is not heard, so
	// that not every datagram asks again and uses up the grant.
	udpRetry = 5 * time.Second
	// udpWaiting is how many datagrams wait for a flow; more are lost, as
	// they would be on a slow network.
	udpWaiting = 64
	// udpPrograms bounds the local addresses served at a time.
	udpPrograms = 256
)

// datagrams forwards a local UDP port. Every local address that sends to it
// gets a flow of its own, and the answers of that flow.
type datagrams struct {
	f     *forwarder
	pc    *net.UDPConn
	quiet time.Duration

	mu    sync.Mutex
	peers map[netip.AddrPort]chan []byte
}

func (d *datagrams) serve(ctx context.Context) {
	d.peers = map[netip.AddrPort]chan []byte{}
	buf := make([]byte, tunnel.MaxDatagram)
	for {
		n, from, err := d.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || isClosed(err) {
				return
			}
			continue // the answer to something sent earlier
		}
		d.mu.Lock()
		waiting := d.peers[from]
		if waiting == nil && len(d.peers) < udpPrograms {
			waiting = make(chan []byte, udpWaiting)
			d.peers[from] = waiting
			go d.flow(ctx, from, waiting)
		}
		d.mu.Unlock()
		select {
		case waiting <- append([]byte(nil), buf[:n]...):
		default: // also for a program that is one too many
		}
	}
}

func (d *datagrams) flow(ctx context.Context, from netip.AddrPort, waiting chan []byte) {
	defer func() {
		d.mu.Lock()
		delete(d.peers, from)
		d.mu.Unlock()
	}()
	up, err := d.f.dial(ctx)
	if err != nil {
		d.f.failed(err)
		select {
		case <-ctx.Done():
		case <-time.After(udpRetry):
		}
		return
	}
	d.f.track(up, true)
	defer d.f.track(up, false)
	n := d.f.flows.Add(1)
	d.f.e.errf("flow %d open (%s)\n", n, up.Flow)
	defer d.f.e.errf("flow %d closed\n", n)
	c := tunnel.NewDatagrams(up)
	heard := make(chan struct{}, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		buf := make([]byte, tunnel.MaxDatagram)
		for {
			n, err := c.Receive(buf)
			if err != nil {
				return
			}
			d.pc.WriteToUDPAddrPort(buf[:n], from)
			select {
			case heard <- struct{}{}:
			default:
			}
		}
	}()
	// The reader is done before the address may get another flow.
	defer func() { c.Close(); <-ended }()
	quiet := time.NewTimer(d.quiet)
	defer quiet.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ended:
			return
		case <-quiet.C:
			return
		case <-heard:
		case p := <-waiting:
			if c.Send(p) != nil {
				return
			}
		}
		quiet.Reset(d.quiet)
	}
}
