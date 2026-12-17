package gateway

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/policy"
)

// WebSocket close codes used by the gateway.
const (
	wsProtocolError = 1002
	wsPolicy        = 1008
	wsTooBig        = 1009
)

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func closeFrame(code uint16, masked bool) []byte {
	payload := []byte{byte(code >> 8), byte(code)}
	if !masked {
		return append([]byte{0x88, 2}, payload...)
	}
	// A zero mask is a valid mask; the payload is then sent as is.
	return append([]byte{0x88, 0x82, 0, 0, 0, 0}, payload...)
}

// wsLimits is the state of one direction of an upgraded connection.
type wsLimits struct {
	fromClient  bool
	maxMessage  int64
	maxMessages int
	messages    int
	current     int64
}

var errWS = errors.New("gateway: websocket limit")

// pump copies frames from src to dst and enforces the limits of the route.
// It returns the close code to send when it stops a connection itself.
func (l *wsLimits) pump(src *bufio.Reader, dst io.Writer) (uint16, error) {
	var hdr [14]byte
	for {
		if _, err := io.ReadFull(src, hdr[:2]); err != nil {
			return 0, err
		}
		fin, rsv, opcode := hdr[0]&0x80 != 0, hdr[0]&0x70, hdr[0]&0x0f
		masked, n := hdr[1]&0x80 != 0, int64(hdr[1]&0x7f)
		used := 2
		// No extension was negotiated, so reserved bits mean a frame this
		// gateway cannot measure. Clients mask, servers do not.
		if rsv != 0 || masked != l.fromClient {
			return wsProtocolError, errWS
		}
		switch n {
		case 126:
			if _, err := io.ReadFull(src, hdr[2:4]); err != nil {
				return 0, err
			}
			n, used = int64(binary.BigEndian.Uint16(hdr[2:4])), 4
		case 127:
			if _, err := io.ReadFull(src, hdr[2:10]); err != nil {
				return 0, err
			}
			v := binary.BigEndian.Uint64(hdr[2:10])
			if v > 1<<62 {
				return wsProtocolError, errWS
			}
			n, used = int64(v), 10
		}
		control := opcode >= 0x8
		switch {
		case control:
			if !fin || n > 125 || opcode > 0xA {
				return wsProtocolError, errWS
			}
		case opcode == 0x1 || opcode == 0x2:
			if l.current != 0 {
				return wsProtocolError, errWS // a new message inside a fragmented one
			}
			l.current = n
		case opcode == 0x0:
			l.current += n
		default:
			return wsProtocolError, errWS
		}
		if !control {
			if l.current > l.maxMessage {
				return wsTooBig, errWS
			}
			if fin {
				l.current = 0
				if l.messages++; l.maxMessages > 0 && l.messages > l.maxMessages {
					return wsPolicy, errWS
				}
			} else if l.current == 0 {
				l.current = 1 // an empty first fragment still opens a message
			}
		}
		if masked {
			if _, err := io.ReadFull(src, hdr[used:used+4]); err != nil {
				return 0, err
			}
			used += 4
		}
		if _, err := dst.Write(hdr[:used]); err != nil {
			return 0, err
		}
		if _, err := io.CopyN(dst, src, n); err != nil {
			return 0, err
		}
		if opcode == 0x8 {
			return 0, io.EOF
		}
	}
}

func (g *Gateway) dialBackend(ctx context.Context, be Backend) (net.Conn, error) {
	if be.Dial != nil {
		return be.Dial(ctx)
	}
	u, err := url.Parse(be.URL)
	if err != nil || u.Scheme != "http" {
		return nil, errors.New("gateway: backend needs a Dial function for this scheme")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", u.Host)
}

func (g *Gateway) serveWebSocket(x *exchange) {
	r, ws := x.r, x.route.WebSocket
	key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if r.Method != http.MethodGet || !headerHas(r.Header, "Upgrade", "websocket") || !headerHas(r.Header, "Connection", "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" || err != nil || len(key) != 16 || r.ContentLength != 0 {
		x.refuse(http.StatusBadRequest, "websocket_handshake", "this route only accepts a WebSocket handshake")
		return
	}
	be, ok := g.Backends[x.rp.Spec.Workload]
	if !ok {
		x.refuse(http.StatusServiceUnavailable, "backend_unavailable", "the application is not reachable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	up, err := g.dialBackend(ctx, be)
	if err != nil {
		x.refuse(http.StatusBadGateway, "backend_error", "the application did not answer")
		return
	}
	defer up.Close()
	// The handshake the backend sees is written here. Extensions are not
	// offered, so every frame stays measurable.
	target := x.path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	h := x.forwardHeaders()
	h.Del("Sec-WebSocket-Extensions")
	h.Set("Upgrade", "websocket")
	h.Set("Connection", "Upgrade")
	var req strings.Builder
	req.WriteString("GET " + target + " HTTP/1.1\r\nHost: " + x.host + "\r\n")
	h.Write(&req)
	req.WriteString("\r\n")
	up.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(up, req.String()); err != nil {
		x.refuse(http.StatusBadGateway, "backend_error", "the application did not answer")
		return
	}
	upr := bufio.NewReader(up)
	resp, err := http.ReadResponse(upr, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols || !headerHas(resp.Header, "Upgrade", "websocket") {
		x.refuse(http.StatusBadGateway, "backend_refused_upgrade", "the application did not accept the connection")
		return
	}
	hj, ok := x.w.(http.Hijacker)
	if !ok {
		x.refuse(http.StatusInternalServerError, "upgrade_unsupported", "the connection cannot be upgraded")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	var out strings.Builder
	out.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + resp.Header.Get("Sec-WebSocket-Accept") + "\r\n")
	if p := resp.Header.Get("Sec-WebSocket-Protocol"); p != "" && headerHas(r.Header, "Sec-WebSocket-Protocol", p) {
		out.WriteString("Sec-WebSocket-Protocol: " + p + "\r\n")
	}
	out.WriteString("Stit-Request-Id: " + x.id + "\r\n\r\n")
	if _, err := io.WriteString(conn, out.String()); err != nil {
		return
	}
	g.count("websocket")
	g.relayWebSocket(x, ws, conn, rw.Reader, up, upr)
}

func (g *Gateway) relayWebSocket(x *exchange, ws *policy.WebSocket, client net.Conn, cr *bufio.Reader, up net.Conn, ur *bufio.Reader) {
	seconds := ws.MaxSeconds
	if seconds <= 0 {
		seconds = 3600
	}
	maxMsg := ws.MaxMessageBytes
	if maxMsg <= 0 {
		maxMsg = 64 << 10
	}
	// The whole connection has one deadline; it is not extended by traffic.
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	client.SetDeadline(deadline)
	up.SetDeadline(deadline)

	var once sync.Once
	reason := "closed"
	stop := func(code uint16, why string) {
		once.Do(func() {
			reason = why
			if code != 0 {
				client.SetWriteDeadline(time.Now().Add(time.Second))
				client.Write(closeFrame(code, false))
				up.SetWriteDeadline(time.Now().Add(time.Second))
				up.Write(closeFrame(code, true))
			}
			client.Close()
			up.Close()
		})
	}
	why := func(code uint16, err error) string {
		var ne net.Error
		switch {
		case code == wsTooBig:
			return "message_too_large"
		case code == wsPolicy:
			return "message_limit"
		case code == wsProtocolError:
			return "protocol_error"
		case errors.As(err, &ne) && ne.Timeout():
			return "duration_limit"
		}
		return "closed"
	}
	done := make(chan struct{}, 2)
	go func() {
		l := &wsLimits{fromClient: true, maxMessage: maxMsg, maxMessages: ws.MaxMessages}
		code, err := l.pump(cr, up)
		stop(code, why(code, err))
		done <- struct{}{}
	}()
	go func() {
		l := &wsLimits{maxMessage: maxMsg}
		code, err := l.pump(ur, client)
		stop(code, why(code, err))
		done <- struct{}{}
	}()
	<-done
	<-done
	if reason != "closed" {
		g.count("refused:websocket_" + reason)
		x.event("gateway.refused", "websocket_"+reason, nil)
	}
}
