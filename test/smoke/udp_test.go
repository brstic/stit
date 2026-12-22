package smoke

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newDatagramEcho answers every datagram with the port it came from and its
// content.
func newDatagramEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err == nil {
				pc.WriteTo(append(fmt.Appendf(nil, "%d ", from.(*net.UDPAddr).Port), buf[:n]...), from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// udpForward uses a udp service as an installed client does: two programs on
// one local port, each with its own flow and its own answers.
func udpForward(t *testing.T, r *rig, home string, port int) {
	t.Helper()
	if res := r.stit(home, "connect", "names", "-L", fmt.Sprint(port), "--purpose", "maintenance"); res.code != 2 || !strings.Contains(res.stderr, "add --udp") {
		t.Fatalf("a udp service forwarded as a stream: exit %d %s", res.code, res.stderr)
	}
	if res := r.stit(home, "connect", "orders-db", "--udp", "-L", fmt.Sprint(port), "--purpose", "maintenance"); res.code != 2 || !strings.Contains(res.stderr, "leave out --udp") {
		t.Fatalf("a tcp service forwarded as datagrams: exit %d %s", res.code, res.stderr)
	}
	fwd := exec.Command(filepath.Join(r.bin, "stit"), "connect", "names", "--udp", "-L", fmt.Sprint(port), "--purpose", "maintenance")
	fwd.Env = append(os.Environ(), "STIT_HOME="+home, "STIT_TOKEN=", "STIT_CONTROL=")
	out, err := fwd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	fwd.Stderr = &said
	if err := fwd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := time.AfterFunc(30*time.Second, func() { fwd.Process.Kill() })
	defer stop.Stop()
	line, _ := bufio.NewReader(out).ReadString('\n')
	if want := fmt.Sprintf("forwarding 127.0.0.1:%d -> names\n", port); line != want {
		fwd.Process.Kill()
		fwd.Wait()
		t.Fatalf("forwarder said %q, want %q\n%s", line, want, said.String())
	}
	seen := map[string]bool{}
	var programs []net.Conn
	for range 2 {
		c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		programs = append(programs, c)
	}
	buf := make([]byte, 65535)
	for round := range 3 {
		for i, c := range programs {
			want := strings.Repeat("d", 1+round*600) + fmt.Sprint(i)
			c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Write([]byte(want)); err != nil {
				t.Fatal(err)
			}
			n, err := c.Read(buf)
			from, got, _ := strings.Cut(string(buf[:n]), " ")
			if err != nil || got != want {
				t.Fatalf("program %d, round %d: %d bytes, %v\n", i, round, n, err)
			}
			seen[from] = true
		}
	}
	if len(seen) != 2 {
		t.Errorf("two programs came to the service from %d ports", len(seen))
	}
	fwd.Process.Signal(os.Interrupt)
	if err := fwd.Wait(); err != nil {
		t.Fatalf("the forwarder ended with %v\n%s", err, said.String())
	}
	if !strings.Contains(said.String(), "ended") {
		t.Errorf("the session was not ended: %s", said.String())
	}
}
