package sudogate

import (
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielbodart/quoin/peer"
)

// eof is that the gate has closed the connection after what was read.
func (c *client) eof() {
	c.t.Helper()
	var b [1]byte
	if n, err := c.c.Read(b[:]); n != 0 || err != io.EOF {
		c.t.Fatalf("read %d bytes, %v, want EOF", n, err)
	}
}

func TestShutdownTellsAWaitingDialogToAskAgainAndWithdrawsIt(t *testing.T) {
	h := newHarness(t)
	c := h.sudo(500)
	c.send(approval(restart(claude(100), "foo")))
	a := h.next()
	h.g.Shutdown()
	c.want(replyRestart, restartMessage)
	c.eof()
	<-a.withdrawn
	<-c.served
	if log := h.log.String(); !strings.Contains(log, `"outcome":"restart"`) || strings.Contains(log, `"outcome":"refuse"`) {
		t.Errorf("the journal says:\n%s", log)
	}
}

func TestShutdownTellsARemoteSudoWaitingOnItsAgentToAskAgain(t *testing.T) {
	h := newHarness(t)
	k := agentKey(t)
	h.remote(k)
	c := h.remoteSudo(500)
	c.send(approval(remoteCmd("foo")))
	r := c.readMessage()
	h.g.Shutdown()
	c.want(replyRestart, restartMessage)
	c.eof()
	// The answer that comes after is never taken.
	c.c.Write(signed(t, k, r.raw))
	<-c.served
	if strings.Contains(h.log.String(), `"outcome":"allow"`) {
		t.Errorf("an answer after the restart was taken:\n%s", h.log.String())
	}
}

func TestAConnectionAfterShutdownIsToldToAskAgain(t *testing.T) {
	h := newHarness(t)
	h.g.Shutdown()
	c := h.dial(peer.Proc{UID: 0, Pid: 500, Start: 5000, PPid: 200})
	c.want(replyRestart, restartMessage)
	c.eof()
}

func TestAnAnsweredSudoIsNotToldToAskAgain(t *testing.T) {
	h := newHarness(t)
	c := h.sudo(500)
	c.send(approval(restart(claude(100), "foo")))
	h.next().reply <- answered{}
	c.want(replyNo, "cancelled")
	h.g.Shutdown()
	// The 'R' goes to a sudo that reads nothing more, and is harmless; the
	// gate sends nothing after it.
	c.want(replyRestart, restartMessage)
	c.eof()
}

func TestServeReturnsNilAfterShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gate.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gate{User: "dan", Log: slog.New(slog.DiscardHandler)}
	served := make(chan error, 1)
	go func() { served <- g.Serve(ln) }()
	// Serve has set its listener up once a connection is served.
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	g.Shutdown()
	if err := <-served; err != nil {
		t.Fatalf("Serve returned %v", err)
	}
}
