package sudogate

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/danielbodart/quoin/internal/sudomsg"
	"github.com/danielbodart/quoin/peer"
	"github.com/danielbodart/quoin/sudo"
	"golang.org/x/crypto/ssh"
)

// The Mac's gate, RemoteOnly, as the darwin plugin talks to it: remote
// mode with listed k and two host keys. Its rules are set where a Linux
// gate would read them, to show they are not.
func macHarness(t *testing.T, k ssh.Signer) (*harness, []ssh.PublicKey) {
	t.Helper()
	h := newHarness(t)
	h.g.RemoteOnly = true
	hosts := h.remote(k)
	exec, err := sudo.CompileExec(map[string]sudo.Rule{
		"/usr/bin/id **":            {Answer: sudo.Allow},
		"/usr/bin/true **":          {Answer: sudo.Refuse},
		bin + "systemctl restart *": {Answer: sudo.Ask},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.g.exec = exec
	return h, hosts
}

// macCmd is a Mac's sudo: a program in /usr/bin, a variable no Linux
// allowlist has, under an ssh login.
func macCmd(program string, argv ...string) sudoCmd {
	return sudoCmd{
		links: sshd(), program: program, argv: argv,
		info: []string{"runas_user=root", "cwd=/Users/dan"}, envp: []string{"PATH=/usr/bin", "__CF_USER_TEXT_ENCODING=0x1F5:0:0", "FOO=bar"},
		remote: true,
	}
}

// Every Mac sudo is the dialog, presence required, no window: no danger
// line, no variable line, no rule, whatever the command, as the darwin
// plugin built the message itself before the Mac had a gate.
func TestTheMacsMessageIsAlwaysTheDialogWithNoDangerVariablesRuleOrWindow(t *testing.T) {
	k := agentKey(t)
	h, hosts := macHarness(t, k)
	for _, cmd := range []sudoCmd{
		macCmd("/usr/bin/id", "id", "-un"),
		macCmd("/usr/bin/true", "true"),
		macCmd("/bin/sh", "sh", "-c", "rm -rf /"),
		macCmd(bin+"systemctl", "systemctl", "restart", "sshd.service"),
		{links: claude(100), program: "/usr/bin/id", argv: []string{"id"}, info: []string{"runas_user=root", "cwd=/Users/dan"}, remote: true},
	} {
		c := h.remoteSudo(500)
		c.send(approval(cmd))
		r := c.readMessage()
		want := &sudomsg.Message{
			Nonce:    r.msg.Nonce,
			HostKeys: [][]byte{hosts[0].Marshal(), hosts[1].Marshal()},
			User:     "dan", RunAs: "root", Cwd: "/Users/dan",
			Argv:     append([]string{cmd.program}, cmd.argv[1:]...),
			Links:    cmd.links,
			Decision: sudomsg.Dialog, Presence: sudomsg.Required, Window: 0,
		}
		if !reflect.DeepEqual(r.msg, want) {
			t.Errorf("%q: got %+v\nwant %+v", cmd.argv, r.msg, want)
		}
		for _, field := range []string{"!danger", "!env", "!rule", "!window-key"} {
			if bytes.Contains(r.raw, []byte(field)) {
				t.Errorf("%q: the message has %s", cmd.argv, field)
			}
		}
		if len(r.keys) != 1 || !bytes.Equal(r.keys[0], k.PublicKey().Marshal()) {
			t.Errorf("%q: listed %x", cmd.argv, r.keys)
		}
		c.send(signed(t, k, r.raw))
		c.want(replyYes, "")
	}
	h.none()
}

// A Mac's gate takes remote sudo alone: a local check-in and a 'G' are
// refused, and nothing is asked.
func TestTheMacsGateRefusesALocalCheckInAndAG(t *testing.T) {
	h, _ := macHarness(t, agentKey(t))
	c := h.dial(peer.Proc{UID: 0, Pid: 500, Start: 5000, PPid: 200})
	c.send(frame(kindCheckIn))
	c.want(replyNo, "")
	h.remoteSudo(501)
	g := h.dial(peer.Proc{UID: 0, Pid: 600, PPid: 501, PPidStart: 5010})
	g.send(frame(kindParent))
	g.want(replyNo, "")
	// A remote check-in by another uid is refused, as on Linux.
	u := h.dial(peer.Proc{UID: 501, Pid: 502, Start: 5020})
	u.send(frame(kindCheckIn, record('m', nil)))
	u.want(replyNo, "")
	h.none()
}

// What the darwin plugin checked itself, now the gate's alone: each answer
// the Mac's gate takes or refuses, and why. The agent's failures come as
// the plugin's 'f'.
func TestTheMacsGateChecksTheAnswerAsTheLinuxGateDoes(t *testing.T) {
	k, other := agentKey(t), agentKey(t)
	h, hosts := macHarness(t, k)
	golden, err := os.ReadFile(filepath.Join("..", "sudomsg", "testdata", "answer.bin"))
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(a sudomsg.Answer) []byte {
		b, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	here := sudomsg.Answer{Decision: sudomsg.Allow, Presence: sudomsg.Verified, Hops: []sudomsg.Hop{{HostKey: hosts[1].Marshal(), Forwarded: true}}}
	elsewhere := sudomsg.Answer{Decision: sudomsg.Allow, Presence: sudomsg.Verified, Hops: []sudomsg.Hop{{HostKey: edKey(t).Marshal(), Forwarded: true}}}
	window := verifiedAllow
	window.Window = 3600
	allow := marshal(verifiedAllow)
	sign := func(s ssh.Signer, data []byte) []byte {
		sig, err := s.Sign(rand.Reader, data)
		if err != nil {
			t.Fatal(err)
		}
		return ssh.Marshal(sig)
	}
	for _, tc := range []struct {
		name string
		s    func(raw []byte) []byte
		kind byte
		msg  string
	}{
		{"allow", func(raw []byte) []byte { return signed(t, k, raw) }, replyYes, ""},
		{"allow with this host last", func(raw []byte) []byte { return answer(t, k, raw, here) }, replyYes, ""},
		{"another host last", func(raw []byte) []byte { return answer(t, k, raw, elsewhere) }, replyNo, "quoin-sudo: the last hop is not this host"},
		{"cancelled", func(raw []byte) []byte {
			return answer(t, k, raw, sudomsg.Answer{Decision: sudomsg.Refuse, Presence: sudomsg.Verified})
		}, replyNo, "cancelled"},
		{"no presence", func(raw []byte) []byte {
			return answer(t, k, raw, sudomsg.Answer{Decision: sudomsg.Allow, Presence: sudomsg.PresenceNone})
		}, replyNo, "quoin-sudo: presence was required and not verified"},
		{"a window", func(raw []byte) []byte { return answer(t, k, raw, window) }, replyNo, "quoin-sudo: a window of 3600s, over the 0s offered"},
		{"Go's golden allow, an hour's window", func(raw []byte) []byte { return answerBytes(t, k, raw, golden) }, replyNo, "quoin-sudo: a window of 3600s, over the 0s offered"},
		{"malformed", func(raw []byte) []byte {
			return answerBytes(t, k, raw, []byte("\x00\x00\x00\x14quoin-sudo-answer-v1\x00\x00\x00\x00"))
		}, replyNo, "quoin-sudo: not an answer the gate takes"},
		{"a critical field", func(raw []byte) []byte {
			return answerBytes(t, k, raw, []byte("\x00\x00\x00\x14quoin-sudo-answer-v1"+"\x00\x00\x00\x0c\x00\x00\x00\x04!zzz\x00\x00\x00\x00"))
		}, replyNo, "quoin-sudo: not an answer the gate takes"},
		{"an unlisted key", func(raw []byte) []byte { return signed(t, other, raw) }, replyNo, "quoin-sudo: not a listed key"},
		{"signed by another key", func(raw []byte) []byte {
			return frame(kindSign, record('p', k.PublicKey().Marshal()), record('n', allow), record('g', sign(other, sudomsg.Signed(raw, allow))))
		}, replyNo, "signature did not verify"},
		{"signed over the message alone", func(raw []byte) []byte {
			return frame(kindSign, record('p', k.PublicKey().Marshal()), record('n', allow), record('g', sign(k, raw)))
		}, replyNo, "signature did not verify"},
		{"the agent refused", func([]byte) []byte { return failed("the forwarded agent refused") }, replyNo, "quoin-sudo: the forwarded agent refused"},
		{"the agent hung up", func([]byte) []byte { return failed("the forwarded agent hung up") }, replyNo, "quoin-sudo: the forwarded agent hung up"},
		{"garbage or a plain sign", func([]byte) []byte { return failed("the forwarded agent sent garbage") }, replyNo, "quoin-sudo: the forwarded agent sent garbage"},
		{"no listed key in the agent", func([]byte) []byte { return failed("no listed key in the forwarded agent") }, replyNo, "quoin-sudo: no listed key in the forwarded agent"},
		{"no agent", func([]byte) []byte { return failed("cannot connect to the forwarded agent") }, replyNo, "quoin-sudo: cannot connect to the forwarded agent"},
	} {
		c := h.remoteSudo(500)
		c.send(approval(macCmd("/usr/bin/id", "id", "-un")))
		c.send(tc.s(c.readMessage().raw))
		if kind, msg := c.read(); kind != tc.kind || msg != tc.msg {
			t.Errorf("%s: got %q %q, want %q %q", tc.name, kind, msg, tc.kind, tc.msg)
		}
	}
	if !strings.Contains(h.log.String(), `"source":"signature"`) || !strings.Contains(h.log.String(), `"source":"signer"`) {
		t.Errorf("the journal:\n%s", h.log.String())
	}
	h.none()
}

// An allow never opens a window on a Mac: the next sudo of the same claude
// is the dialog again.
func TestTheMacsGateOpensNoWindow(t *testing.T) {
	k := agentKey(t)
	h, _ := macHarness(t, k)
	for i := range 2 {
		c := h.remoteSudo(500 + i)
		c.send(approval(remoteFrom(100, "foo")))
		r := c.readMessage()
		if m := r.msg; m.Decision != sudomsg.Dialog || m.Presence != sudomsg.Required || m.Window != 0 || m.WindowKey != nil {
			t.Fatalf("sudo %d: %+v", i, m)
		}
		c.send(signed(t, k, r.raw))
		c.want(replyYes, "")
	}
	if len(h.g.windows) != 0 {
		t.Errorf("windows %+v", h.g.windows)
	}
}
