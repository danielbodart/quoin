// Package sudogate decides each no-tty sudo that quoin-sudo's plugin sends
// it: check-ins, then one decision, local or remote, by the same rules,
// danger lines and windows -- allow, refuse, a dialog that checks a person
// or a question that does not -- and each claude's window, which only its
// opener answers inside. Only the asking differs: a local sudo is asked in
// this host's galley, a remote one through the forwarded agent, whose
// signed answer the gate checks.
package sudogate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/danielbodart/quoin/courier"
	"github.com/danielbodart/quoin/execrule"
	"github.com/danielbodart/quoin/internal/galleyask"
	"github.com/danielbodart/quoin/internal/grant"
	"github.com/danielbodart/quoin/internal/sudomsg"
	"github.com/danielbodart/quoin/internal/sudoq"
	"github.com/danielbodart/quoin/peer"
	"github.com/danielbodart/quoin/sudo"
	"golang.org/x/crypto/ssh"
)

type Gate struct {
	User string
	Log  *slog.Logger
	// RemoteKeys are the keys whose signature approves a remote sudo; none
	// is remote mode off.
	RemoteKeys []ssh.PublicKey
	// Danger are the host's danger rules, beside the built-in catalogue.
	Danger map[string]sudo.Extra
	// Exec are the host's exec rules: a sudo one matches is allowed, asked
	// with no password, or refused, unless it is a danger or a warning.
	Exec map[string]sudo.Rule
	// Policy, when set, reads the signed policy of the project a sudo is
	// run in, whose sudo.exec is merged over Exec.
	Policy *Policy
	// RemoteOnly is the Mac's gate, which has no galley: it takes remote
	// sudo alone, and refuses a local check-in and a 'G'. It reads no
	// rules, and has no danger catalogue, no variable lines and no
	// windows: the catalogue's root-owned directories are NixOS's. So
	// every remote sudo is the dialog, presence required, no window.
	RemoteOnly bool

	who   func(*net.UnixConn) (peer.Proc, error)
	ask   func(context.Context, string, galleyask.Question) (galleyask.Answer, error)
	alive func(pid int, start uint64) bool
	now   func() time.Duration
	// stayed, when set, is called each time a waiting dialog has seen a new
	// window and goes on waiting as it was: what a test waits on to know
	// every row has seen the window, there being no other sign of it.
	stayed func()

	read    func(ctx context.Context, pid int, start uint64) (*courier.Response, error)
	signers func() ([]byte, error)
	wall    func() time.Time

	hostKeys string

	exec     *sudo.ExecRules
	projects projectCache

	danger   *execrule.Rules
	mu       sync.Mutex
	checkins map[proc]int
	windows  map[proc]window
	changed  chan struct{}

	// stopping is done once Shutdown is called. What the gate waits on
	// for a sudo (a person, the courier) waits on it too.
	stopping context.Context
	stop     context.CancelFunc
	ln       *net.UnixListener
	sessions map[*session]struct{}
	served   sync.WaitGroup
}

type proc struct {
	pid   int
	start uint64
}

// window is a claude's window, opened by a dialog: locally pinned to the
// galley process that took the password, remotely to the key that signed
// the answer. Only its opener answers inside it, and a window of one kind
// never covers a sudo of the other.
type window struct {
	until  time.Duration
	galley proc
	// key is the remote opener's public key blob; empty is a local window.
	key string
}

// maxWindow is the longest window a remote dialog offers: galley's longest
// "remember for".
const maxWindow = 24 * time.Hour

// restartMessage is the body of an 'R'.
const restartMessage = "quoin-sudo: the gate restarts; asking again"

// shutdownGrace is how long Serve waits, after Shutdown, for the
// connections to end, so that each question the gate asked is withdrawn.
// No sudo waits on it: each has its 'R' already.
const shutdownGrace = 5 * time.Second

// Serve serves ln until Shutdown, when it returns nil, or until ln fails.
func (g *Gate) Serve(ln *net.UnixListener) error {
	if err := g.init(); err != nil {
		return err
	}
	g.mu.Lock()
	g.ln = ln
	stopped := g.stopping.Err() != nil
	g.mu.Unlock()
	if stopped {
		ln.Close()
	}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if g.stopping.Err() == nil {
				return err
			}
			done := make(chan struct{})
			go func() {
				g.served.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(shutdownGrace):
			}
			return nil
		}
		g.served.Add(1)
		go func() {
			defer g.served.Done()
			g.serve(c)
		}()
	}
}

// Shutdown stops the gate, for a restart or for good. It closes the
// listener, sends each connection an 'R', so that a waiting sudo checks in
// with the next gate and asks again, and withdraws what the gate asked.
// Serve then returns nil. A listener that systemd passed stays open in
// systemd, so a sudo that connects meanwhile waits there for the next
// gate.
func (g *Gate) Shutdown() {
	g.mu.Lock()
	g.stopper()
	g.stop()
	ln := g.ln
	sessions := make([]*session, 0, len(g.sessions))
	for s := range g.sessions {
		sessions = append(sessions, s)
	}
	g.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for _, s := range sessions {
		s.restart()
	}
}

// track adds s to the sessions Shutdown restarts, or restarts it at once
// if Shutdown has been.
func (g *Gate) track(s *session) {
	g.mu.Lock()
	g.sessions[s] = struct{}{}
	stopped := g.stopping.Err() != nil
	g.mu.Unlock()
	if stopped {
		s.restart()
	}
}

func (g *Gate) untrack(s *session) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.sessions, s)
}

func (g *Gate) init() error {
	if g.who == nil {
		g.who = peer.ProcOf
	}
	if g.ask == nil {
		g.ask = galleyask.Ask
	}
	if g.alive == nil {
		g.alive = peer.Alive
	}
	if g.now == nil {
		g.now = grant.Now
	}
	if g.hostKeys == "" {
		g.hostKeys = "/etc/ssh/ssh_host_*_key.pub"
	}
	danger, err := sudo.Danger(g.Danger)
	if err != nil {
		return err
	}
	g.danger = danger
	if g.exec, err = sudo.CompileExec(g.Exec); err != nil {
		return err
	}
	if g.wall == nil {
		g.wall = time.Now
	}
	g.policyDefaults()
	g.checkins = map[proc]int{}
	g.windows = map[proc]window{}
	g.changed = make(chan struct{})
	g.mu.Lock()
	g.sessions = map[*session]struct{}{}
	g.stopper()
	g.mu.Unlock()
	return nil
}

// stopper makes stopping, once, with g.mu held: Shutdown may come before
// Serve has started.
func (g *Gate) stopper() {
	if g.stopping == nil {
		g.stopping, g.stop = context.WithCancel(context.Background())
	}
}

func (g *Gate) serve(c *net.UnixConn) {
	defer c.Close()
	defer func() {
		if p := recover(); p != nil {
			g.Log.Error("connection panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	who, err := g.who(c)
	if err != nil {
		g.Log.Warn("refused", "reason", err.Error())
		return
	}
	// What is done for the sudo with no person to wait on, the courier's
	// read, is ended by its hanging up or by Shutdown.
	here, gone := context.WithCancel(g.stopping)
	defer gone()
	stop, err := watchHangUp(c, gone)
	if err != nil {
		g.Log.Warn("refused", "reason", "watching for a hang-up: "+err.Error())
		return
	}
	defer stop()
	s := &session{g: g, c: c, peer: who, here: here}
	g.track(s)
	defer g.untrack(s)
	s.run()
}

type session struct {
	g    *Gate
	c    *net.UnixConn
	peer peer.Proc
	// here is done once the sudo has hung up.
	here      context.Context
	remote    bool
	asked     bool
	pending   *sudoReq
	challenge *challenge

	// wmu orders the session's replies and Shutdown's 'R'. After the 'R',
	// ended is set and the session sends nothing more.
	wmu   sync.Mutex
	ended bool
}

var errEnded = errors.New("the gate is stopping")

// send writes one reply, unless the gate has sent its 'R'.
func (s *session) send(write func(io.Writer) error) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.ended {
		return errEnded
	}
	return write(s.c)
}

// restart sends the 'R' and shuts the connection both ways. The sudo
// reads the 'R', then EOF; the session's read of a next request ends, and
// so does galley's hang-up watch. It never closes the descriptor: a close
// waits while the hang-up watch polls it, which can be until the sudo
// hangs up.
func (s *session) restart() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.ended {
		return
	}
	s.ended = true
	err := writeReply(s.c, replyRestart, []byte(restartMessage))
	s.g.Log.Info("restart", "pid", s.peer.Pid, "sent", err == nil)
	s.c.CloseWrite()
	s.c.CloseRead()
}

func (s *session) run() {
	req, err := readRequest(s.c)
	if err != nil {
		s.g.Log.Warn("refused", "reason", err.Error(), "pid", s.peer.Pid)
		return
	}
	if s.peer.UID != 0 {
		s.g.Log.Warn("refused", "reason", fmt.Sprintf("peer uid %d is not root", s.peer.UID), "pid", s.peer.Pid)
		s.reply(replyNo, "")
		return
	}
	if s.g.RemoteOnly && (req.kind == kindParent || req.kind == kindCheckIn && !req.remote) {
		s.g.Log.Warn("refused", "reason", "a local sudo, and this gate takes remote sudo alone", "kind", string(req.kind), "pid", s.peer.Pid)
		s.reply(replyNo, "")
		return
	}
	switch req.kind {
	case kindParent:
		parent := proc{s.peer.PPid, s.peer.PPidStart}
		ok := s.g.checkedIn(parent)
		s.g.Log.Info("decision", "kind", "G", "pid", s.peer.Pid, "parent", s.peer.PPid, "checked_in", ok)
		if ok {
			s.reply(replyYes, "")
		} else {
			s.reply(replyNo, "")
		}
		return
	case kindCheckIn:
	default:
		s.reply(replyNo, "")
		return
	}
	s.remote = req.remote
	me := proc{s.peer.Pid, s.peer.Start}
	s.g.checkIn(me)
	defer s.g.checkOut(me)
	s.g.Log.Info("check-in", "pid", me.pid, "remote", s.remote)
	if s.reply(replyYes, "") != nil {
		return
	}
	for {
		req, err := readRequest(s.c)
		if err != nil {
			return
		}
		switch {
		case req.kind == kindApproval && !s.asked:
			s.asked = true
			if req.remote != s.remote {
				s.reply(replyNo, "")
			} else {
				s.approve(req)
			}
		case req.kind == kindVerify && s.pending != nil:
			s.verify(req)
		case req.kind == kindSign && s.challenge != nil:
			s.sign(req)
		default:
			s.reply(replyNo, "")
		}
	}
}

func (s *session) reply(kind byte, msg string) error {
	return s.send(func(w io.Writer) error { return writeReply(w, kind, []byte(msg)) })
}

func (g *Gate) checkIn(p proc) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.checkins[p]++
}

func (g *Gate) checkOut(p proc) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.checkins[p]--; g.checkins[p] <= 0 {
		delete(g.checkins, p)
	}
}

func (g *Gate) checkedIn(p proc) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return p.start != 0 && g.checkins[p] > 0
}

// sudoReq is one 'A': the command as the gate shows and classifies it, and
// once a dialog's password has gone out in 'W', that dialog's answer.
type sudoReq struct {
	r         *peer.Requester
	user      string
	runas     string
	cwd       string
	program   string
	argv      []string
	danger    []string
	env       []string
	truncated bool
	// shell is a command whose words are another command's: a shell,
	// sudo -s or -i, or env.
	shell bool
	// rule is the exec rule that asks about it, if one does.
	rule *ruled
	// remote is a sudo asked through the forwarded agent.
	remote bool

	answer     galleyask.Answer
	answeredAt time.Duration
}

func (g *Gate) describe(req *request) (*sudoReq, error) {
	info := pairs(req.command)
	settings := pairs(req.settings)
	userInfo := pairs(req.user)
	program := info["command"]
	if program == "" {
		return nil, errors.New("no command in command_info")
	}
	a := &sudoReq{
		r: peer.FromLinks(req.links), user: userInfo["user"], runas: info["runas_user"], cwd: info["cwd"],
		program: program, argv: req.argv, truncated: req.truncated, remote: req.remote,
	}
	if a.cwd == "" {
		a.cwd = userInfo["cwd"]
	}
	if g.RemoteOnly {
		return a, nil
	}
	words := []string{filepath.Base(program)}
	if len(req.argv) > 1 {
		words = append(words, req.argv[1:]...)
	}
	if !rootOwned(program, g.User) {
		a.danger = append(a.danger, outsideLine(program))
	}
	shell := settings["run_shell"] == "true" || settings["login_shell"] == "true"
	if shell && len(words) >= 3 && words[1] == "-c" {
		words[2] = unescape(words[2])
	}
	a.shell = shell || galleyask.Shell(words[0]) || words[0] == "env"
	for _, d := range dangers(g.danger, words, shell) {
		if !slices.Contains(a.danger, d) {
			a.danger = append(a.danger, d)
		}
	}
	a.env = envLines(req.envp)
	return a, nil
}

// keyed is whether a's chain has a claude a window can be keyed on.
func (a *sudoReq) keyed() bool {
	return !a.r.Cut && !a.r.SessionRoot && a.r.Anchor != nil
}

// grantable is whether a verified password for a may open a window.
func (a *sudoReq) grantable() bool {
	return len(a.danger) == 0 && a.keyed()
}

func pairs(entries []string) map[string]string {
	m := map[string]string{}
	for _, e := range entries {
		if k, v, ok := strings.Cut(e, "="); ok {
			m[k] = v
		}
	}
	return m
}

// subject is a as sudoq asks it: the program by the path sudo resolved,
// and the rule that asks, if one does.
func (a *sudoReq) subject() sudoq.Subject {
	argv := []string{a.program}
	if len(a.argv) > 1 {
		argv = append(argv, a.argv[1:]...)
	}
	s := sudoq.Subject{
		Argv: argv, User: a.user, RunAs: a.runas, Cwd: a.cwd,
		Danger: a.danger, Env: a.env, Chain: a.r,
	}
	if a.rule != nil {
		s.Rule = &sudomsg.Rule{Pattern: a.rule.Pattern, Source: a.rule.source}
	}
	return s
}

func (a *sudoReq) level() string {
	return sudoq.Level(a.subject())
}

func (a *sudoReq) question(inWindow, wrong bool) galleyask.Question {
	var lead []string
	if a.rule != nil {
		inWindow = true
	}
	if wrong && !inWindow {
		lead = append(lead, "Wrong password, try again", "")
	}
	q := sudoq.Question(a.subject(), sudoq.Options{Lead: lead})
	q.Password = !inWindow
	q.Grantable = !inWindow && a.grantable()
	return q
}

// window is the window a's claude is inside, of a's kind, local or
// remote, or nil when it is inside none. A local window ends with its
// galley process too.
func (g *Gate) window(a *sudoReq) *window {
	if g.RemoteOnly || !a.keyed() {
		return nil
	}
	g.mu.Lock()
	w, ok := g.windows[proc{a.r.Anchor.Pid, a.r.Anchor.Start}]
	g.mu.Unlock()
	if !ok || g.now() >= w.until || (w.key != "") != a.remote {
		return nil
	}
	if w.key == "" && !g.alive(w.galley.pid, w.galley.start) {
		return nil
	}
	return &w
}

func (g *Gate) open(anchor proc, w window) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for k, old := range g.windows {
		if old.until <= now {
			delete(g.windows, k)
		}
	}
	g.windows[anchor] = w
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *Gate) windowsChanged() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.changed
}

// approve decides a sudo, local or remote, the one way: an allow rule
// allows and a refuse rule refuses, with no one asked; else an ask rule's
// question, the window's question inside a window, or the dialog. Only
// the asking differs: this host's galley for a local sudo, the forwarded
// agent for a remote one.
func (s *session) approve(req *request) {
	a, err := s.g.describe(req)
	if err != nil {
		s.g.Log.Warn("refused", "reason", err.Error(), "pid", s.peer.Pid)
		s.reply(replyNo, "bad request")
		return
	}
	if r, ok := s.g.rule(s.here, a); ok {
		switch r.Answer {
		case sudo.Allow:
			s.record(a, "allow", r.source, r.attrs())
			s.reply(replyYes, "")
			return
		case sudo.Refuse:
			s.record(a, "refuse", r.source, r.attrs())
			s.reply(replyNo, "refused by the "+r.source+" "+galleyask.Clean(r.Pattern))
			return
		}
		a.rule = r
	}
	if a.remote {
		s.askRemote(a)
		return
	}
	s.decide(a, false)
}

func (s *session) verify(req *request) {
	a := s.pending
	s.pending = nil
	if req.verified[0] == 0 {
		s.record(a, "refuse", "wrong password", nil)
		s.decide(a, true)
		return
	}
	if a.answer.For <= 0 || !a.grantable() {
		s.record(a, "allow", "verified", nil)
		s.reply(replyYes, "")
		return
	}
	until := a.answeredAt + a.answer.For
	pin := proc{a.answer.Window.Pid, a.answer.Window.Start}
	s.g.open(proc{a.r.Anchor.Pid, a.r.Anchor.Start}, window{until: until, galley: pin})
	at := time.Now().Add(until - s.g.now()).Format("15:04")
	s.record(a, "allow", "verified", []any{"window_until", at})
	s.reply(replyYes, "quoin-sudo: password remembered for this claude until "+at)
}

// decide asks about a, outside a window with the dialog and inside one with
// the question, and replies.
func (s *session) decide(a *sudoReq, wrong bool) {
	for {
		got, pin, hungUp, err := s.post(a, wrong)
		switch {
		case hungUp && s.g.stopping.Err() != nil:
			clear(got.Password)
			s.record(a, "restart", "gate stopping", nil)
		case hungUp:
			clear(got.Password)
			s.record(a, "refuse", "hung up", nil)
		case err != nil:
			s.record(a, "refuse", "nobody", []any{"err", err.Error()})
			s.reply(replyNo, "no one to ask; use a terminal")
		case a.rule != nil:
			clear(got.Password)
			got.Password = nil
			a.answer = got
			extra := append([]any{"rule_source", a.rule.source}, a.rule.attrs()...)
			if got.Allowed {
				s.record(a, "allow", "galley", extra)
				s.reply(replyYes, "")
			} else {
				s.record(a, "refuse", "galley", extra)
				s.reply(replyNo, "refused")
			}
		case pin != nil:
			a.answer = got
			if !got.Allowed {
				s.record(a, "refuse", "galley", nil)
				s.reply(replyNo, "refused")
			} else if (proc{got.Window.Pid, got.Window.Start}) != *pin {
				s.record(a, "refuse", "not the pinned galley", []any{"pin_pid", pin.pid, "pin_start", pin.start})
				s.reply(replyNo, "refused")
			} else {
				s.record(a, "allow", "window", nil)
				s.reply(replyYes, "")
			}
		case !got.Allowed:
			a.answer = got
			s.record(a, "refuse", "cancelled", nil)
			s.reply(replyNo, "cancelled")
		case len(got.Password) == 0 || len(got.Password) > maxPassword || bytes.ContainsAny(got.Password, "\x00\n"):
			clear(got.Password)
			continue
		default:
			password := got.Password
			got.Password = nil
			a.answer, a.answeredAt = got, s.g.now()
			s.record(a, "password", "galley", []any{"password", fmt.Sprintf("%d bytes", len(password))})
			s.pending = a
			_ = s.send(func(w io.Writer) error { return writeReply(w, replyPassword, password) })
			clear(password)
		}
		return
	}
}

type answered struct {
	a   galleyask.Answer
	err error
}

// post asks until answered or hung up, re-posting a non-danger dialog as
// the question when a new window covers it. pin is the window's galley.
func (s *session) post(a *sudoReq, wrong bool) (got galleyask.Answer, pin *proc, hungUp bool, err error) {
	for {
		changed := s.g.windowsChanged()
		pin = nil
		if w := s.g.window(a); a.rule == nil && w != nil {
			pin = &w.galley
		}
		q := a.question(pin != nil, wrong)
		ctx, cancel := context.WithCancel(s.g.stopping)
		stop, werr := watchHangUp(s.c, cancel)
		if werr != nil {
			cancel()
			return galleyask.Answer{}, nil, false, werr
		}
		answers := make(chan answered, 1)
		go func() {
			var r answered
			defer func() { answers <- r }()
			defer func() {
				if p := recover(); p != nil {
					s.g.Log.Error("request panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
					r.err = fmt.Errorf("panic: %v", p)
				}
			}()
			r.a, r.err = s.g.ask(ctx, s.g.User, q)
		}()
		again := false
	wait:
		for {
			select {
			case r := <-answers:
				got, err = r.a, r.err
				break wait
			case <-changed:
				changed = s.g.windowsChanged()
				if pin == nil && a.rule == nil && len(a.danger) == 0 && s.g.window(a) != nil {
					cancel()
					r := <-answers
					clear(r.a.Password)
					again = true
					break wait
				}
				if s.g.stayed != nil {
					s.g.stayed()
				}
			}
		}
		stop()
		hungUp = ctx.Err() != nil && !again
		cancel()
		if !again {
			return got, pin, hungUp, err
		}
	}
}

func (s *session) record(a *sudoReq, outcome, source string, extra []any) {
	attrs := []any{
		"remote", a.remote, "chain", a.r.Chain, "anchor", a.r.Anchor, "cut", a.r.Cut, "session_root", a.r.SessionRoot,
		"pid", s.peer.Pid, "program", a.program, "argv", a.argv, "danger", a.danger, "env", a.env,
		"truncated", a.truncated, "outcome", outcome, "source", source, "for", a.answer.For.String(),
		"galley_pid", a.answer.Window.Pid, "galley_cgroup", a.answer.Window.Cgroup,
	}
	s.g.Log.Info("decision", append(attrs, extra...)...)
}
