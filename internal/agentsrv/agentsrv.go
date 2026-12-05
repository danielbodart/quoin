// Package agentsrv serves the SSH agent protocol for quoin-signer: each
// connection's session binds, the userauth and SSHSIG parsers, the fixed
// order in which a sign is made silently or asked, and the policy-sign and
// quoin-sudo extensions.
package agentsrv

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/danielbodart/galley/services"
	"github.com/danielbodart/quoin/courier"
	"github.com/danielbodart/quoin/internal/galleyask"
	"github.com/danielbodart/quoin/internal/grant"
	"github.com/danielbodart/quoin/internal/sudomsg"
	"github.com/danielbodart/quoin/internal/sudoq"
	"github.com/danielbodart/quoin/peer"
	"github.com/danielbodart/quoin/policysign"
	"github.com/danielbodart/quoin/projpolicy"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type Rule string

const (
	Allow Rule = "allow"
	Ask   Rule = "ask"
)

type Key struct {
	Signer  crypto.Signer
	Comment string
}

type Server struct {
	User       string
	UID        int
	Terminal   Rule
	SSHSIG     map[string]Rule
	Hosts      map[string]Rule
	Keys       []Key
	KnownHosts string
	// HostKeys is a glob of this machine's own public host keys, as its
	// sudo gate reads them: a quoin-sudo request on an unbound connection
	// from a mosey client whose message names only these is this machine's
	// own sudo, reached through a local mosey session's relay. Empty is
	// none.
	HostKeys string
	// Presence is the presence helper's socket, which checks the secret a
	// remote sudo's dialog takes. Empty is none: a dialog is refused.
	Presence string
	Grants   *grant.Grants
	Log      *slog.Logger
	// Policy, when set, reads the project policy of the process that asks
	// and offers Always; nil reads none.
	Policy *Policy
	// LoginSigners are system units, each "name.service", whose main
	// process, run as User, has its logins signed unasked: a proxy that
	// logs a sandbox's session into the machines its policy names, and has
	// decided each command itself before it asks.
	LoginSigners []string
	// PolicySigners are system units whose main process, run as User, may
	// send a policy-sign approved, which is signed unasked: the person
	// answered Always in a question of its own that showed the change. It
	// may send nothing but that, and nobody else may send approved.
	PolicySigners []string
	// ForwardedThrough names hosts, as the known hosts file lists them or
	// by a pattern of names as Hosts' keys are: a forwarded sign whose every
	// forwarded bind is to one of these is judged by SSHSIG and Hosts as a
	// direct one is. The person's own machines, so a commit signed or a
	// push made in an ssh session to one of them is what it would be at
	// this one. Remote sudo and every other forwarded sign are still asked.
	// None by default: every forwarded sign is asked.
	ForwardedThrough []string

	who          func(*net.UnixConn) (*peer.Requester, error)
	loginSigner  func(*peer.Requester) bool
	policySigner func(*peer.Requester) bool
	ask          func(context.Context, string, galleyask.Question) (galleyask.Answer, error)
	read         func(ctx context.Context, pid int, start uint64) (*courier.Response, error)
	write        func(ctx context.Context, root, oldDigest string, b, sig []byte) error
	notify       func(ctx context.Context, user, text string) error
	inHost       func(*net.UnixConn) error
	// stayed, when set, is called each time a waiting row has seen the
	// grants change and goes on waiting: what a test waits on to know every
	// row has seen a grant, there being no other sign of it.
	stayed func()
	now    func() time.Time
	layers *layerCache
}

const maxBinds = 16

const (
	classBound      = "bound userauth"
	classUnbound    = "unbound userauth"
	classSSHSIG     = "sshsig"
	classRemoteSudo = "remote sudo"
	classForwarded  = "forwarded"
)

var errRefused = errors.New("refused")

// reasonPolicyNamespace refuses a raw SSHSIG in a project policy's namespace,
// whatever SSHSIG says and unasked: a policy is signed only where the signer
// sees the bytes it signs, never as a blob whose message is a hash.
const reasonPolicyNamespace = "a quoin-policy namespace is never signed raw"

// mainOfAny is whether a peer is the main process of one of units, run as
// the user served. No units, the default, is nobody.
func (s *Server) mainOfAny(units []string) func(*peer.Requester) bool {
	units = slices.Clone(units)
	return func(r *peer.Requester) bool {
		return slices.ContainsFunc(units, func(u string) bool { return r.IsMainOf(u, s.UID) })
	}
}

func (s *Server) Serve(ln *net.UnixListener) error {
	if s.who == nil {
		s.who = peer.FromConn
	}
	if s.loginSigner == nil {
		s.loginSigner = s.mainOfAny(s.LoginSigners)
	}
	if s.policySigner == nil {
		s.policySigner = s.mainOfAny(s.PolicySigners)
	}
	if s.ask == nil {
		s.ask = galleyask.Ask
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.policyDefaults()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return err
		}
		go s.serve(c)
	}
}

func (s *Server) serve(c *net.UnixConn) {
	defer c.Close()
	defer func() {
		if p := recover(); p != nil {
			s.Log.Error("connection panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	r, err := s.who(c)
	if err != nil {
		s.Log.Warn("refused", "reason", err.Error())
		return
	}
	if r.PeerUID != s.UID {
		s.Log.Warn("refused", "reason", fmt.Sprintf("peer uid %d is not %s", r.PeerUID, s.User), "chain", r.Chain)
		return
	}
	// What is done for the requester with no person to wait on, the
	// courier's read and write, is ended by its hanging up and nothing else.
	here, gone := context.WithCancel(context.Background())
	defer gone()
	stop, err := services.WatchHangUp(c, gone)
	if err != nil {
		s.Log.Warn("refused", "reason", "watching for a hang-up: "+err.Error())
		return
	}
	defer stop()
	_ = agent.ServeAgent(&conn{s: s, c: c, r: r, here: here}, c)
}

type conn struct {
	s     *Server
	c     *net.UnixConn
	r     *peer.Requester
	binds []*bind
	// here is done once the requester has hung up.
	here context.Context
}

type request struct {
	class     string
	namespace string
	host      ssh.PublicKey
	claimed   []byte
	fwd       bool
	// sudo is a remote sudo's message, raw its bytes as sent and subject
	// what it carries, read from it once; via are the hosts it came
	// through, before host, and answer what the signer answered it with.
	sudo    *sudomsg.Message
	raw     []byte
	subject *sudoq.Subject
	via     []string
	answer  *sudomsg.Answer
	// wrong counts the secrets the presence helper failed.
	wrong int

	key       Key
	keyFP     string
	dest      string
	known     bool
	names     []string
	grantable bool
	grant     grant.Key
	question  galleyask.Question

	proj     *layer
	projRead bool
	always   *always
}

type verdict struct {
	sign   bool
	source string
	err    error
	answer galleyask.Answer
}

func (c *conn) List() (keys []*agent.Key, err error) {
	defer c.refusePanic(&err)
	for _, k := range c.s.Keys {
		pub, err := ssh.NewPublicKey(k.Signer.Public())
		if err != nil {
			return nil, err
		}
		keys = append(keys, &agent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: k.Comment})
	}
	slices.SortStableFunc(keys, func(a, b *agent.Key) int { return offerRank(a.Format) - offerRank(b.Format) })
	c.s.Log.Info("identities", "keys", len(keys), "chain", c.r.Chain, "anchor", c.r.Anchor)
	return keys, nil
}

// offerRank is a key type's place in the identities answer, strongest
// first. ssh, also with IdentitiesOnly, tries keys in the agent's order, so
// a server that takes the post-quantum key gets it first. Keys of one type
// keep Keys' order, which is file name order. Only the offer is sorted:
// policyKey still takes Keys' order.
func offerRank(format string) int {
	switch format {
	case ssh.KeyAlgoMLDSA44Ed25519:
		return 0
	case ssh.KeyAlgoECDSA384:
		return 1
	case ssh.KeyAlgoECDSA256:
		return 2
	}
	return 3
}

func (c *conn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *conn) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (sig *ssh.Signature, err error) {
	defer c.refusePanic(&err)
	req, err := c.classify(key, data)
	if err != nil {
		c.s.Log.Warn("refused", "reason", err.Error(), "chain", c.r.Chain, "anchor", c.r.Anchor)
		return nil, err
	}
	if req.class == classSSHSIG && strings.HasPrefix(req.namespace, projpolicy.NamespacePrefix) {
		c.s.Log.Warn("refused", "reason", reasonPolicyNamespace, "namespace", galleyask.Clean(req.namespace),
			"chain", c.r.Chain, "anchor", c.r.Anchor)
		return nil, errRefused
	}
	var ok bool
	if req.key, ok = c.find(key); !ok {
		c.s.Log.Warn("refused", "reason", "not a key this agent holds", "key", ssh.FingerprintSHA256(key))
		return nil, errRefused
	}
	c.describe(req)
	v := c.decide(req)
	c.record(req, v)
	if !v.sign {
		return nil, errRefused
	}
	signer, err := ssh.NewSignerFromSigner(req.key.Signer)
	if err == nil {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		c.s.Log.Error("sign failed", "key", req.keyFP, "err", err.Error())
		return nil, err
	}
	return sig, nil
}

func (c *conn) Extension(typ string, contents []byte) (_ []byte, err error) {
	defer c.refusePanic(&err)
	switch typ {
	case policysign.Extension:
		return c.policySign(contents), nil
	case sudomsg.Extension:
		return c.sudo(contents)
	case "session-bind@openssh.com":
	default:
		return nil, agent.ErrExtensionUnsupported
	}
	if len(c.binds) >= maxBinds {
		return nil, errors.New("too many session binds")
	}
	b, err := parseBind(contents)
	if err == nil {
		var again bool
		again, err = c.rebind(b)
		if again {
			return nil, nil
		}
	}
	if err != nil {
		c.s.Log.Warn("session-bind refused", "err", err.Error(), "chain", c.r.Chain)
		return nil, err
	}
	c.binds = append(c.binds, b)
	return nil, nil
}

// rebind refuses b as OpenSSH's ssh-agent does: after a bind that does not
// forward, which was for a login and is the connection's last, and for a
// session id already bound to another host key. The same session id and
// host key again is again: kept once.
func (c *conn) rebind(b *bind) (again bool, err error) {
	for _, old := range c.binds {
		if !old.fwd {
			return false, errors.New("a bind after one that does not forward")
		}
		if bytes.Equal(old.sid, b.sid) {
			if !bytes.Equal(old.hostKey.Marshal(), b.hostKey.Marshal()) {
				return false, errors.New("a session id already bound to another host key")
			}
			return true, nil
		}
	}
	return false, nil
}

func (c *conn) Add(agent.AddedKey) error       { return errRefused }
func (c *conn) Remove(ssh.PublicKey) error     { return errRefused }
func (c *conn) RemoveAll() error               { return errRefused }
func (c *conn) Lock([]byte) error              { return errRefused }
func (c *conn) Unlock([]byte) error            { return errRefused }
func (c *conn) Signers() ([]ssh.Signer, error) { return nil, errRefused }

func (c *conn) refusePanic(err *error) {
	if p := recover(); p != nil {
		c.s.Log.Error("request panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		*err = fmt.Errorf("panic: %v", p)
	}
}

func (c *conn) find(key ssh.PublicKey) (Key, bool) {
	want := key.Marshal()
	for _, k := range c.s.Keys {
		pub, err := ssh.NewPublicKey(k.Signer.Public())
		if err == nil && bytes.Equal(pub.Marshal(), want) {
			return k, true
		}
	}
	return Key{}, false
}

func (c *conn) classify(key ssh.PublicKey, data []byte) (*request, error) {
	req := &request{}
	for _, b := range c.binds {
		req.fwd = req.fwd || b.fwd
	}
	if sudomsg.HasMagic(data) {
		return nil, errors.New("a quoin-sudo message is answered only through " + sudomsg.Extension)
	}
	if ns, _, err := projpolicy.ParseSignedData(data); err == nil {
		req.class, req.namespace = classSSHSIG, ns
		return req, nil
	}
	u, err := parseUserauth(data)
	if err != nil {
		if len(c.binds) == 0 || !req.fwd {
			return nil, errors.New("neither a userauth request nor SSHSIG, and not a forwarded bound sign")
		}
		req.class, req.host = classForwarded, c.binds[len(c.binds)-1].hostKey
		return req, nil
	}
	if !bytes.Equal(u.key, key.Marshal()) {
		return nil, errors.New("the request names another key")
	}
	if len(c.binds) == 0 {
		req.class, req.claimed = classUnbound, u.hostKey
		return req, nil
	}
	last := c.binds[len(c.binds)-1]
	if !bytes.Equal(u.sid, last.sid) {
		return nil, errors.New("session id is not the last bind's")
	}
	if u.hostKey != nil && !bytes.Equal(u.hostKey, last.hostKey.Marshal()) {
		return nil, errors.New("host key is not the bound key")
	}
	req.class, req.host = classBound, last.hostKey
	return req, nil
}

// throughOwn is whether every forwarded bind on the connection is to a
// host ForwardedThrough names, so a forwarded sign is judged as a direct
// one. A bind to a host key the known hosts file does not list, or lists
// under no such name, makes it false.
func (c *conn) throughOwn() bool {
	if len(c.s.ForwardedThrough) == 0 {
		return false
	}
	through := make(map[string]Rule, len(c.s.ForwardedThrough))
	for _, n := range c.s.ForwardedThrough {
		through[n] = Allow
	}
	for _, b := range c.binds {
		if b.fwd && hostsAllow(through, c.hostNames(b.hostKey)) == "" {
			return false
		}
	}
	return true
}

func (c *conn) decide(req *request) verdict {
	r := c.r
	if req.class == classForwarded {
		return c.ask(req)
	}
	direct := !req.fwd || c.throughOwn()
	// A forwarded sign's asking program is the ssh here, not the one at the
	// far end, so its project says nothing about what is signed there: the
	// host's rules alone judge it.
	rules := func() (hosts, sshsig map[string]Rule) {
		if req.fwd {
			return c.s.rules(nil)
		}
		return c.s.rules(c.project(req))
	}
	if (req.class == classBound || req.class == classUnbound) && c.s.loginSigner(r) {
		return verdict{sign: true, source: "unit"}
	}
	if req.class == classBound && !req.fwd && r.Terminal && !r.Cut && req.known && c.s.Terminal == Allow {
		return verdict{sign: true, source: "terminal"}
	}
	if req.class == classBound && direct && !r.Cut && req.known {
		hosts, _ := rules()
		if k := hostsAllow(hosts, req.names); k != "" {
			return verdict{sign: true, source: c.origin(req.proj, k, func(l *layer) map[string]bool { return l.hosts })}
		}
	}
	if req.class == classSSHSIG && direct {
		_, sshsig := rules()
		if sshsig[req.namespace] == Allow {
			src := c.origin(req.proj, req.namespace, func(l *layer) map[string]bool { return l.sshsig })
			if src == "host" {
				src = "sshsig"
			}
			return verdict{sign: true, source: src}
		}
	}
	if req.grantable && c.s.Grants.Use(req.grant) {
		return verdict{sign: true, source: "grant"}
	}
	c.offerAlways(req)
	return c.ask(req)
}

// origin is "project" when the project's own section set the rule key
// decided by, else "host".
func (c *conn) origin(l *layer, key string, set func(*layer) map[string]bool) string {
	if l != nil && l.apply && set(l)[key] {
		return "project"
	}
	return "host"
}

type answered struct {
	a   galleyask.Answer
	err error
}

// ask puts the question until it is answered, the requester hangs up, or a
// new grant covers it.
func (c *conn) ask(req *request) verdict {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop, err := services.WatchHangUp(c.c, cancel)
	if err != nil {
		return verdict{source: "nobody", err: err}
	}
	defer stop()

	answers := make(chan answered, 1)
	go func() {
		var got answered
		defer func() { answers <- got }()
		defer c.refusePanic(&got.err)
		got.a, got.err = c.s.ask(ctx, c.s.User, req.question)
	}()
	for woken := false; ; woken = true {
		changed := c.s.Grants.Changed()
		if req.grantable && c.s.Grants.Use(req.grant) {
			cancel()
			c.keep(req, <-answers)
			return verdict{sign: true, source: "grant"}
		}
		if woken && c.s.stayed != nil {
			c.s.stayed()
		}
		select {
		case got := <-answers:
			switch {
			case got.err != nil && ctx.Err() != nil:
				return verdict{source: "hung up"}
			case got.err != nil:
				return verdict{source: "nobody", err: got.err}
			case !got.a.Allowed:
				return verdict{source: "galley", answer: got.a}
			}
			c.keep(req, got)
			if got.a.Always && req.always != nil {
				c.saveAlways(req)
				return verdict{sign: true, source: "always", answer: got.a}
			}
			return verdict{sign: true, source: "galley", answer: got.a}
		case <-changed:
		}
	}
}

func (c *conn) keep(req *request, got answered) {
	if req.grantable && got.err == nil && got.a.Allowed && got.a.For > 0 {
		c.s.Grants.Grant(req.grant, grant.Now()+got.a.For)
	}
}

func (c *conn) record(req *request, v verdict) {
	outcome := "refuse"
	if v.sign {
		outcome = "sign"
	}
	attrs := []any{
		"chain", c.r.Chain, "anchor", c.r.Anchor,
		"cut", c.r.Cut, "session_root", c.r.SessionRoot, "terminal", c.r.Terminal,
		"destination", req.dest, "key", req.keyFP, "class", req.class, "namespace", req.namespace,
		"forwarded", req.fwd, "lines", strings.Split(req.question.Text, "\n"),
		"outcome", outcome, "source", v.source, "for", v.answer.For.String(),
		"galley_pid", v.answer.Window.Pid, "galley_cgroup", v.answer.Window.Cgroup,
	}
	if l := req.proj; l != nil {
		attrs = append(attrs, "project", l.root, "project_digest", l.digest, "project_applies", l.apply)
	}
	if req.sudo != nil {
		attrs = append(attrs, sudoAttrs(req)...)
	}
	if v.err != nil {
		attrs = append(attrs, "err", v.err.Error())
	}
	c.s.Log.Info("decision", attrs...)
}

// describe fills in what the decision and the question need: the key, the
// destination, the grant key and the question's text.
func (c *conn) describe(req *request) {
	r := c.r
	pub, _ := ssh.NewPublicKey(req.key.Signer.Public())
	req.keyFP = ssh.FingerprintSHA256(pub)
	keyLine := fmt.Sprintf("key %s (%s)", req.keyFP, galleyask.Clean(req.key.Comment))
	var title string
	lines := galleyask.Warnings(r)
	lines = append(lines, keyLine)
	if req.fwd {
		lines = append(lines, "forwarded")
	}
	switch req.class {
	case classForwarded:
		req.dest = c.hostName(req.host)
		title = "agent signature on " + req.dest
		lines = append(lines, "bound to "+req.dest)
	case classBound:
		req.names = c.hostNames(req.host)
		req.known = len(req.names) > 0
		if req.known {
			req.dest = strings.Join(req.names, ", ")
		} else {
			req.dest = "unknown host " + ssh.FingerprintSHA256(req.host)
			lines = append(lines, "unknown host key")
		}
		title = "ssh to " + req.dest
		req.grantable = !r.Cut && !r.SessionRoot && r.Anchor != nil
	case classUnbound:
		title = "ssh to an unverified host"
		lines = append(lines, "unbound: ssh did not say which host this is for")
		if req.claimed != nil {
			sum := sha256.Sum256(req.claimed)
			req.dest = "claims SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
			lines = append(lines, req.dest)
		}
	case classSSHSIG:
		title = "SSHSIG signature"
		lines = append(lines, fmt.Sprintf("SSHSIG namespace %q", galleyask.Clean(req.namespace)))
	}
	if req.grantable {
		req.grant = grant.Key{
			Anchor: grant.Anchor{Pid: r.Anchor.Pid, Start: r.Anchor.Start},
			Host:   ssh.FingerprintSHA256(req.host), KeyFP: req.keyFP, Fwd: req.fwd,
		}
		what := req.dest
		if req.fwd {
			what = "forwarded signs to " + req.dest
		}
		lines = append(lines, fmt.Sprintf("A grant covers %s from %s (pid %d).", what, galleyask.Name(*r.Anchor), r.Anchor.Pid))
	}
	level := "normal"
	if r.Cut || r.SessionRoot {
		level = "warning"
	}
	req.question = galleyask.Question{Title: title, Text: strings.Join(lines, "\n"), Level: level, Grantable: req.grantable, Chain: galleyask.Chain(r)}
}

// fingerprints are blobs' SHA256 fingerprints, "" for one that does not
// parse.
func fingerprints(blobs [][]byte) []string {
	fps := make([]string, len(blobs))
	for i, b := range blobs {
		if k, err := ssh.ParsePublicKey(b); err == nil {
			fps[i] = ssh.FingerprintSHA256(k)
		}
	}
	return fps
}

// hostNames are key's names in the known hosts file.
func (c *conn) hostNames(key ssh.PublicKey) []string {
	names := c.knownHosts()[ssh.FingerprintSHA256(key)]
	for i, n := range names {
		names[i] = galleyask.Clean(n)
	}
	return names
}

// hostName is key's names, else its fingerprint.
func (c *conn) hostName(key ssh.PublicKey) string {
	if names := c.hostNames(key); len(names) > 0 {
		return strings.Join(names, ", ")
	}
	return ssh.FingerprintSHA256(key)
}

func (c *conn) knownHosts() map[string][]string {
	names := map[string][]string{}
	b, err := os.ReadFile(c.s.KnownHosts)
	if err != nil {
		c.s.Log.Warn("known hosts unreadable", "err", err.Error())
		return names
	}
	for line := range bytes.Lines(b) {
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil || marker != "" {
			continue
		}
		fp := ssh.FingerprintSHA256(key)
		names[fp] = append(names[fp], hosts...)
	}
	return names
}
