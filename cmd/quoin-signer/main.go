// Command quoin-signer holds the SSH keys that live in the TPM, signs
// silently for a listed unit's main process, for a terminal tab ssh-ing to
// a known host, for any process's direct login to a host allowed by name
// and for listed SSHSIG namespaces, and asks through galley for everything
// else. A remote sudo it answers through the quoin-sudo@quoin extension,
// a dialog's secret checked by quoin-presence.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"os"
	"os/user"
	"strconv"

	"github.com/danielbodart/quoin/internal/agentsrv"
	"github.com/danielbodart/quoin/internal/grant"
	"github.com/danielbodart/quoin/internal/secmem"
	"github.com/danielbodart/quoin/internal/tpmkey"
	"github.com/danielbodart/quoin/sdnotify"
)

const (
	keyDir     = "/var/lib/quoin-signer"
	knownHosts = "/etc/ssh/ssh_known_hosts"
	hostKeys   = "/etc/ssh/ssh_host_*_key.pub"
	presence   = "/run/quoin-presence/sock"
	tpmDevice  = "/dev/tpmrm0"
)

const usage = `quoin-signer -- SSH keys in the TPM, asked for through galley

  quoin-signer serve [-config FILE]
        Serve the agent socket systemd passes as the fd named agent, to
        forUser's uid only, with the keys in ` + keyDir + `, under the
        settings in FILE (default ` + defaultConfig + `).

  quoin-signer check FILE
        Read FILE as serve would, and say what is wrong with it.

  quoin-signer schema
        Print the config file's JSON Schema.

  quoin-signer keygen -out DIR [-type ecdsa|mldsa44-ed25519] [-comment C]
                     [-curve auto|p256|p384] [--no-da]
        ecdsa (the default): make a key in the TPM and write DIR/id_ecdsa.tpm
        and DIR/id_ecdsa.pub in stock ssh-tpm-agent's format. auto, the
        default curve, is p384 when the TPM has P-384 and SHA-384, else p256.
        mldsa44-ed25519: make an ssh-mldsa44-ed25519 key, seal its seed with
        the TPM and write DIR/id_mldsa44_ed25519.tpm and
        DIR/id_mldsa44_ed25519.pub. -curve does not apply.

  quoin-signer version
        Print the release this binary is, as scripts/build.sh stamped it.
`

// version is the release, stamped by scripts/build.sh with -X main.version
// (scripts/version.sh): "dev" in a build that was not. scripts/release-assets.sh
// asks it, so a release never carries a binary stamped for another.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "serve":
		err = runServe(args)
	case "keygen":
		err = runKeygen(args)
	case "check":
		err = runCheck(args)
	case "schema":
		fmt.Fprint(os.Stdout, schema)
	case "version", "-version", "--version":
		fmt.Fprintln(os.Stdout, version)
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
	default:
		fmt.Fprintf(os.Stderr, "quoin-signer: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "quoin-signer %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func runServe(argv []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := fs.String("config", defaultConfig, "the settings file")
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	u, err := user.Lookup(cfg.ForUser)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	stdlog.SetOutput(io.Discard)

	ln, err := agentListener()
	if err != nil {
		return err
	}
	// Before a sealed key is unsealed: no other process of quoin-signer's
	// may read this one's memory, and it dumps no core.
	if err := secmem.Harden(); err != nil {
		return err
	}
	loaded, err := tpmkey.Load(keyDir, log)
	if err != nil {
		return err
	}
	tpm := tpmkey.Device(tpmDevice)
	s := &agentsrv.Server{
		User: cfg.ForUser, UID: uid, Terminal: cfg.Terminal, SSHSIG: cfg.SSHSIG, Hosts: cfg.SSH.Hosts,
		KnownHosts: knownHosts, HostKeys: hostKeys, Presence: presence, Grants: grant.New(), Log: log,
		LoginSigners: cfg.LoginSigners, PolicySigners: cfg.PolicySigners, ForwardedThrough: cfg.SSH.ForwardedThrough,
	}
	if p := cfg.Policy; p != nil {
		s.Policy = &agentsrv.Policy{Courier: p.Courier, AllowedSigners: p.AllowedSigners, FileName: p.FileName, Home: u.HomeDir}
	}
	for _, k := range loaded {
		signer, err := k.Open(tpm)
		if err != nil {
			log.Warn("tpm key skipped", "file", k.Path, "err", err)
			continue
		}
		s.Keys = append(s.Keys, agentsrv.Key{Signer: signer, Comment: k.Comment})
	}
	if n := sdnotify.FromEnv(); n != nil {
		if err := n.Ready(fmt.Sprintf("%d keys", len(s.Keys))); err != nil {
			return err
		}
	}
	log.Info("quoin-signer serve", "config", *path, "user", cfg.ForUser, "keys", len(s.Keys),
		"terminal", cfg.Terminal, "sshsig", cfg.SSHSIG, "hosts", cfg.SSH.Hosts,
		"forwardedThrough", cfg.SSH.ForwardedThrough, "policy", cfg.Policy,
		"loginSigners", cfg.LoginSigners, "policySigners", cfg.PolicySigners)
	return s.Serve(ln)
}

func agentListener() (*net.UnixListener, error) {
	fds, err := sdnotify.Listen()
	if err != nil {
		return nil, err
	}
	for _, fd := range fds {
		if fd.Name != "agent" {
			continue
		}
		ln, err := net.FileListener(fd.File)
		_ = fd.File.Close()
		if err != nil {
			return nil, fmt.Errorf("the agent socket systemd passed: %w", err)
		}
		ul, ok := ln.(*net.UnixListener)
		if !ok {
			return nil, fmt.Errorf("the agent socket systemd passed is a %T", ln)
		}
		return ul, nil
	}
	return nil, errors.New("systemd passed no socket named agent")
}

func runCheck(argv []string) error {
	if len(argv) != 1 {
		return errors.New("name one config file")
	}
	_, err := loadConfig(argv[0])
	return err
}

func runKeygen(argv []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "the directory to write the key's .tpm and .pub to")
	typ := fs.String("type", "ecdsa", "the key's type: ecdsa (in the TPM) or mldsa44-ed25519 (sealed by the TPM)")
	comment := fs.String("comment", "", "the public key's comment")
	curve := fs.String("curve", string(tpmkey.Auto), "the key's curve: auto (p384 when the TPM has it, else p256), p256 or p384")
	noDA := fs.Bool("no-da", false, "turn off the key's dictionary-attack protection")
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	switch *typ {
	case "ecdsa":
	case "mldsa44-ed25519":
		pub, err := tpmkey.GenerateSealed(tpmkey.Device(tpmDevice), *out, *comment, *noDA)
		if err != nil {
			return err
		}
		fmt.Printf("made an %s key, sealed by the TPM, in %s\n", pub.Type(), *out)
		return nil
	default:
		return fmt.Errorf("-type %q is not ecdsa or mldsa44-ed25519", *typ)
	}
	c, err := tpmkey.ParseCurve(*curve)
	if err != nil {
		return err
	}
	k, err := tpmkey.Generate(tpmkey.Device(tpmDevice), *out, *comment, c, *noDA)
	if err != nil {
		return err
	}
	fmt.Printf("made an ECDSA %s key in %s\n", k.Public.Curve.Params().Name, *out)
	return nil
}
