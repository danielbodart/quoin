// Command quoin-sudo is the gate quoin-sudo's plugin asks about each
// no-tty sudo: one galley item per command, and each claude's password
// window.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"github.com/danielbodart/quoin/internal/sudogate"
)

const usage = `quoin-sudo -- the gate for sudo with no terminal, asked through galley

  quoin-sudo serve [-config FILE]
        Serve the gate socket systemd passes as the fd named gate, asking
        forUser through galley, under the settings in FILE (default
        ` + defaultConfig + `).

  quoin-sudo serve [-config FILE] [-socket PATH]       (macOS)
        Serve remote sudo alone on PATH (default ` + defaultSocket + `),
        which it makes, 0600 in a 0700 directory of its own user's. FILE
        may set forUser and remoteKeys only.

  quoin-sudo check FILE
        Read FILE as serve would, and say what is wrong with it.

  quoin-sudo schema
        Print the config file's JSON Schema.

  quoin-sudo version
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
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "check":
		err = runCheck(os.Args[2:])
	case "schema":
		fmt.Fprint(os.Stdout, schema)
	case "version", "-version", "--version":
		fmt.Fprintln(os.Stdout, version)
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
	default:
		fmt.Fprintf(os.Stderr, "quoin-sudo: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "quoin-sudo %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func runServe(argv []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := fs.String("config", defaultConfig, "the settings file")
	p := platformFlags(fs)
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
	if err := p.check(cfg); err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	gate := &sudogate.Gate{User: cfg.ForUser, Log: log, RemoteKeys: cfg.keys, Danger: cfg.Danger, Exec: cfg.Exec, RemoteOnly: remoteOnly}
	if p := cfg.Policy; p != nil {
		u, err := user.Lookup(cfg.ForUser)
		if err != nil {
			return err
		}
		uid, err := strconv.Atoi(u.Uid)
		if err != nil {
			return err
		}
		gate.Policy = &sudogate.Policy{Courier: p.Courier, AllowedSigners: p.AllowedSigners, FileName: p.FileName, Home: u.HomeDir, UID: uid}
	}

	ln, err := p.listen()
	if err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	log.Info("quoin-sudo serve", "config", *path, "user", cfg.ForUser, "remote_keys", len(cfg.keys), "danger", cfg.Danger,
		"exec", cfg.Exec, "policy", cfg.Policy, "remote_only", remoteOnly, "euid", os.Geteuid())
	// systemd and launchd stop the gate with SIGTERM, as a switch does to
	// restart it. Each sudo that waits is told to ask the next gate.
	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-stopped
		log.Info("quoin-sudo stopping", "signal", sig.String())
		gate.Shutdown()
	}()
	return gate.Serve(ln)
}

func runCheck(argv []string) error {
	if len(argv) != 1 {
		return errors.New("name one config file")
	}
	_, err := loadConfig(argv[0])
	return err
}
