package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// remoteOnly: a Mac has no galley, so its gate takes remote sudo alone.
const remoteOnly = true

// defaultSocket is where the darwin plugin finds the gate.
const defaultSocket = "/var/run/quoin-sudo/gate.sock"

// platform is serve's macOS part: launchd runs it as root and it makes its
// own socket. launchd's socket activation needs cgo, which the release's
// static binary does not have.
type platform struct{ socket *string }

func platformFlags(set *flag.FlagSet) platform {
	return platform{set.String("socket", defaultSocket, "the gate socket, made 0600 in a 0700 directory")}
}

func (platform) check(c *config) error { return c.macOS() }

func (p platform) listen() (*net.UnixListener, error) {
	return listenGate(*p.socket)
}

// listenGate makes path's directory, 0700 and this process's user's, or
// takes one that is already so, removes a socket left there, and listens
// on path, 0600. The plugin checks that the listener is root; this gate
// takes no peer but root.
func listenGate(path string) (*net.UnixListener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("-socket %q is not absolute and clean", path)
	}
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s is not a directory of uid %d's", dir, os.Geteuid())
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s is there and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// ready has no one to tell on macOS: launchd's KeepAlive needs no word.
func ready() error { return nil }
