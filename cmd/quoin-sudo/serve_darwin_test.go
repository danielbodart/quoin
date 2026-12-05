package main

import (
	"encoding/binary"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortDir is a directory whose sockets fit macOS's 104-byte sun_path,
// which t.TempDir's may not.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "qs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

// The gate makes its directory 0700 and its socket 0600, takes a
// directory of its own user's that is already there, and replaces a socket
// left there; a file that is not a socket, or a relative path, is refused.
func TestTheGateSocketIsOnlyItsUsers(t *testing.T) {
	dir := filepath.Join(shortDir(t), "gate")
	path := filepath.Join(dir, "gate.sock")
	ln, err := listenGate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := mode(t, dir); !m.IsDir() || m.Perm() != 0o700 {
		t.Errorf("the directory is %v", m)
	}
	if m := mode(t, path); m.Type() != fs.ModeSocket || m.Perm() != 0o600 {
		t.Errorf("the socket is %v", m)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err = listenGate(path)
	if err != nil {
		t.Fatalf("a stale socket: %v", err)
	}
	if m := mode(t, dir); m.Perm() != 0o700 {
		t.Errorf("the directory is %v after a second start", m)
	}
	ln.Close()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenGate(path); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Errorf("a plain file: %v", err)
	}
	if _, err := listenGate("gate.sock"); err == nil {
		t.Error("a relative path")
	}
}

// serve on macOS refuses a setting it would not apply, before any socket.
func TestServeOnAMacRefusesRulesBeforeTheSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "gate", "gate.sock")
	err := runServe([]string{"-config", writeConfig(t, `{"forUser": "dan", "exec": {"/usr/bin/id **": {"answer": "allow"}}}`), "-socket", path})
	if err == nil || !strings.Contains(err.Error(), "not on macOS yet") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Lstat(path); err == nil {
		t.Error("the socket was made")
	}
}

// A served gate reads its peer from the kernel: a remote check-in from
// this process, which is not root, is refused with 'N'.
func TestServeOnAMacRefusesAPeerThatIsNotRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as a user")
	}
	path := filepath.Join(shortDir(t), "gate", "gate.sock")
	go func() { _ = runServe([]string{"-config", writeConfig(t, `{"forUser": "dan"}`), "-socket", path}) }()
	var c net.Conn
	for {
		var err error
		if c, err = net.Dial("unix", path); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer c.Close()
	if _, err := c.Write([]byte("QSUD\x02C\x00\x00\x00\x05m\x00\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	var h [3]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatal(err)
	}
	if h[0] != 'N' || binary.BigEndian.Uint16(h[1:]) != 0 {
		t.Errorf("got %q", h)
	}
}
