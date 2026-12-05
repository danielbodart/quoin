//go:build linux

package peer

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestADeadPidfdIsNeverRoot(t *testing.T) {
	c, cmd := accept(t, "exit")
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if r, err := FromConn(c); err == nil {
		t.Errorf("a reaped peer resolved to %+v", r)
	}

	c, cmd = accept(t, "stay")
	r, err := FromConn(c)
	c.Close()
	_ = cmd.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if r.PeerUID != os.Getuid() || len(r.Chain) < 2 || r.Chain[0].Pid != cmd.Process.Pid ||
		r.Chain[1].Pid != os.Getpid() || r.PPid != os.Getpid() || r.Chain[0].UID != os.Getuid() || r.CgroupID == 0 {
		t.Errorf("a live peer resolved to %+v", r)
	}
}

func TestAPeerProcIsItsPidAndParentWithTheirStarttimes(t *testing.T) {
	c, cmd := accept(t, "exit")
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if p, err := ProcOf(c); err == nil {
		t.Errorf("a reaped peer resolved to %+v", p)
	}

	c, cmd = accept(t, "stay")
	p, err := ProcOf(c)
	if err != nil {
		t.Fatal(err)
	}
	self, err := readStat("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != os.Getuid() || p.Pid != cmd.Process.Pid || p.PPid != os.Getpid() || p.PPidStart != self.Start || !Alive(p.Pid, p.Start) {
		t.Errorf("a live peer resolved to %+v", p)
	}
	c.Close()
	_ = cmd.Wait()
	if Alive(p.Pid, p.Start) {
		t.Error("a reaped peer is alive")
	}
}

func TestAPeerInOurUsernsIsInItAndOneInAnotherIsNot(t *testing.T) {
	c, cmd := accept(t, "stay")
	err := InOwnUserns(c)
	c.Close()
	_ = cmd.Wait()
	if err != nil {
		t.Errorf("a peer in our namespace: %v", err)
	}

	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cmd = exec.Command(os.Args[0], roleClient, path, "stay")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("no unprivileged user namespaces here: %v", err)
	}
	c, err = ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	err = InOwnUserns(c)
	c.Close()
	_ = cmd.Wait()
	if err == nil || !strings.Contains(err.Error(), "another user namespace") {
		t.Errorf("a peer in a namespace of its own: %v", err)
	}
}
