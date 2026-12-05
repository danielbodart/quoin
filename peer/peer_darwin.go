//go:build darwin

package peer

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// ProcOf is the peer as macOS recorded it at connect: the uid from
// LOCAL_PEERCRED and the pid from LOCAL_PEERPID. The ppid and the start
// times are sysctl's, read after. macOS has no pidfd, so a peer that has
// exited and whose pid is used again reads as the new process. The uid is
// never read from it: a reused pid changes the start time, not the uid.
func ProcOf(c *net.UnixConn) (Proc, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return Proc{}, err
	}
	var cred *unix.Xucred
	var pid int
	var credErr, pidErr error
	if err := rc.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return Proc{}, err
	}
	if credErr != nil {
		return Proc{}, fmt.Errorf("LOCAL_PEERCRED: %w", credErr)
	}
	if pidErr != nil {
		return Proc{}, fmt.Errorf("LOCAL_PEERPID: %w", pidErr)
	}
	ppid, start, err := kinfo(pid)
	if err != nil {
		return Proc{}, fmt.Errorf("the peer, pid %d: %w", pid, err)
	}
	p := Proc{UID: int(cred.Uid), Pid: pid, PPid: ppid, Start: start}
	if _, pstart, err := kinfo(ppid); err == nil {
		p.PPidStart = pstart
	}
	return p, nil
}

// Alive is whether pid is still the process that started at start.
func Alive(pid int, start uint64) bool {
	_, s, err := kinfo(pid)
	return err == nil && s == start
}

// kinfo is pid's ppid and start time, in microseconds since the epoch, as
// sudo/chain.zig reads a link's on macOS. A pid with no process is an
// error, as is a zombie, which has no start time to key on.
func kinfo(pid int) (ppid int, start uint64, err error) {
	if pid <= 0 {
		return 0, 0, fmt.Errorf("pid %d", pid)
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, 0, err
	}
	if int(kp.Proc.P_pid) != pid {
		return 0, 0, fmt.Errorf("pid %d has exited", pid)
	}
	t := kp.Proc.P_starttime
	if t.Sec <= 0 {
		return 0, 0, fmt.Errorf("pid %d has no start time", pid)
	}
	return int(kp.Eproc.Ppid), uint64(t.Sec)*1_000_000 + uint64(t.Usec), nil
}
