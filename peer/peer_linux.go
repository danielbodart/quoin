//go:build linux

package peer

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Not in x/sys yet: linux/pidfd.h, _IO(PIDFS_IOCTL_MAGIC, 9), Linux 6.11.
const pidfdGetUserNamespace = 0xff09

// FromConn reads the requester from the process the kernel recorded at
// connect, through SO_PEERPIDFD, never from a pid that may have been reused.
func FromConn(c *net.UnixConn) (*Requester, error) {
	cred, pidfd, err := credentials(c)
	if err != nil {
		return nil, err
	}
	defer unix.Close(pidfd)
	info, err := pidfdInfo(pidfd)
	if err != nil {
		return nil, err
	}
	var links []Link
	for pid := int(info.Pid); len(links) < depth; {
		l, err := readLink(pid)
		if len(links) == 0 {
			if _, aerr := pidfdInfo(pidfd); aerr != nil {
				return nil, aerr
			}
		}
		if err != nil {
			break
		}
		links = append(links, l)
		if l.Pid == 1 {
			break
		}
		pid = l.PPid
	}
	r := resolve(links)
	r.PeerUID, r.CgroupID, r.PPid = int(cred.Uid), info.Cgroupid, int(info.Ppid)
	return r, nil
}

func ProcOf(c *net.UnixConn) (Proc, error) {
	cred, pidfd, err := credentials(c)
	if err != nil {
		return Proc{}, err
	}
	defer unix.Close(pidfd)
	info, err := pidfdInfo(pidfd)
	if err != nil {
		return Proc{}, err
	}
	self, err := readStat("/proc/" + strconv.Itoa(int(info.Pid)))
	if err != nil {
		return Proc{}, err
	}
	if _, err := pidfdInfo(pidfd); err != nil {
		return Proc{}, err
	}
	p := Proc{UID: int(cred.Uid), Pid: int(info.Pid), PPid: int(info.Ppid), Start: self.Start}
	if parent, err := readStat("/proc/" + strconv.Itoa(p.PPid)); err == nil {
		p.PPidStart = parent.Start
	}
	return p, nil
}

// Alive is whether pid is still the process that started at start.
func Alive(pid int, start uint64) bool {
	l, err := readStat("/proc/" + strconv.Itoa(pid))
	return err == nil && l.Start == start
}

const pidfdWant = unix.PIDFD_INFO_PID | unix.PIDFD_INFO_CREDS | unix.PIDFD_INFO_CGROUPID

// pidfdInfo checks the mask before any field: a dead pidfd reads as uid 0.
func pidfdInfo(pidfd int) (*unix.PidfdInfo, error) {
	info := unix.PidfdInfo{Mask: pidfdWant}
	if err := unix.IoctlPidfdInfo(pidfd, &info); err != nil {
		return nil, fmt.Errorf("PIDFD_GET_INFO: %w", err)
	}
	if info.Mask&pidfdWant != pidfdWant {
		return nil, errors.New("the peer has exited")
	}
	return &info, nil
}

func readLink(pid int) (Link, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	l, err := readStat(dir)
	if err != nil {
		return Link{}, err
	}
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return Link{}, err
	}
	cmdline, err := os.ReadFile(dir + "/cmdline")
	if err != nil {
		return Link{}, err
	}
	cgroup, err := os.ReadFile(dir + "/cgroup")
	if err != nil {
		return Link{}, err
	}
	again, err := readStat(dir)
	if err != nil {
		return Link{}, err
	}
	if again.Start != l.Start {
		return Link{}, fmt.Errorf("pid %d was replaced while it was read", pid)
	}
	if l.UID, err = statusUID(status); err != nil {
		return Link{}, fmt.Errorf("pid %d: %w", pid, err)
	}
	if s := strings.TrimSuffix(string(cmdline), "\x00"); s != "" {
		l.Cmdline = strings.Split(s, "\x00")
	}
	for line := range strings.Lines(string(cgroup)) {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			l.Cgroup = strings.TrimSuffix(p, "\n")
		}
	}
	return l, nil
}

func readStat(dir string) (Link, error) {
	b, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return Link{}, err
	}
	s := string(b)
	lp, rp := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if lp < 0 || rp < lp {
		return Link{}, fmt.Errorf("%s/stat: no comm", dir)
	}
	f := strings.Fields(s[rp+1:])
	if len(f) < 20 {
		return Link{}, fmt.Errorf("%s/stat: %d fields", dir, len(f))
	}
	var l Link
	var tty int64
	l.Comm = s[lp+1 : rp]
	l.Pid, err = strconv.Atoi(strings.TrimSpace(s[:lp]))
	if err == nil {
		l.PPid, err = strconv.Atoi(f[1])
	}
	if err == nil {
		l.Sid, err = strconv.Atoi(f[3])
	}
	if err == nil {
		tty, err = strconv.ParseInt(f[4], 10, 32)
		l.TTY = uint32(tty)
	}
	if err == nil {
		l.Start, err = strconv.ParseUint(f[19], 10, 64)
	}
	if err != nil {
		return Link{}, fmt.Errorf("%s/stat: %w", dir, err)
	}
	return l, nil
}

func statusUID(status []byte) (int, error) {
	for line := range strings.Lines(string(status)) {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				return strconv.Atoi(f[0])
			}
		}
	}
	return 0, errors.New("no Uid in status")
}

// Cred is the peer's SO_PEERCRED: its uid in this user namespace and its pid
// in this pid namespace, as the kernel recorded them at connect.
func Cred(c *net.UnixConn) (*unix.Ucred, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := rc.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if credErr != nil {
		return nil, fmt.Errorf("SO_PEERCRED: %w", credErr)
	}
	return cred, nil
}

func credentials(c *net.UnixConn) (*unix.Ucred, int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, -1, err
	}
	var cred *unix.Ucred
	var credErr, pidfdErr error
	pidfd := -1
	if err := rc.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		pidfd, pidfdErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return nil, -1, err
	}
	if credErr != nil {
		if pidfdErr == nil {
			unix.Close(pidfd)
		}
		return nil, -1, fmt.Errorf("SO_PEERCRED: %w", credErr)
	}
	if pidfdErr != nil {
		return nil, -1, fmt.Errorf("SO_PEERPIDFD: %w", pidfdErr)
	}
	return cred, pidfd, nil
}

// Userns names a user namespace: the device and inode of its nsfs file.
type Userns struct{ dev, ino uint64 }

func OwnUserns() (Userns, error) {
	f, err := os.Open("/proc/self/ns/user")
	if err != nil {
		return Userns{}, err
	}
	defer f.Close()
	return nsID(int(f.Fd()))
}

func nsID(fd int) (Userns, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return Userns{}, err
	}
	return Userns{st.Dev, st.Ino}, nil
}

// Check refuses any peer but uid, and any peer outside userns.
//
// THE UID ALONE IS NOT ENOUGH. A sandbox's workload runs as the same host uid
// as the launcher that started it, mapped through the sandbox's user
// namespaces, and SO_PEERCRED reports it as that uid. A peer whose namespace
// cannot be read is refused.
func Check(c *net.UnixConn, uid int, userns Userns) error {
	cred, pidfd, err := credentials(c)
	if err != nil {
		return err
	}
	defer unix.Close(pidfd)
	if int(cred.Uid) != uid {
		return fmt.Errorf("uid %d may not use this socket", cred.Uid)
	}
	nsfd, err := unix.IoctlRetInt(pidfd, pidfdGetUserNamespace)
	if err != nil {
		return fmt.Errorf("pid %d's user namespace: %w", cred.Pid, err)
	}
	ns, err := nsID(nsfd)
	unix.Close(nsfd)
	if err != nil {
		return fmt.Errorf("pid %d's user namespace: %w", cred.Pid, err)
	}
	if ns != userns {
		return fmt.Errorf("pid %d is in another user namespace and may not use this socket", cred.Pid)
	}
	return nil
}

// InOwnUserns refuses a peer whose user namespace maps uids otherwise than
// this process's does, read from /proc/<pid>/uid_map, which, unlike the
// namespace itself, a process of another user may read. A sandbox's
// namespace maps a few uids, the host's every one; a namespace mapping
// every uid as the host does takes root to make, and is not told apart.
func InOwnUserns(c *net.UnixConn) error {
	cred, pidfd, err := credentials(c)
	if err != nil {
		return err
	}
	defer unix.Close(pidfd)
	theirs, err := os.ReadFile(fmt.Sprintf("/proc/%d/uid_map", cred.Pid))
	if err != nil {
		return fmt.Errorf("pid %d's uid map: %w", cred.Pid, err)
	}
	if _, err := pidfdInfo(pidfd); err != nil {
		return err
	}
	ours, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return err
	}
	if !bytes.Equal(theirs, ours) {
		return fmt.Errorf("pid %d is in another user namespace and may not use this", cred.Pid)
	}
	return nil
}
