// Package peer says who is on the other end of a unix socket: the peer's
// uid and user namespace, and the chain of processes above it, with the
// anchor a grant or window is keyed on.
package peer

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const depth = 16

var transient = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "fish": true, "dash": true,
	"env": true, "timeout": true, "nice": true, "nohup": true, "setsid": true,
	"script": true, "sudo": true, "ssh": true, "git": true,
}

var terminalLeaf = map[string]bool{"ssh": true, "git": true, "scp": true, "sftp": true, "rsync": true}

const terminalServer = ".kgx-wrapped"

var cgroupRoot = "/sys/fs/cgroup"

type Link struct {
	Pid, PPid, Sid int
	TTY            uint32
	Start          uint64
	UID            int
	Comm           string
	Cmdline        []string
	Cgroup         string
}

// Requester is a chain, leaf first, and what it resolves to. Anchor points
// into Chain, and is nil only for a Cut chain with no link to key on.
//
// Shown is the link a question names as the requester, also into Chain: the
// Anchor, but for git's signing program the link Anchor would be were
// ssh-keygen -Y sign a pass-through, so a commit's signature reads
// claude ← git commit. It decides nothing: grants, windows, SessionRoot and
// Terminal are all the Anchor's, as they were.
type Requester struct {
	Chain                      []Link
	Anchor, Shown              *Link
	Cut, SessionRoot, Terminal bool
	PeerUID                    int
	CgroupID                   uint64
	PPid                       int
}

// Proc is a peer process alone: its uid, and its pid and ppid, each with
// its start time, as the kernel recorded them at connect. On Linux the
// uid is SO_PEERCRED's, the pids SO_PEERPIDFD's and the start times
// /proc's; on macOS the uid is LOCAL_PEERCRED's, the pid LOCAL_PEERPID's,
// and the ppid and the start times are sysctl's, in microseconds since the
// epoch, as the plugin's chain has them. PPidStart is 0 when the parent
// cannot be read.
type Proc struct {
	UID, Pid, PPid   int
	Start, PPidStart uint64
}

// FromLinks resolves a chain collected elsewhere, leaf first.
func FromLinks(links []Link) *Requester {
	r := resolve(links)
	if len(r.Chain) > 0 {
		r.PeerUID, r.PPid = r.Chain[0].UID, r.Chain[0].PPid
	}
	return r
}

// IsMainOf is true for the main process of the system unit: uid, ppid 1,
// the unit's name as comm, and the unit's cgroup by inode, stat'ed now.
func (r *Requester) IsMainOf(unit string, uid int) bool {
	if len(r.Chain) == 0 || r.PeerUID != uid || r.PPid != 1 || r.CgroupID == 0 ||
		r.Chain[0].Comm != strings.TrimSuffix(unit, ".service") {
		return false
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(cgroupRoot, "system.slice", unit), &st); err != nil {
		return false
	}
	return st.Ino == r.CgroupID
}

func resolve(links []Link) *Requester {
	n := min(len(links), depth)
	for i := 1; i < n; i++ {
		if links[i].Pid != links[i-1].PPid || links[i].Start > links[i-1].Start {
			n = i
			break
		}
	}
	r := &Requester{Chain: links[:n:n]}
	r.Cut = n == 0 || r.Chain[n-1].Pid != 1
	a := -1
	for i := range r.Chain {
		if terminal(r.Chain, i) {
			r.Terminal = true
			a = i
			break
		}
	}
	if a < 0 {
		a = anchorFrom(r.Chain, 0)
	}
	if a >= 0 {
		r.Anchor, r.Shown = &r.Chain[a], &r.Chain[a]
		r.SessionRoot = r.Anchor.Pid == 1 || systemdUser(*r.Anchor) || r.Anchor.Comm == terminalServer
		if s := anchorFrom(r.Chain, a+1); !r.Terminal && gitSigner(*r.Anchor) && s >= 0 {
			r.Shown = &r.Chain[s]
		}
	}
	return r
}

// anchorFrom is the first link from i up that a grant could key on: a tab's
// shell, or a link that is not transient; -1 if there is none.
func anchorFrom(chain []Link, i int) int {
	for ; i < len(chain); i++ {
		if tabShell(chain, i) || !transient[chain[i].Comm] {
			return i
		}
	}
	return -1
}

// gitSigner is ssh-keygen -Y sign, which git runs to sign a commit or tag
// with an ssh key. Its comm and argv are its own to set, so it only ever
// changes what a question shows, never what is decided.
func gitSigner(l Link) bool {
	if l.Comm != "ssh-keygen" {
		return false
	}
	for i := 1; i+1 < len(l.Cmdline); i++ {
		if l.Cmdline[i] == "-Y" && l.Cmdline[i+1] == "sign" {
			return true
		}
	}
	return false
}

func tabShell(chain []Link, i int) bool {
	l := chain[i]
	return i+1 < len(chain) && chain[i+1].Comm == terminalServer &&
		l.Comm == "bash" && len(l.Cmdline) == 1 && l.Sid == l.Pid && pts(l.TTY)
}

func terminal(chain []Link, shell int) bool {
	if !tabShell(chain, shell) || shell+2 >= len(chain) || !systemdUser(chain[shell+2]) {
		return false
	}
	for _, l := range chain[:shell] {
		if !terminalLeaf[l.Comm] {
			return false
		}
	}
	return true
}

func systemdUser(l Link) bool {
	return l.Comm == "systemd" && l.Pid != 1 && l.PPid == 1
}

// pts is a Unix98 pty slave: majors 136 to 143.
func pts(tty uint32) bool {
	major := (tty >> 8) & 0xfff
	return major >= 136 && major <= 143
}
