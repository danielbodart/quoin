//go:build darwin

package peer

import (
	"os"
	"testing"
)

// The peer is its pid, its parent and their start times, as sysctl has
// them; a reaped peer is an error or no longer alive.
func TestAPeerProcIsItsPidAndParentWithTheirStarttimes(t *testing.T) {
	c, cmd := accept(t, "stay")
	p, err := ProcOf(c)
	if err != nil {
		t.Fatal(err)
	}
	_, self, err := kinfo(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != os.Getuid() || p.Pid != cmd.Process.Pid || p.PPid != os.Getpid() || p.PPidStart != self || p.Start == 0 || !Alive(p.Pid, p.Start) {
		t.Errorf("a live peer resolved to %+v, self start %d", p, self)
	}
	if Alive(p.Pid, p.Start+1) {
		t.Error("another start time is alive")
	}
	c.Close()
	_ = cmd.Wait()
	if Alive(p.Pid, p.Start) {
		t.Error("a reaped peer is alive")
	}

	c, cmd = accept(t, "exit")
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if p, err := ProcOf(c); err == nil && Alive(p.Pid, p.Start) {
		t.Errorf("a reaped peer resolved to a live %+v", p)
	}
}

func TestNoProcessHasNoStartTime(t *testing.T) {
	for _, pid := range []int{0, -1, 99999999} {
		if _, _, err := kinfo(pid); err == nil {
			t.Errorf("pid %d read", pid)
		}
	}
}
