package secmem

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"
)

// TestABufIsLockedAndLeftOutOfACoreDump reads the mapping's flags in
// /proc/self/smaps: lo is locked, dd is MADV_DONTDUMP.
func TestABufIsLockedAndLeftOutOfACoreDump(t *testing.T) {
	b, err := New(64)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	start := fmt.Sprintf("%x-", uintptr(unsafe.Pointer(&b.all[0])))
	f, err := os.Open("/proc/self/smaps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	found := false
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, start) {
			found = true
			continue
		}
		if found && strings.HasPrefix(line, "VmFlags:") {
			flags := strings.Fields(strings.TrimPrefix(line, "VmFlags:"))
			for _, want := range []string{"lo", "dd"} {
				if !contains(flags, want) {
					t.Errorf("VmFlags %v has no %s", flags, want)
				}
			}
			return
		}
	}
	t.Fatalf("no mapping at %s in /proc/self/smaps", start)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// TestHardenMakesTheProcessNotDumpable runs in a child, so this test
// process stays as it was.
func TestHardenMakesTheProcessNotDumpable(t *testing.T) {
	if os.Getenv("SECMEM_HARDEN_CHILD") == "1" {
		if err := Harden(); err != nil {
			fmt.Println("harden:", err)
			os.Exit(1)
		}
		d, err := dumpable()
		if err != nil || d {
			fmt.Println("dumpable:", d, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if d, err := dumpable(); err != nil || !d {
		t.Skipf("the test process is not dumpable to start with (%v, %v)", d, err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenMakesTheProcessNotDumpable$")
	cmd.Env = append(os.Environ(), "SECMEM_HARDEN_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
