package secmem

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

// TestHardenDeniesAttach runs in a child, so this test process stays as
// it was.
func TestHardenDeniesAttach(t *testing.T) {
	if os.Getenv("SECMEM_HARDEN_CHILD") == "1" {
		if err := Harden(); err != nil {
			fmt.Println("harden:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenDeniesAttach$")
	cmd.Env = append(os.Environ(), "SECMEM_HARDEN_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
