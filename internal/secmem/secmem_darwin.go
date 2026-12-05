package secmem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// noDump does nothing on macOS: it has no MADV_DONTDUMP. A core dump is
// off unless the system turns it on (kern.coredump and a core limit), and
// the signer's process sets no core limit of its own.
func noDump([]byte) error { return nil }

func harden() error {
	if err := unix.PtraceDenyAttach(); err != nil {
		return fmt.Errorf("ptrace PT_DENY_ATTACH: %w", err)
	}
	return nil
}
