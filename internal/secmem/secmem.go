// Package secmem keeps a secret out of the Go heap: in an anonymous
// mapping of its own, locked so that it is never swapped, left out of core
// dumps where the system can do that, and wiped when it is closed.
//
// Go cannot erase what it copies on its heap. A secret that goes through
// Go code (a TPM response, a key that a library expands) has copies there
// that stay until the garbage collector reuses the memory. Do narrows that
// when the binary is built with GOEXPERIMENT=runtimesecret.
package secmem

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Buf is a secret of a fixed size in locked memory.
type Buf struct {
	mu  sync.RWMutex
	all []byte
	n   int
}

// New maps n bytes of zeroed memory, locks them and, on Linux, marks them
// MADV_DONTDUMP.
func New(n int) (*Buf, error) {
	if n <= 0 {
		return nil, errors.New("secmem: a buffer needs at least one byte")
	}
	page := os.Getpagesize()
	size := (n + page - 1) / page * page
	all, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("secmem: mmap: %w", err)
	}
	if err := unix.Mlock(all); err != nil {
		unix.Munmap(all)
		return nil, fmt.Errorf("secmem: mlock: %w", err)
	}
	if err := noDump(all); err != nil {
		unix.Munlock(all)
		unix.Munmap(all)
		return nil, fmt.Errorf("secmem: %w", err)
	}
	return &Buf{all: all, n: n}, nil
}

// Use calls f with the secret. f must not keep the slice.
func (b *Buf) Use(f func([]byte) error) error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.all == nil {
		return errors.New("secmem: the buffer is closed")
	}
	return f(b.all[:b.n])
}

// Close wipes the memory, unlocks it and unmaps it. It is safe to call
// more than once.
func (b *Buf) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.all == nil {
		return
	}
	clear(b.all)
	unix.Munlock(b.all)
	unix.Munmap(b.all)
	b.all = nil
}

// Harden stops other processes of the same user from reading this
// process's memory: on Linux, PR_SET_DUMPABLE 0, which also stops a core
// dump; on macOS, PT_DENY_ATTACH. Root can still read it on both.
func Harden() error { return harden() }
