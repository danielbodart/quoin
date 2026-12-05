package secmem

import (
	"bytes"
	"testing"
)

func TestABufHoldsItsBytesUntilClosed(t *testing.T) {
	b, err := New(64)
	if err != nil {
		t.Fatal(err)
	}
	err = b.Use(func(s []byte) error {
		if len(s) != 64 || !bytes.Equal(s, make([]byte, 64)) {
			t.Fatalf("a new buffer is %d bytes %x, want 64 zeros", len(s), s)
		}
		copy(s, bytes.Repeat([]byte{0xa5}, 64))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Use(func(s []byte) error {
		if !bytes.Equal(s, bytes.Repeat([]byte{0xa5}, 64)) {
			t.Fatalf("the buffer lost its bytes: %x", s)
		}
		return nil
	})
	b.Close()
	b.Close()
	if err := b.Use(func([]byte) error { return nil }); err == nil {
		t.Fatal("a closed buffer was used")
	}
}

func TestABufOfNoBytesIsRefused(t *testing.T) {
	if _, err := New(0); err == nil {
		t.Fatal("a buffer of 0 bytes was made")
	}
}

func TestDoCallsF(t *testing.T) {
	called := false
	Do(func() { called = true })
	if !called {
		t.Fatal("Do did not call f")
	}
}
