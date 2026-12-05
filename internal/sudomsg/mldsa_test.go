package sudomsg

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

// compositeSigner is compositeHostKey's key, seed 5, as a signer.
func compositeSigner(t *testing.T) ssh.Signer {
	t.Helper()
	raw := slices.Concat(bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32))
	k, err := ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// compositeDeterministic is the ssh-mldsa44-ed25519 signature of
// draft-ietf-sshm-composite-sigs-01, Section 4.2.2, with ML-DSA's
// deterministic variant: M' is the prefix, the label, a zero context
// length and SHA-512 of message; the ML-DSA-44 signature of M' under the
// label as its context, then the Ed25519 signature of M'. x/crypto signs
// hedged, so this is built here, from compositeSigner's seeds, to make a
// golden that does not change from run to run.
func compositeDeterministic(t *testing.T, message []byte) []byte {
	t.Helper()
	const label = "COMPSIG-MLDSA44-Ed25519-SHA512"
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ek := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	h := sha512.Sum512(message)
	m := slices.Concat([]byte("CompositeAlgorithmSignatures2025"+label), []byte{0}, h[:])
	sig, err := mk.SignDeterministic(m, &mldsa.Options{Context: label})
	if err != nil {
		t.Fatal(err)
	}
	return append(sig, ed25519.Sign(ek, m)...)
}

// The Zig mirror verifies an ssh-mldsa44-ed25519 answer by
// mldsa-signature.bin: the agent's signature, format and blob, over the
// golden dialog message then the golden answer. x/crypto verifies it, and
// a signature x/crypto made itself; the Zig mirror verifies it too, and
// signs the same bytes from the same seeds, so a signature from either
// verifies in the other.
func TestAnMLDSASignatureIsGoldenAndVerifiesWithXCrypto(t *testing.T) {
	s := compositeSigner(t)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	signed := Signed(read("message-dialog.bin"), read("answer.bin"))
	sig := &ssh.Signature{Format: ssh.KeyAlgoMLDSA44Ed25519, Blob: compositeDeterministic(t, signed)}
	if len(sig.Blob) != 2420+64 {
		t.Fatalf("a %d-byte signature", len(sig.Blob))
	}
	if err := s.PublicKey().Verify(signed, sig); err != nil {
		t.Fatalf("x/crypto refuses the signature built by the draft: %v", err)
	}
	golden(t, "mldsa-signature.bin", ssh.Marshal(sig))
	hedged, err := s.Sign(rand.Reader, signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublicKey().Verify(signed, hedged); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{0, 2419, 2420, 2483} {
		bad := *sig
		bad.Blob = bytes.Clone(sig.Blob)
		bad.Blob[at] ^= 1
		if s.PublicKey().Verify(signed, &bad) == nil {
			t.Errorf("a signature changed at byte %d verified", at)
		}
	}
	if !bytes.Equal(s.PublicKey().Marshal(), compositeHostKey(t, 5)) {
		t.Error("the signer is not compositeHostKey's key")
	}
}
