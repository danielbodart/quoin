package tpmkey

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"golang.org/x/crypto/ssh"
)

func sealedPub(t *testing.T, dir string) (ssh.PublicKey, string) {
	t.Helper()
	line, err := os.ReadFile(filepath.Join(dir, SealedName+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return pub, comment
}

func TestASealedKeySignsAndTheSignatureVerifiesWithItsPub(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	made, err := GenerateSealed(tp, dir, "dan@dan-desktop", false)
	if err != nil {
		t.Fatal(err)
	}
	pub, comment := sealedPub(t, dir)
	if pub.Type() != ssh.KeyAlgoMLDSA44Ed25519 || comment != "dan@dan-desktop" || !bytes.Equal(pub.Marshal(), made.Marshal()) {
		t.Fatalf("pub file: %s %q", pub.Type(), comment)
	}

	k := loadOne(t, dir)
	if !k.Sealed || k.Comment != "dan@dan-desktop" || k.Public != nil {
		t.Fatalf("loaded %+v", k)
	}
	cs, err := k.Open(tp)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.(*Sealed).Close()
	signer, err := ssh.NewSignerFromSigner(cs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
		t.Fatal("the unsealed key is not the .pub's")
	}
	for range 3 {
		data := make([]byte, 64)
		rand.Read(data)
		sig, err := signer.Sign(rand.Reader, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.Verify(data, sig); err != nil {
			t.Fatalf("the signature does not verify with the .pub: %v", err)
		}
	}
}

func TestTheSeedIsNotInTheKeyFile(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	seed := bytes.Repeat([]byte("quoin-seed!"), 6)[:seedSize]
	if err := tp.seal(dir, "", seed, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, SealedName+".tpm"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, seed[:16]) {
		t.Fatal("the key file holds the seed in clear")
	}
	k := loadOne(t, dir)
	sl, err := k.Unseal(tp)
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	sl.seed.Use(func(got []byte) error {
		if !bytes.Equal(got, seed) {
			t.Error("unsealed another seed")
		}
		return nil
	})
}

func TestAClosedSealedKeyDoesNotSign(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	if _, err := GenerateSealed(tp, dir, "", false); err != nil {
		t.Fatal(err)
	}
	sl, err := loadOne(t, dir).Unseal(tp)
	if err != nil {
		t.Fatal(err)
	}
	sl.Close()
	if _, err := sl.Sign(rand.Reader, []byte("x"), nil); err == nil {
		t.Fatal("a closed key signed")
	}
}

func TestASealedKeyDoesNotSignAHash(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	if _, err := GenerateSealed(tp, dir, "", false); err != nil {
		t.Fatal(err)
	}
	sl, err := loadOne(t, dir).Unseal(tp)
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	if _, err := sl.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
		t.Fatal("a composite key signed a digest")
	}
}

func TestASealedKeyOnAClearedTPMSaysCleared(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	if _, err := GenerateSealed(tp, dir, "", false); err != nil {
		t.Fatal(err)
	}
	k := loadOne(t, dir)

	tpm := s.dial()
	_, err := tpm2.Clear{AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)}}.Execute(tpm)
	tpm.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Unseal(tp); !errors.Is(err, ErrCleared) {
		t.Fatalf("got %v, want %v", err, ErrCleared)
	}
}

func TestASealedKeyFromAnotherTPMDoesNotUnseal(t *testing.T) {
	a, b := startSwtpm(t), startSwtpm(t)
	dir := t.TempDir()
	if _, err := GenerateSealed(a.tpm(nil), dir, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOne(t, dir).Unseal(b.tpm(nil)); !errors.Is(err, ErrCleared) {
		t.Fatalf("got %v, want %v", err, ErrCleared)
	}
}

func TestUnsealLeavesOnlyTheParentLoaded(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	if _, err := GenerateSealed(tp, dir, "", false); err != nil {
		t.Fatal(err)
	}
	sl, err := loadOne(t, dir).Unseal(tp)
	if err != nil {
		t.Fatal(err)
	}
	sl.Close()
	tpm := s.dial()
	defer tpm.Close()
	rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(tpm2.TPMHTTransient) << 24, PropertyCount: 64}.Execute(tpm)
	if err != nil {
		t.Fatal(err)
	}
	handles, err := rsp.CapabilityData.Data.Handles()
	if err != nil {
		t.Fatal(err)
	}
	if len(handles.Handle) != 1 {
		t.Errorf("%d transient objects loaded, want the parent alone", len(handles.Handle))
	}
}

func TestASealedKeyAndAnECDSAKeyLoadSideBySide(t *testing.T) {
	s := startSwtpm(t)
	dir := t.TempDir()
	tp := s.tpm(nil)
	if _, err := Generate(tp, dir, "", P384, false); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateSealed(tp, dir, "", false); err != nil {
		t.Fatal(err)
	}
	keys, err := Load(dir, discard())
	if err != nil || len(keys) != 2 {
		t.Fatalf("loaded %v, %v", keys, err)
	}
	types := map[string]bool{}
	for _, k := range keys {
		cs, err := k.Open(tp)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromSigner(cs)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(rand.Reader, []byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.PublicKey().Verify([]byte("data"), sig); err != nil {
			t.Fatal(err)
		}
		types[signer.PublicKey().Type()] = true
	}
	if !types[ssh.KeyAlgoECDSA384] || !types[ssh.KeyAlgoMLDSA44Ed25519] {
		t.Fatalf("key types %v", types)
	}
}

func TestASealedObjectThatIsNotASeedIsSkipped(t *testing.T) {
	pub := sealedPublic(false)
	if err := checkSealed(&pub); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*tpm2.TPMTPublic){
		"sign":         func(p *tpm2.TPMTPublic) { p.ObjectAttributes.SignEncrypt = true },
		"decrypt":      func(p *tpm2.TPMTPublic) { p.ObjectAttributes.Decrypt = true },
		"tpm-made":     func(p *tpm2.TPMTPublic) { p.ObjectAttributes.SensitiveDataOrigin = true },
		"not fixed":    func(p *tpm2.TPMTPublic) { p.ObjectAttributes.FixedTPM = false },
		"policy only":  func(p *tpm2.TPMTPublic) { p.ObjectAttributes.UserWithAuth = false },
		"not sealed":   func(p *tpm2.TPMTPublic) { p.Type = tpm2.TPMAlgECC },
		"parent moves": func(p *tpm2.TPMTPublic) { p.ObjectAttributes.FixedParent = false },
	} {
		p := sealedPublic(false)
		change(&p)
		if err := checkSealed(&p); err == nil {
			t.Errorf("%s: taken for a sealed seed", name)
		}
	}
}
