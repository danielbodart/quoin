// Package tpmkey holds SSH keys in the TPM, in stock ssh-tpm-agent's file
// format: ECDSA P-256 or P-384, empty auth, under the transient H-2 ECC
// primary of the owner hierarchy. It also holds one software key, an
// ssh-mldsa44-ed25519 key whose seed the TPM seals under the same primary
// (sealed.go). It is the only importer of go-tpm. It never touches a
// persistent handle.
package tpmkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"golang.org/x/crypto/ssh"
)

var (
	ErrCleared = errors.New("TPM cleared or a different chip")
	ErrLockout = errors.New("TPM is in dictionary-attack lockout; signing resumes when it decays")
)

type Key struct {
	Path    string
	Comment string
	// Public is an ECDSA key's public key. It is nil for a sealed key,
	// whose public key is known only when it is unsealed.
	Public *ecdsa.PublicKey
	// Sealed is an ssh-mldsa44-ed25519 key whose seed the TPM seals.
	Sealed bool
	tk     *keyfile.TPMKey
}

// Load parses every *.tpm in dir without touching the TPM. A file that does
// not parse is skipped with one log line.
func Load(dir string, log *slog.Logger) ([]*Key, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.tpm"))
	if err != nil {
		return nil, err
	}
	var keys []*Key
	for _, path := range paths {
		k, err := loadFile(path)
		if err != nil {
			log.Warn("tpm key skipped", "file", path, "err", err)
			continue
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func loadFile(path string) (*Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tk, err := keyfile.Decode(b)
	if err != nil {
		return nil, err
	}
	sealed := tk.Keytype.Equal(keyfile.OIDSealedKey)
	if !sealed && !tk.Keytype.Equal(keyfile.OIDLoadableKey) {
		return nil, errors.New("not a loadable key or a sealed key")
	}
	if !tk.EmptyAuth {
		return nil, errors.New("has a passphrase")
	}
	if tk.Parent != tpm2.TPMRHOwner {
		return nil, fmt.Errorf("parent is 0x%x, not the owner hierarchy", uint32(tk.Parent))
	}
	pub, err := tk.Pubkey.Contents()
	if err != nil {
		return nil, err
	}
	if sealed {
		if err := checkSealed(pub); err != nil {
			return nil, err
		}
		return &Key{Path: path, Comment: tk.Description, Sealed: true, tk: tk}, nil
	}
	if pub.Type != tpm2.TPMAlgECC || !pub.ObjectAttributes.SignEncrypt {
		return nil, errNotECDSA
	}
	pk, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, err
	}
	ec, ok := pk.(*ecdsa.PublicKey)
	if !ok || hashOf(ec.Curve) == 0 {
		return nil, errNotECDSA
	}
	return &Key{Path: path, Comment: tk.Description, Public: ec, tk: tk}, nil
}

var errNotECDSA = errors.New("not an ECDSA P-256 or P-384 signing key")

// hashOf is the hash a curve's ssh signature uses (RFC 5656 6.2.1), and so
// the one the TPM signs with: SHA-256 for P-256, SHA-384 for P-384. 0 is a
// curve quoin does not take.
func hashOf(c elliptic.Curve) crypto.Hash {
	switch c {
	case elliptic.P256():
		return crypto.SHA256
	case elliptic.P384():
		return crypto.SHA384
	}
	return 0
}

// TPM is one long-lived connection with the parent and every key used so far
// kept loaded on it.
type TPM struct {
	open      func() (transport.TPMCloser, error)
	mu        sync.Mutex
	tpm       transport.TPMCloser
	parent    *tpm2.AuthHandle
	parentPub *tpm2.TPMTPublic
	loaded    map[*Key]tpm2.AuthHandle
}

func Device(path string) *TPM {
	return New(func() (transport.TPMCloser, error) { return linuxtpm.Open(path) })
}

func New(open func() (transport.TPMCloser, error)) *TPM {
	return &TPM{open: open, loaded: map[*Key]tpm2.AuthHandle{}}
}

func (k *Key) Signer(t *TPM) crypto.Signer { return signer{k, t} }

type signer struct {
	k *Key
	t *TPM
}

func (s signer) Public() crypto.PublicKey { return s.k.Public }

func (s signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	want := hashOf(s.k.Public.Curve)
	if opts.HashFunc() != want || len(digest) != want.Size() {
		return nil, fmt.Errorf("%v is not %v, the hash of a %s key", opts.HashFunc(), want, s.k.Public.Curve.Params().Name)
	}
	return s.t.sign(s.k, digest)
}

// sign retries once on a fresh connection, except on integrity or lockout.
func (t *TPM) sign(k *Key, digest []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sig, err := t.trySign(k, digest)
	if err == nil || errors.Is(err, ErrCleared) || errors.Is(err, ErrLockout) {
		return sig, err
	}
	t.reset()
	return t.trySign(k, digest)
}

func (t *TPM) trySign(k *Key, digest []byte) ([]byte, error) {
	if err := t.connect(); err != nil {
		return nil, err
	}
	h, ok := t.loaded[k]
	if !ok {
		rsp, err := tpm2.Load{ParentHandle: *t.parent, InPrivate: k.tk.Privkey, InPublic: k.tk.Pubkey}.Execute(t.tpm)
		if err != nil {
			return nil, named(err)
		}
		h = tpm2.AuthHandle{Handle: rsp.ObjectHandle, Name: rsp.Name, Auth: tpm2.PasswordAuth(nil)}
		t.loaded[k] = h
	}
	rsp, err := tpm2.Sign{
		KeyHandle: h,
		Digest:    tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpmHash[hashOf(k.Public.Curve)]}),
		},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck},
	}.Execute(t.tpm)
	if err != nil {
		return nil, named(err)
	}
	return keyfile.EncodeSignatureASN1(&rsp.Signature)
}

var tpmHash = map[crypto.Hash]tpm2.TPMAlgID{crypto.SHA256: tpm2.TPMAlgSHA256, crypto.SHA384: tpm2.TPMAlgSHA384}

func (t *TPM) connect() error {
	if t.tpm == nil {
		tpm, err := t.open()
		if err != nil {
			return err
		}
		t.tpm = tpm
	}
	if t.parent == nil {
		parent, pub, err := keyfile.CreateSRK(keyfile.NewTPMSession(t.tpm), tpm2.TPMRHOwner, nil)
		if err != nil {
			return err
		}
		t.parent, t.parentPub = parent, pub
	}
	return nil
}

// reset closes the connection, which on /dev/tpmrm0 flushes everything loaded
// on it.
func (t *TPM) reset() {
	if t.tpm != nil {
		t.tpm.Close()
	}
	t.tpm = nil
	t.parent = nil
	t.parentPub = nil
	clear(t.loaded)
}

func named(err error) error {
	switch {
	case errors.Is(err, tpm2.TPMRCIntegrity):
		return fmt.Errorf("%w: %v", ErrCleared, err)
	case errors.Is(err, tpm2.TPMRCLockout):
		return fmt.Errorf("%w: %v", ErrLockout, err)
	}
	return err
}

// Curve names the curve of a new key.
type Curve string

const (
	// Auto is P384 when the TPM has both P-384 and SHA-384, else P256.
	Auto Curve = "auto"
	P256 Curve = "p256"
	P384 Curve = "p384"
)

var curveIDs = map[Curve]tpm2.TPMECCCurve{P256: tpm2.TPMECCNistP256, P384: tpm2.TPMECCNistP384}

// ParseCurve reads a -curve value.
func ParseCurve(s string) (Curve, error) {
	switch c := Curve(s); c {
	case Auto, P256, P384:
		return c, nil
	}
	return "", fmt.Errorf("curve %q is not auto, p256 or p384", s)
}

// autoCurve is what Auto picks on a TPM with these curves, and with
// SHA-384 or not.
func autoCurve(curves []tpm2.TPMECCCurve, sha384 bool) Curve {
	if sha384 && slices.Contains(curves, tpm2.TPMECCNistP384) {
		return P384
	}
	return P256
}

// auto asks the TPM for its curves and for SHA-384, and picks.
func (t *TPM) auto() (Curve, error) {
	rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapECCCurves, PropertyCount: 64}.Execute(t.tpm)
	if err != nil {
		return "", err
	}
	curves, err := rsp.CapabilityData.Data.ECCCurves()
	if err != nil {
		return "", err
	}
	rsp, err = tpm2.GetCapability{Capability: tpm2.TPMCapAlgs, Property: uint32(tpm2.TPMAlgSHA384), PropertyCount: 1}.Execute(t.tpm)
	if err != nil {
		return "", err
	}
	algs, err := rsp.CapabilityData.Data.Algorithms()
	if err != nil {
		return "", err
	}
	sha384 := len(algs.AlgProperties) > 0 && algs.AlgProperties[0].Alg == tpm2.TPMAlgSHA384
	return autoCurve(curves.ECCCurves, sha384), nil
}

// Generate makes a key the way stock ssh-tpm-keygen does, DA protection on
// unless noDA, and writes dir/id_ecdsa.tpm and dir/id_ecdsa.pub in its format.
// Auto picks the curve from what the TPM has.
func Generate(t *TPM, dir, comment string, curve Curve, noDA bool) (*Key, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.connect(); err != nil {
		return nil, err
	}
	if curve == Auto {
		c, err := t.auto()
		if err != nil {
			return nil, named(err)
		}
		curve = c
	}
	curveID, ok := curveIDs[curve]
	if !ok {
		return nil, fmt.Errorf("curve %q is not auto, p256 or p384", curve)
	}
	rsp, err := tpm2.Create{
		ParentHandle: *t.parent,
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgECC,
			NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{
				FixedTPM:            true,
				FixedParent:         true,
				SensitiveDataOrigin: true,
				UserWithAuth:        true,
				NoDA:                noDA,
				SignEncrypt:         true,
				Decrypt:             true,
			},
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				CurveID: curveID,
				Scheme:  tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgNull},
			}),
		}),
	}.Execute(t.tpm)
	if err != nil {
		return nil, named(err)
	}
	tk := keyfile.NewTPMKey(keyfile.OIDLoadableKey, rsp.OutPublic, rsp.OutPrivate, keyfile.WithDescription(comment))
	path := filepath.Join(dir, "id_ecdsa.tpm")
	if err := writeNew(path, tk.Bytes(), 0o600); err != nil {
		return nil, err
	}
	k, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := ssh.NewPublicKey(k.Public)
	if err != nil {
		return nil, err
	}
	line := fmt.Sprintf("%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), comment)
	if err := writeNew(filepath.Join(dir, "id_ecdsa.pub"), []byte(line), 0o644); err != nil {
		return nil, err
	}
	return k, nil
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
