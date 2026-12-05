package tpmkey

import (
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"golang.org/x/crypto/ssh"

	"github.com/danielbodart/quoin/internal/secmem"
)

// SealedAlgorithm is the one algorithm of a sealed key: the key is a
// software key, and the TPM seals its 64-byte composite seed (the ML-DSA-44
// seed, then the Ed25519 seed).
const SealedAlgorithm = ssh.KeyAlgoMLDSA44Ed25519

// SealedName is the file name of a sealed key, without .tpm or .pub.
const SealedName = "id_mldsa44_ed25519"

const seedSize = 64

// sealedPublic is the template of a sealed seed: a keyed-hash data object
// with no sign and no decrypt, fixed to this TPM and this parent, used with
// its empty auth and no policy.
func sealedPublic(noDA bool) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:     true,
			FixedParent:  true,
			UserWithAuth: true,
			NoDA:         noDA,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
		}),
	}
}

// checkSealed is whether pub is a sealed seed as GenerateSealed makes one.
func checkSealed(pub *tpm2.TPMTPublic) error {
	a := pub.ObjectAttributes
	if pub.Type != tpm2.TPMAlgKeyedHash || a.SignEncrypt || a.Decrypt || a.SensitiveDataOrigin ||
		!a.FixedTPM || !a.FixedParent || !a.UserWithAuth {
		return errors.New("not a sealed " + SealedAlgorithm + " seed")
	}
	return nil
}

// Open is the key's signer. An ECDSA key signs in the TPM and Open does
// not touch the TPM. A sealed key is unsealed now, into locked memory, and
// signs in this process: see Unseal.
func (k *Key) Open(t *TPM) (crypto.Signer, error) {
	if !k.Sealed {
		return k.Signer(t), nil
	}
	return k.Unseal(t)
}

// Sealed is a sealed key, unsealed: its seed in locked memory, out of the
// Go heap. It signs with a composite key made from the seed for that one
// signature, inside secmem.Do.
type Sealed struct {
	seed *secmem.Buf
	pub  crypto.PublicKey
}

// Unseal reads a sealed key's seed out of the TPM, over a session salted
// with the parent and encrypting the response, into locked memory.
func (k *Key) Unseal(t *TPM) (*Sealed, error) {
	if !k.Sealed {
		return nil, errors.New("not a sealed key")
	}
	seed, err := secmem.New(seedSize)
	if err != nil {
		return nil, err
	}
	if err := t.unseal(k, seed); err != nil {
		seed.Close()
		return nil, err
	}
	s := &Sealed{seed: seed}
	err = s.with(func(ck *ssh.CompositePrivateKey) error {
		s.pub = ck.Public()
		return nil
	})
	if err != nil {
		seed.Close()
		return nil, err
	}
	return s, nil
}

// with makes the composite key from the seed and calls f with it, inside
// secmem.Do. Go cannot wipe the key it makes: it is left to the garbage
// collector, which wipes it only in a runtimesecret build.
func (s *Sealed) with(f func(*ssh.CompositePrivateKey) error) error {
	return s.seed.Use(func(seed []byte) error {
		var err error
		secmem.Do(func() {
			var ck *ssh.CompositePrivateKey
			ck, err = ssh.NewCompositePrivateKey(SealedAlgorithm, seed)
			if err == nil {
				err = f(ck)
			}
		})
		return err
	})
}

func (s *Sealed) Public() crypto.PublicKey { return s.pub }

// Sign signs message, which is not hashed, as CompositePrivateKey does.
func (s *Sealed) Sign(r io.Reader, message []byte, opts crypto.SignerOpts) (sig []byte, err error) {
	err = s.with(func(ck *ssh.CompositePrivateKey) error {
		var err error
		sig, err = ck.Sign(r, message, opts)
		return err
	})
	return sig, err
}

// Close wipes the seed. The signer cannot sign after it.
func (s *Sealed) Close() { s.seed.Close() }

// unseal retries once on a fresh connection, except on integrity or
// lockout, as sign does.
func (t *TPM) unseal(k *Key, into *secmem.Buf) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	err := t.tryUnseal(k, into)
	if err == nil || errors.Is(err, ErrCleared) || errors.Is(err, ErrLockout) {
		return err
	}
	t.reset()
	return t.tryUnseal(k, into)
}

// tryUnseal loads the sealed object, unseals it and flushes it: it is not
// kept loaded, since it is unsealed once.
func (t *TPM) tryUnseal(k *Key, into *secmem.Buf) error {
	if err := t.connect(); err != nil {
		return err
	}
	rsp, err := tpm2.Load{ParentHandle: *t.parent, InPrivate: k.tk.Privkey, InPublic: k.tk.Pubkey}.Execute(t.tpm)
	if err != nil {
		return named(err)
	}
	defer tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(t.tpm)
	u, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{
		Handle: rsp.ObjectHandle, Name: rsp.Name,
		Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptOut), tpm2.Salted(t.parent.Handle, *t.parentPub)),
	}}.Execute(t.tpm)
	if err != nil {
		return named(err)
	}
	data := u.OutData.Buffer
	defer clear(data)
	if len(data) != seedSize {
		return fmt.Errorf("the sealed seed is %d bytes, not %d", len(data), seedSize)
	}
	return into.Use(func(b []byte) error {
		copy(b, data)
		return nil
	})
}

// GenerateSealed makes an ssh-mldsa44-ed25519 key: 64 random bytes, sealed
// by the TPM under the owner primary over a session salted with it and
// encrypting the command. It writes dir/id_mldsa44_ed25519.tpm, a TSS2
// sealed key, and dir/id_mldsa44_ed25519.pub. It unseals the file it wrote
// and checks it is the same key before it writes the .pub.
func GenerateSealed(t *TPM, dir, comment string, noDA bool) (ssh.PublicKey, error) {
	seed, err := secmem.New(seedSize)
	if err != nil {
		return nil, err
	}
	defer seed.Close()
	var pub ssh.PublicKey
	err = seed.Use(func(b []byte) error {
		if _, err := io.ReadFull(rand.Reader, b); err != nil {
			return err
		}
		ck, err := ssh.NewCompositePrivateKey(SealedAlgorithm, b)
		if err != nil {
			return err
		}
		if pub, err = ssh.NewPublicKey(ck.Public()); err != nil {
			return err
		}
		return t.seal(dir, comment, b, noDA)
	})
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, SealedName+".tpm")
	k, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := k.Unseal(t)
	if err != nil {
		return nil, fmt.Errorf("%s does not unseal: %w", path, err)
	}
	defer s.Close()
	got, err := ssh.NewPublicKey(s.Public())
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(got.Marshal(), pub.Marshal()) != 1 {
		return nil, fmt.Errorf("%s unseals to another key", path)
	}
	line := fmt.Sprintf("%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), comment)
	if err := writeNew(filepath.Join(dir, SealedName+".pub"), []byte(line), 0o644); err != nil {
		return nil, err
	}
	return pub, nil
}

func (t *TPM) seal(dir, comment string, seed []byte, noDA bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.connect(); err != nil {
		return err
	}
	data := append([]byte(nil), seed...)
	defer clear(data)
	rsp, err := tpm2.Create{
		ParentHandle: *t.parent,
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data}),
		}},
		InPublic: tpm2.New2B(sealedPublic(noDA)),
	}.Execute(t.tpm, tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(t.parent.Handle, *t.parentPub)))
	if err != nil {
		return named(err)
	}
	tk := keyfile.NewTPMKey(keyfile.OIDSealedKey, rsp.OutPublic, rsp.OutPrivate, keyfile.WithDescription(comment))
	return writeNew(filepath.Join(dir, SealedName+".tpm"), tk.Bytes(), 0o600)
}
