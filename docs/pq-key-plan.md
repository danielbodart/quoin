# A post-quantum key: plan

> Status: built. quoin reads and verifies `ssh-mldsa44-ed25519` keys on
> Linux and on a Mac. The signer holds a TPM-sealed `ssh-mldsa44-ed25519`
> key ([signer.md](signer.md#the-sealed-ml-dsa-key)).

## Goal

The signer holds one `ssh-mldsa44-ed25519` key per host, next to the
ECDSA key. The key is a software key. The TPM seals it at rest. Only the
signer process, as the `quoin-signer` user, unseals it.

## Decisions

These are decided (2026-12-05).

- **The ML-DSA key is the default where we control the verifier.** That
  is quoin's remote sudo (`remoteKeys`), and any other place where quoin
  or our own config does the verify. The ML-DSA key alone is enough
  there. The ECDSA key is not also necessary.
- **GitHub stays on P-384.** GitHub refuses ML-DSA keys for
  authentication and for commit signatures (tested 2026-12-05). The
  P-384 TPM key is the GitHub key.
- **Commit signing uses P-384.** GitHub must verify the signatures, so
  the commit-signing key is the P-384 TPM key.
- **Later, maybe: "require N keys".** A verifier can require signatures
  from more than one key (for example ML-DSA and P-384). This is not
  built. Decide it after the ML-DSA key is in use.
- **Mac and Linux are unified.** Each key type and each feature lands on
  both platforms in the same change. The remote key types are the same
  four on both: `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`,
  `ssh-ed25519` and `ssh-mldsa44-ed25519`.
- **How the signer holds the key: "hardened A".** The signer unseals the
  key once, at start, and keeps it in memory. The memory is hardened:
  locked, out of core dumps, wiped on close, and the process is not
  dumpable. The other design (unseal for each signature, in a helper
  process) is not used.

## What x/crypto v0.60.0 gives

- `ssh.KeyAlgoMLDSA44Ed25519`, `ssh-mldsa44-ed25519`, from
  draft-ietf-sshm-composite-sigs-01 (composite signatures).
- `ssh.GenerateCompositeKey` and `ssh.NewCompositePrivateKey`. The raw
  private key is 64 bytes: the ML-DSA-44 seed, then the Ed25519 seed.
- `*ssh.CompositePrivateKey` is a `crypto.Signer`. `ssh.NewSignerFromKey`
  and `ssh.NewSignerFromSigner` take it. Public key and signature parse and
  verify.
- The agent package adds and serves composite keys.
- It works only with a Go 1.27 or later toolchain, and not in FIPS 140-3
  module v1.0.0 mode (build tag `go1.27 && !fips140v1.0`). Otherwise each
  call returns an error that wraps `errors.ErrUnsupported`. go.mod says
  Go 1.27, and mise pins Go 1.27.4.

## The wire format

A public key is the ML-DSA-44 public key (1,312 bytes), then the Ed25519
public key (32 bytes). A signature is the ML-DSA-44 signature (2,420
bytes), then the Ed25519 signature (64 bytes). Both halves sign M':

    "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA44-Ed25519-SHA512"
      || 0x00 || SHA-512(message)

The label is also the ML-DSA context string. A verifier requires both
halves. A key line is about 1,860 bytes.

## Built

1. go.mod: x/crypto v0.60.0 and Go 1.27.
2. Zig 0.16 for `sudo/`.
3. Host keys: the gate and the signer read `ssh-mldsa44-ed25519` host
   keys. Each skips a host key that it does not read. A bad host key never
   makes a remote sudo unreadable.
4. Remote keys: the Go gate verifies `ssh-mldsa44-ed25519` answers, on
   Linux and on a Mac. A Mac runs the same Go gate under launchd
   ([sudo.md](sudo.md#macos)), so no Zig verifies a signature.
5. The sealed signer key, below.

## Design of the sealed key (built)

**Key file.** `quoin-signer keygen -type mldsa44-ed25519` makes 64 random
bytes with `crypto/rand`, in locked memory. It seals them with
`TPM2_Create` as a keyed-hash data object under the same H-2 owner
primary as the ECDSA keys: `fixedTPM`, `fixedParent`, `userWithAuth`,
empty auth, no `sign`, no `decrypt`, no PCR policy. The command goes over
a session salted with the primary that encrypts the seed. It writes the
blob as a TSS2 PRIVATE KEY file with the sealed-key OID
(`keyfile.OIDSealedKey`), `id_mldsa44_ed25519.tpm`. It unseals the file
again, checks that it gives the same key, and then writes the public key
line, `id_mldsa44_ed25519.pub`. The module option is
`services.quoin.signer.keyType`.

**Load.** `tpmkey.Load` accepts a sealed-key file only if its object is a
sealed seed as above. Any sealed seed is taken as an
`ssh-mldsa44-ed25519` seed, and it must be 64 bytes when unsealed.

**Unseal.** `quoin-signer serve` first sets `PR_SET_DUMPABLE` to 0
(`PT_DENY_ATTACH` on macOS). Then it unseals each sealed key on its TPM
connection, over a salted session that encrypts the response, and flushes
the object. The seed goes into an anonymous mapping of its own
(`internal/secmem`): `mlock`, `MADV_DONTDUMP`, zeroed on close. The Go
copy of the TPM response is zeroed. A cleared TPM gives `TPM_RC_INTEGRITY`:
the key is skipped with one log line, and the other keys serve.

**Sign.** The key goes into `agentsrv.Key` as a `crypto.Signer`
(`tpmkey.Sealed`). For each signature it makes the
`CompositePrivateKey` from the seed and signs, inside
`runtime/secret.Do`. The release builds the signer with
`GOEXPERIMENT=runtimesecret`, so Go erases the stack, the registers and
the heap of each signature. The rest of the agent (questions, journal,
SSHSIG, policy-sign, remote sudo) uses `ssh.NewSignerFromSigner` and has
no change.

**Tests.** On swtpm: seal, unseal, sign, verify; the seed is not in the
file; a cleared TPM; a blob from another TPM; no object left loaded; a
sealed key next to a P-384 key. The agent asks about a composite key by
the same rules as an ECDSA key. `mise run test` runs the signer's
packages again with `GOEXPERIMENT=runtimesecret`.

## Security change

An ECDSA key never leaves the TPM. A thief with code execution as
`quoin-signer` can sign only while on that host. The sealed seed is in
the signer's memory in clear. Root, or code that runs inside the signer
process, can copy it and sign from anywhere, for ever, until the key is
removed. Another process of `quoin-signer` cannot read it: the signer is
not dumpable. At rest, the blob is useless off its chip. `LimitCORE=0`,
`MemoryDenyWriteExecute` and the unit sandbox stay.

Go copies of the key are not all erased. Without `runtimesecret`, the
composite key made for each signature stays on the heap until the
garbage collector reuses the memory. The TPM transport's own buffers
hold the encrypted response only.

A PCR policy on the sealed object would stop an unseal after a boot
change. It would also break the key at each firmware or kernel update.
The key does not use one.

## Confirmed

- OpenSSH 10.6p2 (nixpkgs) makes `ssh-mldsa44-ed25519` keys. An
  `ssh-keygen -Y sign` signature verifies in Go (x/crypto). A Go SSHSIG
  verifies with `ssh-keygen -Y verify`.
- The darwin Zig builds with Zig 0.16 on the Mac (macOS 15.7, Apple
  silicon), `proc_pidpath` without `libproc.h` included, and its tests
  pass there.
- GitHub refuses ML-DSA keys for authentication and for commit
  signatures (2026-12-05).

## Not confirmed

- Which `sshd` releases accept `ssh-mldsa44-ed25519` user keys for login.
  A server that does not, refuses the key; ssh then tries the next key.
- The Mac's gate and plugin in a real sudo: that needs a switch of the
  Mac, which needs the user's sudo.
