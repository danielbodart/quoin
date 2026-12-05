# A post-quantum key: plan

> Status: a design note. Nothing here is built.

## Goal

The signer holds one `ssh-mldsa44-ed25519` key per host, next to the
ECDSA key. The key is a software key. The TPM seals it at rest. Only the
signer process, as the `quoin-signer` user, unseals it.

## What x/crypto v0.60.0 gives

- `ssh.KeyAlgoMLDSA44Ed25519`, `ssh-mldsa44-ed25519`, from
  draft-sfluhrer-ssh-mldsa (composite signatures).
- `ssh.GenerateCompositeKey` and `ssh.NewCompositePrivateKey`. The raw
  private key is 64 bytes: the ML-DSA-44 seed, then the Ed25519 seed.
- `*ssh.CompositePrivateKey` is a `crypto.Signer`. `ssh.NewSignerFromKey`
  and `ssh.NewSignerFromSigner` take it. Public key and signature parse and
  verify.
- The agent package adds and serves composite keys.
- It works only with a Go 1.27 or later toolchain, and not in FIPS 140-3
  module v1.0.0 mode (build tag `go1.27 && !fips140v1.0`). Otherwise each
  call returns an error that wraps `errors.ErrUnsupported`. mise pins Go
  1.27.4, so the release build has it.

## Design

**Key file.** keygen makes 64 random bytes with `crypto/rand`. It seals
them with `TPM2_Create` as a keyed-hash data object under the same H-2
owner primary as the ECDSA keys: `fixedTPM`, `fixedParent`,
`userWithAuth`, empty auth, no `sign`, no `decrypt`. The TPM limit for
sealed data is 128 bytes on most chips, so 64 bytes fit. It writes the
blob as a TSS2 PRIVATE KEY file with the sealed-key OID
(`keyfile.OIDSealedKey`), `id_mldsa44_ed25519.tpm`, and the public key
line, `id_mldsa44_ed25519.pub`.

**Load.** The signer reads the `.tpm` file at start. It unseals the seed
with `TPM2_Unseal` on its long-lived TPM connection, makes the
`CompositePrivateKey`, and keeps it in memory. A cleared TPM gives
`TPM_RC_INTEGRITY`: the key is skipped with one log line, as an ECDSA key
fails today.

**Sign.** The key goes into `agentsrv.Key` as a `crypto.Signer`. The rest
of the agent (questions, journal, SSHSIG, policy-sign, remote sudo) uses
`ssh.NewSignerFromSigner` and needs no change.

## Changes in quoin

1. `internal/tpmkey`: a second key kind. `Key.Public` becomes a
   `crypto.PublicKey`. Add `Seal` and `Unseal`. The loader accepts the
   sealed-key OID for this one algorithm only.
2. `keygen -type mldsa44-ed25519`, and a module option for it.
3. go.mod: x/crypto v0.60.0. Make sure that the flake's Go is 1.27.
4. Tests on swtpm: seal, unseal, sign, verify; cleared TPM; a blob from
   another TPM.
5. Zig (Mac remote sudo): Zig 0.15 std has no ML-DSA. A Mac cannot list
   this key in `remoteKeys`. The Mac keeps the ECDSA key. The key line
   (about 1.8 KB) is also larger than the 1024-byte buffer in
   `sudo/sshkey.zig`.

## Security change

An ECDSA key never leaves the TPM. A thief with code execution as
`quoin-signer` can sign only while on that host. The sealed seed is in
the signer's memory in clear. The same thief can copy it and sign from
anywhere, for ever, until the key is removed. At rest, the blob is still
useless off its chip. `LimitCORE=0`, `MemoryDenyWriteExecute` and the
unit sandbox stay. Go cannot reliably erase key memory.

A PCR policy on the sealed object would stop an unseal after a boot
change. It would also break the key at each firmware or kernel update.
This plan does not use one.

## Not confirmed

- Which OpenSSH release accepts `ssh-mldsa44-ed25519` user keys. A server
  that does not, refuses the key; ssh then tries the ECDSA key.
- Whether GitHub accepts it for authentication or commit signatures.
- Whether git's `ssh-keygen -Y verify` (OpenSSH) verifies its SSHSIG.

Until these are confirmed, the key is an addition. The ECDSA key stays.
