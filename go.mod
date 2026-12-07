module github.com/danielbodart/quoin

// The oldest Go that builds quoin whole. ML-DSA keys (x/crypto's
// ssh-mldsa44-ed25519) need 1.27 and crypto/mldsa, and not the FIPS 140-3
// module v1.0.0, so 1.27 is the floor (mise.toml, and go_1_27 in
// flake.nix). Written as 1.27.0 so that any patch release of the toolchain
// satisfies it.
go 1.27.0

require (
	github.com/danielbodart/galley v0.44.32
	github.com/foxboron/go-tpm-keyfiles v0.0.0-20260902202739-8c9c2d1005f4
	github.com/google/go-tpm v0.9.9-0.20260124013517-8f8f42cba0de
	golang.org/x/crypto v0.60.0
	golang.org/x/sys v0.50.0
	pgregory.net/rapid v1.3.0
)
