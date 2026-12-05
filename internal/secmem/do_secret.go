//go:build goexperiment.runtimesecret

package secmem

import "runtime/secret"

// Do calls f, and erases the registers and stack f used when it returns,
// and its heap allocations when the garbage collector frees them: Go's
// runtime/secret, on linux/amd64 and linux/arm64.
func Do(f func()) { secret.Do(f) }

// Erases is whether Do erases what f used.
const Erases = true
