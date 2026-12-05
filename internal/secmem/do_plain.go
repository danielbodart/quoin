//go:build !goexperiment.runtimesecret

package secmem

// Do calls f. Without GOEXPERIMENT=runtimesecret it erases nothing.
func Do(f func()) { f() }

// Erases is whether Do erases what f used.
const Erases = false
