package grant

import "golang.org/x/sys/unix"

// nowClock is CLOCK_MONOTONIC, which on macOS counts a sleep.
const nowClock = unix.CLOCK_MONOTONIC
