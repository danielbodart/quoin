package grant

import "golang.org/x/sys/unix"

// nowClock is CLOCK_BOOTTIME, which counts a suspend.
const nowClock = unix.CLOCK_BOOTTIME
