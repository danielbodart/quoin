package sudogate

import "net"

// watchHangUp never calls hungUp on macOS: galley's watch is Linux's. The
// Mac's gate is RemoteOnly, so nothing in it waits on a person or on the
// courier. It waits only on the plugin's next request, and the read of that
// request ends when the sudo hangs up.
func watchHangUp(c *net.UnixConn, hungUp func()) (stop func(), err error) {
	return func() {}, nil
}
