package sudogate

import "github.com/danielbodart/galley/services"

// watchHangUp calls hungUp once the sudo hangs up, until stop is called:
// galley's services watch.
var watchHangUp = services.WatchHangUp
