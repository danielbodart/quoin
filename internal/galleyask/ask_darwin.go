package galleyask

import (
	"context"
	"errors"
)

// Window is the galley process that answered, as galley's services has
// it on Linux. macOS has no galley, so no Answer has one.
type Window struct {
	Pid    int
	Start  uint64
	Cgroup string
}

// ErrNobody is the answer to every question on macOS: no galley runs there.
var ErrNobody = errors.New("no one to ask")

// Ask is ErrNobody on macOS: no galley runs there, and its gate takes
// remote sudo alone, asked through the forwarded agent.
func Ask(ctx context.Context, name string, q Question) (Answer, error) {
	return Answer{}, ErrNobody
}
