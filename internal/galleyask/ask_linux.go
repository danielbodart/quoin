package galleyask

import (
	"context"

	"github.com/danielbodart/galley/services"
)

// Window is the galley process that answered: its pid, start time and
// cgroup.
type Window = services.Window

// ErrNobody is services' own: no window to answer, whatever the reason.
var ErrNobody = services.ErrNobody

// client reaches the window; a test moves its sockets and cgroup.
var client services.Client

// Ask puts q to name's galley, through galley's services client, which
// finds the socket, checks the peer is the user's galley.service and
// carries the item and its answer. A galley that refuses the item is no one
// to ask, and the question is put once.
func Ask(ctx context.Context, name string, q Question) (Answer, error) {
	w, win, err := client.Ask(ctx, name, item(name, q))
	if err != nil {
		return Answer{}, err
	}
	return answer(q, w, Answer{Window: win}), nil
}
