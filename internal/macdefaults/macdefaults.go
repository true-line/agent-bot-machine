// Package macdefaults runs /usr/bin/defaults for the daemon's defaults
// verb. It lives outside internal/daemon so the daemon package keeps its
// short, audited list of process boundaries; the daemon validates every
// argument before calling Run.
package macdefaults

import (
	"context"
	"os/exec"
)

// Run runs /usr/bin/defaults with args and returns its standard output.
func Run(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/defaults", args...).Output()
	return string(out), err
}
