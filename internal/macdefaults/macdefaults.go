// Package macdefaults runs /usr/bin/defaults for the daemon's defaults
// verb and /usr/bin/killall for its relaunch verb. It lives outside
// internal/daemon so the daemon package keeps its short, audited list of
// process boundaries; the daemon validates every argument before calling.
package macdefaults

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// Run runs /usr/bin/defaults with args and returns its standard output. An
// error carries what defaults printed, which tells a missing default from a
// failed read.
func Run(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/defaults", args...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = fmt.Errorf("%w: %s", err, exit.Stderr)
	}
	return string(out), err
}

// Quit ends this account's processes named app and returns what killall
// printed. Run without root, killall reaches no other account's processes.
func Quit(ctx context.Context, app string) (string, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/killall", app).CombinedOutput()
	return string(out), err
}
