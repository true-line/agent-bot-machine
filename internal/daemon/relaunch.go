package daemon

import (
	"context"
	"strings"
	"time"

	"github.com/qwts/managed-machine/internal/diag"
)

// relaunchVerb restarts the Dock or Finder of the account Machine runs as,
// so a change to one of their defaults shows. macOS starts both again by
// itself. name is the app; no other app and no other field is accepted.
const relaunchVerb = "relaunch"

func checkRelaunch(req Request) (string, string) {
	if req.Name != "Dock" && req.Name != "Finder" {
		return diag.DaemonUndeclared, "relaunch takes Dock or Finder"
	}
	if req.Option != "" || req.Target != "" || req.PlanID != "" || req.Soul != "" || req.Harness != "" || req.SessionID != "" {
		return diag.DaemonUndeclared, "relaunch takes an app name only"
	}
	return "", ""
}

// handleRelaunch quits the app. run returns killall's output. The state is
// "not-running" when the account has no such app open, as when nobody is
// logged in: the saved settings then apply at the next login.
func handleRelaunch(req Request, run func(ctx context.Context, app string) (string, error)) Response {
	if id, msg := checkRelaunch(req); id != "" {
		return refused(id, msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := run(ctx, req.Name)
	if err != nil {
		if strings.Contains(out, "No matching processes") {
			return Response{OK: true, State: "not-running"}
		}
		return refused(diag.DaemonPlanFailed, req.Name+" could not be restarted")
	}
	return Response{OK: true, State: "relaunched"}
}
