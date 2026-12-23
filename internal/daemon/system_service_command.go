package daemon

import (
	"github.com/qwts/managed-machine/internal/cli"
	"github.com/qwts/managed-machine/internal/command"
	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/output"
)

const systemDaemonUsage = `sudo managed-machine system-daemon install
sudo managed-machine system-daemon uninstall
managed-machine system-daemon status

install moves Machine from the per-user LaunchAgent to a LaunchDaemon in the
system launchd domain (` + SystemDaemonPath + `), so it starts at boot
without a login and cannot be unloaded or rewritten from the user account.
launchd runs it as the Homebrew prefix owner, never as root, because Homebrew
refuses root. Run it with sudo from the prefix owner's account after
'managed-machine daemon install' has set up state and keyd. keyd stays a
per-user LaunchAgent.

The managed-machine command in the user account is the user-space shim: it
reaches the daemon over the same signed local socket as before.

uninstall unloads and removes the LaunchDaemon; run 'managed-machine daemon
install' afterwards to go back to the per-user LaunchAgent. macOS only.

purge is the root step of 'managed-machine uninstall --all', which runs it for
you: it removes the LaunchDaemon, HQ's service, code and account, and the
receipt store.`

// SystemCommand is `managed-machine system-daemon`.
func SystemCommand() cli.Command {
	return cli.Command{
		Name:    "system-daemon",
		Summary: "run Machine as a macOS LaunchDaemon in the system domain",
		Usage:   systemDaemonUsage,
		Run: func(ctx cli.Context, args []string) cli.Result {
			if len(args) != 1 {
				return cli.Result{Diagnostic: command.UsageErr("system-daemon takes one verb: install, uninstall or status")}
			}
			var err error
			state := ""
			switch args[0] {
			case "install":
				state, err = installSystemDaemon(ctx)
			case "uninstall":
				state, err = uninstallSystemDaemon()
			case "purge":
				state, err = purgeSystem()
			case "status":
				state, err = systemDaemonStatus()
			default:
				return cli.Result{Diagnostic: command.UsageErr("system-daemon verb must be install, uninstall, purge or status")}
			}
			if err != nil {
				d := diag.New(diag.DaemonServiceFailed, err.Error())
				return cli.Result{Diagnostic: &d}
			}
			rec := output.New().Set("service", "agent-machine").Set("scope", "system").
				Set("state", state).Set("path", SystemDaemonPath)
			return cli.Result{Records: []*output.Record{rec}}
		},
	}
}
