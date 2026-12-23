package daemon

import (
	"fmt"
	"path"
	"strings"
)

// SystemDaemonPath is Machine's macOS LaunchDaemon. It lives in the system
// launchd domain: root owns the plist, it starts at boot without a login,
// and survives logout. launchd runs the job as the Homebrew prefix owner
// (UserName), because Homebrew refuses root and Machine never runs as root.
// keyd stays a per-user LaunchAgent: it needs the owner's login session for
// the Secure Enclave and its keychain items.
const SystemDaemonPath = "/Library/LaunchDaemons/" + darwinServiceLabel + ".plist"

// SystemDaemonLabel is the launchd label of both the system daemon and the
// per-user agent it replaces; only one of them is loaded at a time.
const SystemDaemonLabel = darwinServiceLabel

func systemDaemonPlist(executable, user, home string) (string, error) {
	switch {
	case !path.IsAbs(executable) || path.Clean(executable) != executable:
		return "", fmt.Errorf("daemon executable %q must be a clean absolute path", executable)
	case user == "" || user == "root" || strings.ContainsAny(user, "<>&\n"):
		return "", fmt.Errorf("daemon user %q is not a usable prefix owner", user)
	case !path.IsAbs(home) || path.Clean(home) != home:
		return "", fmt.Errorf("home %q must be a clean absolute path", home)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>daemon</string>
		<string>run</string>
	</array>
	<key>UserName</key>
	<string>%s</string>
	<key>GroupName</key>
	<string>staff</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>HOME</key>
		<string>%s</string>
		<key>PATH</key>
		<string>/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>PathState</key>
		<dict>
			<key>%s</key>
			<true/>
		</dict>
	</dict>
</dict>
</plist>
`, darwinServiceLabel, xmlEscape(executable), xmlEscape(user), xmlEscape(home), xmlEscape(executable)), nil
}

// stableHomebrewExecutable maps a versioned keg path such as
// /opt/homebrew/Cellar/managed-machine/0.12.7/bin/managed-machine to the
// opt link /opt/homebrew/opt/managed-machine/bin/managed-machine, so the
// LaunchDaemon keeps working across brew upgrades. Other paths are kept.
func stableHomebrewExecutable(prefix, executable string) string {
	cellar := path.Join(prefix, "Cellar") + "/"
	rest, ok := strings.CutPrefix(executable, cellar)
	if !ok {
		return executable
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return executable
	}
	return path.Join(prefix, "opt", parts[0], parts[2])
}
