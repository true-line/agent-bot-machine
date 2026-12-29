package daemon

import (
	"strings"
	"testing"
)

func TestSystemDaemonPlistRunsAsPrefixOwner(t *testing.T) {
	body, err := systemDaemonPlist("/opt/homebrew/opt/managed-machine/bin/managed-machine", "admin", "/Users/admin", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<string>ai.true-line.agent-bot-machine</string>",
		"<key>AssociatedBundleIdentifiers</key>\n\t<string>ai.true-line.agent-bot-machine.app</string>",
		"<key>UserName</key>\n\t<string>admin</string>",
		"<string>/opt/homebrew/opt/managed-machine/bin/managed-machine</string>\n\t\t<string>daemon</string>\n\t\t<string>run</string>",
		"<key>HOME</key>\n\t\t<string>/Users/admin</string>",
		"<key>PathState</key>\n\t\t<dict>\n\t\t\t<key>/opt/homebrew/opt/managed-machine/bin/managed-machine</key>\n\t\t\t<true/>",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("plist lacks %q:\n%s", want, body)
		}
	}
	unnamed, err := systemDaemonPlist("/opt/homebrew/opt/managed-machine/bin/managed-machine", "admin", "/Users/admin", false)
	if err != nil || strings.Replace(body, associatedApp, "", 1) != unnamed {
		t.Fatalf("without the app the plist must only lose its key (%v):\n%s", err, unnamed)
	}
	if strings.Contains(body, "LimitLoadToSessionType") {
		t.Fatal("a LaunchDaemon must not be limited to login sessions")
	}
	for _, bad := range [][3]string{
		{"relative/mm", "admin", "/Users/admin"},
		{"/opt/mm", "root", "/var/root"},
		{"/opt/mm", "", "/Users/admin"},
		{"/opt/mm", "a<b", "/Users/admin"},
		{"/opt/mm", "admin", "Users/admin"},
	} {
		if _, err := systemDaemonPlist(bad[0], bad[1], bad[2], true); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestStableHomebrewExecutable(t *testing.T) {
	cases := map[string]string{
		"/opt/homebrew/Cellar/managed-machine/0.12.7/bin/managed-machine": "/opt/homebrew/opt/managed-machine/bin/managed-machine",
		"/opt/homebrew/bin/managed-machine":                               "/opt/homebrew/bin/managed-machine",
		"/Users/a/src/mm":                                                 "/Users/a/src/mm",
		"/opt/homebrew/Cellar/managed-machine":                            "/opt/homebrew/Cellar/managed-machine",
	}
	for in, want := range cases {
		if got := stableHomebrewExecutable("/opt/homebrew", in); got != want {
			t.Fatalf("%s: got %s want %s", in, got, want)
		}
	}
}
