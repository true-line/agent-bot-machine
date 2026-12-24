package purge

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const dump = `keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="agent-bot.keyd"
    "acct"<blob>="presence-key"
    "svce"<blob>="agent-bot.keyd"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="github-app/x"
    "svce"<blob>="agent-bot.keyd.app"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="other"
    "svce"<blob>="agent-bot.keydish"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "inet"
attributes:
    "acct"<blob>="web"
    "svce"<blob>="agent-bot.keyd"
`

func TestCrashReportsMatchOnlyMachinePrograms(t *testing.T) {
	for path, want := range map[string]bool{
		"/Users/a/Library/Logs/DiagnosticReports/agent-bot-keyd-2026-12-23-193415.ips":               true,
		"/Users/a/Library/Logs/DiagnosticReports/managed-machine-2026-12-23-193415.ips":              true,
		"/Users/a/Library/Application Support/CrashReporter/agent-bot-keyd_6E3C84AB-C412-580A.plist": true,
		"/Users/a/Library/Logs/DiagnosticReports/node-2026-12-23-193415.ips":                         false,
		"/Users/a/Library/Application Support/CrashReporter/node_6E3C84AB-C412-580A.plist":           false,
	} {
		got := false
		for _, pattern := range crashReports("/Users/a") {
			ok, err := filepath.Match(pattern, filepath.FromSlash(path))
			if err != nil {
				t.Fatalf("%s: %v", pattern, err)
			}
			got = got || ok
		}
		if got != want {
			t.Errorf("%s: matched %v, want %v", path, got, want)
		}
	}
}

func TestKeydItemsSelectsOnlyKeydGenericPasswords(t *testing.T) {
	want := []keychainItem{{"agent-bot.keyd", "presence-key"}, {"agent-bot.keyd.app", "github-app/x"}}
	if got := keydItems(keychainItems(dump)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestWarningNamesEverySecret(t *testing.T) {
	w := Inventory{Secrets: []string{"token (file)"}, KeydKeys: []string{"agent-bot.keyd presence-key"}, Kept: []string{"/k"}}.Warning()
	for _, want := range []string{"token (file)", "cannot be recovered", "presence-key", "  /k\n", "stay installed"} {
		if !strings.Contains(w, want) {
			t.Fatalf("warning lacks %q:\n%s", want, w)
		}
	}
	if w := (Inventory{}).Warning(); !strings.Contains(w, "no stored secrets") {
		t.Fatal(w)
	}
}

func TestPersonUIDsLeavesServiceAccountsOut(t *testing.T) {
	list := "_agent-bot-hq            300\nnobody                   -2\nroot                     0\na                        501\nbrewadmin                502\n"
	if got := personUIDs(list); !reflect.DeepEqual(got, []string{"501", "502"}) {
		t.Fatalf("got %v", got)
	}
}

func TestHomebrewTracesMatchOnlyOurFiles(t *testing.T) {
	cache := "/Users/a/Library/Caches/Homebrew"
	for path, want := range map[string]bool{
		cache + "/managed-machine--0.13.0.tar.gz":                true,
		cache + "/downloads/0a1b--managed-machine-0.13.0.tar.gz": true,
		cache + "/downloads/0a1b--agent-bot-hq_0.1.0.tar.gz":     true,
		"/p/var/homebrew/locks/agent-bot-hq.formula.lock":        true,
		cache + "/downloads/0a1b--managed-machinery.tar.gz":      false,
		cache + "/hello--2.12.tar.gz":                            false,
	} {
		got := false
		for _, pattern := range homebrewTraces("/Users/a", "/p") {
			ok, err := filepath.Match(pattern, filepath.FromSlash(path))
			if err != nil {
				t.Fatalf("%s: %v", pattern, err)
			}
			got = got || ok
		}
		if got != want {
			t.Errorf("%s: matched %v, want %v", path, got, want)
		}
	}
}
