package daemon

import (
	"os"
	"slices"
	"testing"

	"github.com/qwts/managed-machine/internal/cli"
)

func TestBlockCommand(t *testing.T) {
	root := t.TempDir()
	admin := Caller{Username: "admin", UID: 501, Home: root, RegisteredHome: root, PrefixOwner: "admin", DarwinAdmin: true}
	caller := admin
	deps := Deps{GOOS: "darwin", Root: func() (string, error) { return root, nil }, Caller: func() (Caller, error) { return caller, nil }}
	do := func(args ...string) bool { return run(deps, cli.Context{}, args).Diagnostic == nil }
	want := func(names ...string) {
		t.Helper()
		if got, err := readBlocked(root); err != nil || !slices.Equal(got, names) {
			t.Fatalf("%v %v, want %v", got, err, names)
		}
	}
	want()
	if !do("blocked") || !do("block", "slack") || !do("block", "discord") || !do("block", "discord") {
		t.Fatal("the admin was refused")
	}
	want("discord", "slack")
	for _, bad := range [][]string{{"block"}, {"block", "some/tap/x"}, {"block", "--json"}, {"block", "a", "b"}, {"unblock", "zoom"}, {"blocked", "x"}} {
		if do(bad...) {
			t.Errorf("%v was accepted", bad)
		}
	}
	if !do("unblock", "slack") {
		t.Fatal("unblock was refused")
	}
	for _, c := range []Caller{
		{Username: "user", UID: 502, Home: root, RegisteredHome: root, PrefixOwner: "admin"},
		{Username: "_agent-bot-hq", UID: 300, Home: root, RegisteredHome: root, PrefixOwner: "admin"},
		{Username: "admin", UID: 501, Home: root, RegisteredHome: root, PrefixOwner: "admin", DarwinAdmin: true, Env: map[string]string{"CLAUDECODE": "1"}},
	} {
		caller = c
		if do("unblock", "discord") {
			t.Errorf("%s changed the list", c.Username)
		}
	}
	want("discord")
	if err := os.WriteFile(blockedPath(root), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBlocked(root); err == nil {
		t.Fatal("a damaged list blocks nothing")
	}
}
