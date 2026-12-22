package purge

import (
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
