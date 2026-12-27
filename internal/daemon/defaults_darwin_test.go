package daemon

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/qwts/managed-machine/internal/macdefaults"
)

// The real defaults command, whose words for an unset key are not the same
// on every macOS.
func TestDefaultsReadsUnsetKeysOnThisMac(t *testing.T) {
	for _, domain := range []string{"NSGlobalDomain", "com.apple.finder", "ai.true-line.agent-bot.unset"} {
		_, err := macdefaults.Run(context.Background(), "read-type", domain, "agent-bot-ci-unset")
		t.Logf("%s: %v", domain, err)
		res := handleDefaults(Request{Verb: defaultsVerb, Name: domain, Option: "agent-bot-ci-unset"}, macdefaults.Run)
		var got DefaultsValue
		if err := json.Unmarshal(res.Body, &got); err != nil || !res.OK || got.Exists {
			t.Errorf("%s: %#v %s", domain, res, res.Body)
		}
	}
}
