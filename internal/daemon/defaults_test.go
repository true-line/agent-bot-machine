package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/qwts/managed-machine/internal/diag"
)

type fakeDefaults struct {
	calls  []string
	values map[string]string
	types  map[string]string
}

func (f *fakeDefaults) run(_ context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	k := args[1] + " " + args[2]
	switch args[0] {
	case "write":
		f.values[k] = args[4]
		f.types[k] = map[string]string{"-bool": "boolean", "-int": "integer", "-float": "float", "-string": "string"}[args[3]]
		return "", nil
	case "read-type":
		if t, ok := f.types[k]; ok {
			return "Type is " + t + "\n", nil
		}
	case "read":
		if v, ok := f.values[k]; ok {
			if v == "true" {
				v = "1"
			}
			return v + "\n", nil
		}
	}
	return "", errors.New("does not exist")
}

func TestDefaultsReadsAndWrites(t *testing.T) {
	f := &fakeDefaults{values: map[string]string{}, types: map[string]string{}}
	res := handleDefaults(Request{Verb: defaultsVerb, Name: "com.apple.dock", Option: "autohide"}, f.run)
	var got DefaultsValue
	if err := json.Unmarshal(res.Body, &got); err != nil || !res.OK || res.State != "read" || got.Exists {
		t.Fatalf("missing read: %#v %#v", res, got)
	}
	res = handleDefaults(Request{Verb: defaultsVerb, Name: "com.apple.dock", Option: "autohide", Target: "bool:true"}, f.run)
	if err := json.Unmarshal(res.Body, &got); err != nil || !res.OK || res.State != "written" || !got.Exists || got.Type != "boolean" || got.Value != "1" {
		t.Fatalf("write: %#v %#v", res, got)
	}
	if f.calls[1] != "write com.apple.dock autohide -bool true" {
		t.Fatalf("calls: %q", f.calls)
	}
}

func TestDefaultsRefusesMalformedRequests(t *testing.T) {
	for _, req := range []Request{
		{Name: "dock", Option: "autohide"},
		{Name: "com.apple.dock; rm", Option: "autohide"},
		{Name: "com.apple.dock", Option: ""},
		{Name: "com.apple.dock", Option: "a\nb"},
		{Name: "com.apple.dock", Option: "autohide", Target: "bool:yes"},
		{Name: "com.apple.dock", Option: "autohide", Target: "data:00"},
		{Name: "com.apple.dock", Option: "autohide", Target: "string:a\nb"},
		{Name: "com.apple.dock", Option: "autohide", Target: "int:1.5"},
		{Name: "com.apple.dock", Option: "autohide", Target: "nocolon"},
		{Name: "com.apple.dock", Option: "autohide", PlanID: "plan-1"},
	} {
		req.Verb = defaultsVerb
		f := &fakeDefaults{values: map[string]string{}, types: map[string]string{}}
		res := handleDefaults(req, f.run)
		if res.OK || res.Diagnostic != diag.DaemonUndeclared || len(f.calls) != 0 {
			t.Fatalf("%#v: %#v %q", req, res, f.calls)
		}
	}
	for _, d := range []string{"NSGlobalDomain", "-g", "com.apple.finder", "ai.true-line.agent-bot"} {
		if id, msg := checkDefaults(Request{Name: d, Option: "Key"}); id != "" {
			t.Fatalf("%s: %s", d, msg)
		}
	}
}

func TestDefaultsIsAKnownVerb(t *testing.T) {
	if !knownVerb(defaultsVerb) {
		t.Fatal("defaults is not a known verb")
	}
}

func TestDefaultsReportsAnUnconfirmedWrite(t *testing.T) {
	f := &fakeDefaults{values: map[string]string{}, types: map[string]string{}}
	failRead := func(ctx context.Context, args ...string) (string, error) {
		if args[0] == "read" {
			return "", errors.New("read failed")
		}
		return f.run(ctx, args...)
	}
	res := handleDefaults(Request{Verb: defaultsVerb, Name: "com.apple.dock", Option: "autohide", Target: "bool:true"}, failRead)
	var got DefaultsValue
	if err := json.Unmarshal(res.Body, &got); err != nil || !res.OK || res.State != "unconfirmed" || got.Exists {
		t.Fatalf("unconfirmed write: %#v %#v", res, got)
	}
	res = handleDefaults(Request{Verb: defaultsVerb, Name: "com.apple.dock", Option: "autohide"}, failRead)
	if res.OK {
		t.Fatalf("a failed read of an existing key must be refused: %#v", res)
	}
}

func TestDefaultsNeverReportsAFailedReadAsUnset(t *testing.T) {
	res := handleDefaults(Request{Verb: defaultsVerb, Name: "com.apple.dock", Option: "autohide"}, func(context.Context, ...string) (string, error) {
		return "", context.DeadlineExceeded
	})
	if res.OK || res.Diagnostic != diag.DaemonPlanFailed {
		t.Fatalf("failed read: %#v", res)
	}
}

func TestDefaultsKnowsAnUnsetKeyWhateverMacOSCallsIt(t *testing.T) {
	for domain, unset := range map[string]bool{"com.example.readable": true, "com.example.unreadable": false} {
		res := handleDefaults(Request{Verb: defaultsVerb, Name: domain, Option: "autohide"}, func(_ context.Context, args ...string) (string, error) {
			if args[0] == "export" && args[1] == "com.example.readable" {
				return "<plist/>", nil
			}
			return "", errors.New("exit status 1: 2026-01-01 defaults[1:2]\nother words\n")
		})
		if res.OK != unset || unset && !strings.Contains(string(res.Body), `"exists":false`) || !unset && !strings.HasSuffix(res.Message, ": other words") {
			t.Fatalf("%s: %#v %s", domain, res, res.Body)
		}
	}
}

func TestDefaultsKeepsAnEmptyString(t *testing.T) {
	f := &fakeDefaults{values: map[string]string{}, types: map[string]string{}}
	res := handleDefaults(Request{Verb: defaultsVerb, Name: "com.example.app", Option: "title", Target: "string:"}, f.run)
	if res.State != "written" || !strings.Contains(string(res.Body), `"value":""`) {
		t.Fatalf("empty string: %#v %s", res, res.Body)
	}
}
