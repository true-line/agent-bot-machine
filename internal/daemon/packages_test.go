package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/provider"
	"github.com/qwts/managed-machine/internal/provider/brew"
)

type fakePackages struct {
	calls []string
	err   error
}

func (f *fakePackages) Version(context.Context) (string, error) { return "4.4.1", nil }
func (f *fakePackages) Installed(context.Context) ([]brew.Package, error) {
	f.calls = append(f.calls, "installed")
	return []brew.Package{{Name: "jq", Kind: "formula", Version: "1.7", Latest: "1.8", Outdated: true, Upgradable: true}}, nil
}
func (f *fakePackages) Refresh(context.Context) error {
	f.calls = append(f.calls, "refresh")
	return f.err
}

func askPackages(req Request, f *fakePackages) Response {
	req.Verb = packagesVerb
	return handlePackages(context.Background(), req, func() (packageSource, error) { return f, nil })
}

func TestPackagesListsAndRefreshes(t *testing.T) {
	f := &fakePackages{}
	res := askPackages(Request{Option: "list"}, f)
	var body PackagesBody
	if err := json.Unmarshal(res.Body, &body); err != nil || !res.OK || body.Homebrew != "4.4.1" || len(body.Packages) != 1 || body.Packages[0].Name != "jq" {
		t.Fatalf("list: %#v %#v", res, body)
	}
	if res = askPackages(Request{Option: "refresh"}, f); !res.OK || strings.Join(f.calls, ",") != "installed,refresh,installed" {
		t.Fatalf("refresh: %#v %q", res, f.calls)
	}
	f.err = errors.New("brew update exited 1:\n Error: no network")
	if res = askPackages(Request{Option: "refresh"}, f); res.OK || res.Message != "brew update exited 1: Error: no network" {
		t.Fatalf("failed refresh: %#v", res)
	}
}

func TestPackagesRefusesOtherRequests(t *testing.T) {
	for _, req := range []Request{{}, {Option: "upgrade"}, {Option: "list", Name: "jq"}, {Option: "list", Target: "global"}, {Option: "list", PlanID: "p"}} {
		f := &fakePackages{}
		if res := askPackages(req, f); res.OK || res.Diagnostic != diag.DaemonUndeclared || len(f.calls) != 0 {
			t.Fatalf("%#v: %#v %q", req, res, f.calls)
		}
	}
	res := handlePackages(context.Background(), Request{Option: "list"}, func() (packageSource, error) { return nil, provider.ErrMissing })
	if res.OK || res.Diagnostic != diag.DaemonProviderMissing {
		t.Fatalf("no Homebrew: %#v", res)
	}
	if !knownVerb(packagesVerb) || terminalVerb(packagesVerb) {
		t.Fatal("packages is for the paired HQ only")
	}
}

func TestApplyRefusalSaysWhy(t *testing.T) {
	var why failure
	h := Hooks{Reason: why.take, Apply: func(_, _, _, _, _, _, _ string) string {
		_ = why.set(errors.New("brew install exited 1: Error: no such formula"))
		return diag.DaemonPlanFailed
	}}
	if res := h.reply(Request{Verb: "apply"}); res.OK || res.Message != "saved plan was not applied: brew install exited 1: Error: no such formula" {
		t.Fatalf("%#v", res)
	}
	if why.take() != "" {
		t.Fatal("the reason was kept for the next apply")
	}
}

func TestRecipeOptionsPassUpgradeToBrewOnly(t *testing.T) {
	opts, err := recipeOptions(Item{Name: "jq", Provider: "brew", Formula: "jq"}, "upgrade")
	if err != nil || opts["action"] != "upgrade" || opts["formula"] != "jq" {
		t.Fatalf("%v %v", opts, err)
	}
	opts, err = recipeOptions(Item{Name: "jq", Provider: "brew", Formula: "jq"}, "")
	if err != nil || len(opts) != 1 {
		t.Fatalf("%v %v", opts, err)
	}
}
