package brew

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwts/managed-machine/internal/provider"
)

const installedJSON = `{"formulae":[
 {"name":"jq","tap":"homebrew/core","desc":"JSON processor","versions":{"stable":"1.8.1"},"revision":1,"installed":[{"version":"1.7","installed_on_request":true}],"outdated":true,"pinned":false},
 {"name":"oniguruma","tap":"homebrew/core","desc":"Regex","versions":{"stable":"6.9.10"},"revision":0,"installed":[{"version":"6.9.10","installed_on_request":false}],"outdated":false,"pinned":false},
 {"name":"tool","tap":"example/tap","desc":"Tapped","versions":{"stable":"2"},"revision":0,"installed":[{"version":"1","installed_on_request":true}],"outdated":true,"pinned":false}
],"casks":[{"token":"firefox","tap":"homebrew/cask","desc":"Browser","version":"141.0","installed":"140.0","outdated":true}]}`

// scripted answers brew by its joined argv and records each call.
type scripted struct {
	prefix  string
	replies map[string]Result
	calls   []string
}

func (s *scripted) run(_ context.Context, path string, args, _ []string) (Result, error) {
	k := strings.Join(args, " ")
	if path != filepath.Join(s.prefix, "bin", "brew") {
		return Result{}, errors.New("not brew: " + path)
	}
	if k == "--version" {
		return Result{Stdout: []byte("Homebrew 4.4.1\n")}, nil
	}
	s.calls = append(s.calls, k)
	r, ok := s.replies[k]
	if !ok {
		return Result{}, errors.New("unexpected brew " + k)
	}
	return r, nil
}

func scriptedProvider(t *testing.T, replies map[string]Result) (*Provider, *scripted) {
	t.Helper()
	prefix := t.TempDir()
	if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "bin", "brew"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &scripted{prefix: prefix, replies: replies}
	return &Provider{Prefix: prefix, Run: s.run, Writable: func(string) bool { return true }}, s
}

func TestInstalledListsFormulaeAndCasks(t *testing.T) {
	p, _ := scriptedProvider(t, map[string]Result{"info --json=v2 --installed": {Stdout: []byte(installedJSON)}})
	got, err := p.Installed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Name: "jq", Kind: "formula", Desc: "JSON processor", Tap: "homebrew/core", Version: "1.7", Latest: "1.8.1_1", Outdated: true, Requested: true, Upgradable: true},
		{Name: "oniguruma", Kind: "formula", Desc: "Regex", Tap: "homebrew/core", Version: "6.9.10", Latest: "6.9.10"},
		{Name: "tool", Kind: "formula", Desc: "Tapped", Tap: "example/tap", Version: "1", Latest: "2", Outdated: true, Requested: true, Why: WhyTap},
		{Name: "firefox", Kind: "cask", Desc: "Browser", Tap: "homebrew/cask", Version: "140.0", Latest: "141.0", Outdated: true, Requested: true, Why: WhyNoChecksum},
	}
	if len(got) != len(want) {
		t.Fatalf("got %#v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %#v want %#v", i, got[i], want[i])
		}
	}
}

func TestRefreshReportsBrewsError(t *testing.T) {
	p, s := scriptedProvider(t, map[string]Result{"update --quiet": {Exit: 1, Stderr: []byte("Warning: slow\nError: no network\n")}})
	if err := p.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "Error: no network") {
		t.Fatalf("err %v", err)
	}
	p.Writable = func(string) bool { return false }
	if err := p.Refresh(context.Background()); !errors.Is(err, provider.ErrPrivilege) || len(s.calls) != 1 {
		t.Fatalf("err %v calls %q", err, s.calls)
	}
}

func upgradeInfo(tap, installed string, outdated, pinned bool) Result {
	flag := map[bool]string{true: "true", false: "false"}
	return Result{Stdout: []byte(`{"formulae":[{"name":"jq","tap":"` + tap + `","versions":{"stable":"1.8.1"},"installed":[` + installed + `],"outdated":` + flag[outdated] + `,"pinned":` + flag[pinned] + `}]}`)}
}

func TestUpgradePlansAndVerifies(t *testing.T) {
	const old = `{"version":"1.7"}`
	req := Request{Software: "jq", Target: "global", Options: map[string]string{"formula": "jq", "action": "upgrade"}}
	p, s := scriptedProvider(t, map[string]Result{
		"info --json=v2 --formula jq":  upgradeInfo("homebrew/core", old, true, false),
		"upgrade --formula jq":         {},
		"list --versions --formula jq": {Stdout: []byte("jq 1.7 1.8.1\n")},
	})
	res, err := p.Plan(context.Background(), req)
	if err != nil || len(res.Operations) != 1 || res.Operations[0].Action != "upgrade" {
		t.Fatalf("plan %#v %v", res, err)
	}
	step, err := p.Step(res.Operations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := step.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := step.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.calls[1] != "upgrade --formula jq" {
		t.Fatalf("calls %q", s.calls)
	}
	// brew exiting 0 without the new version is a failure.
	s.replies["list --versions --formula jq"] = Result{Stdout: []byte("jq 1.7\n")}
	if _, err := step.Verify(context.Background()); err == nil {
		t.Fatal("an upgrade that left the old version was accepted")
	}

	for name, c := range map[string]struct {
		info Result
		ops  int
		fail bool
	}{
		"current":       {upgradeInfo("homebrew/core", `{"version":"1.8.1"}`, false, false), 0, false},
		"not installed": {upgradeInfo("homebrew/core", "", false, false), 0, true},
		"pinned":        {upgradeInfo("homebrew/core", old, true, true), 0, true},
		"other tap":     {upgradeInfo("example/tap", old, true, false), 0, true},
	} {
		s.replies["info --json=v2 --formula jq"] = c.info
		res, err := p.Plan(context.Background(), req)
		if c.fail != (err != nil) || (err == nil && len(res.Operations) != c.ops) {
			t.Errorf("%s: %#v %v", name, res, err)
		}
	}
	req.Options["action"] = "reinstall"
	if _, err := p.Plan(context.Background(), req); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("unknown action: %v", err)
	}
}
