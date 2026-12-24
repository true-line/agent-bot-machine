package brew

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlockedPackagesAreNotInstalled(t *testing.T) {
	ctx := context.Background()
	prefix := t.TempDir()
	for _, d := range []string{"bin", "Cellar/have"} {
		if err := os.MkdirAll(filepath.Join(prefix, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(prefix, "bin", "brew"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	const tool = `{"name":"tool","tap":"homebrew/core","aliases":["tool@2"],"oldnames":["gadget"],"versions":{"stable":"2.0"},"installed":[],"outdated":true}`
	info := tool
	run := func(_ context.Context, _ string, args, _ []string) (Result, error) {
		out := ""
		switch strings.Join(args, " ") {
		case "--version":
			out = "Homebrew 5.0.0\n"
		case "info --json=v2 --formula tool":
			out = `{"formulae":[` + info + `]}`
		case "deps --formula tool":
			out = "have\nneeds\n"
		case "info --json=v2 --formula needs":
			out = `{"formulae":[{"name":"needs","aliases":["needs@1"],"oldnames":[]}]}`
		default:
			return Result{Exit: 1, Stderr: []byte("Error: unexpected " + strings.Join(args, " "))}, nil
		}
		return Result{Stdout: []byte(out)}, nil
	}
	yes := func(string) bool { return true }
	plan := func(action string, blocked ...string) error {
		opts := map[string]string{"formula": "tool"}
		if action != "" {
			opts["action"] = action
		}
		p := &Provider{Prefix: prefix, Run: run, Writable: yes, Owned: yes, Blocked: blocked}
		_, err := p.Plan(ctx, Request{Software: "tool", Target: "global", Options: opts})
		return err
	}
	for _, name := range []string{"tool", "tool@2", "gadget", "needs", "needs@1"} {
		if err := plan("", name); err == nil || refusalWhy(err) != WhyBlocked || !strings.Contains(err.Error(), "an admin of this Mac blocked "+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"other", "have"} { // have is installed already
		if err := plan("", name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	info = strings.Replace(tool, `"installed":[]`, `"installed":[{"version":"1.0"}]`, 1)
	if err := plan(ActionUpgrade, "tool"); err != nil {
		t.Errorf("an installed package is not updated: %v", err)
	}
	if err := plan(ActionUpgrade, "needs"); refusalWhy(err) != WhyBlocked {
		t.Errorf("an update brings in a blocked package: %v", err)
	}
}

func TestBlockedCasksAreNotInstalled(t *testing.T) {
	req := demoRequest()
	req.Options["action"] = ActionInstall
	for _, name := range []string{"demo", "old-demo"} {
		p, m := demoMac(t)
		m.info = strings.Replace(m.info, `"installed":"1.0"`, `"old_tokens":["old-demo"],"installed":null`, 1)
		p.Blocked = []string{name}
		if _, err := p.Plan(context.Background(), req); refusalWhy(err) != WhyBlocked {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, _ := demoMac(t)
	p.Blocked = []string{"demo"}
	if err := upgradeDemo(t, p); err != nil {
		t.Errorf("an installed app is not updated: %v", err)
	}
}
