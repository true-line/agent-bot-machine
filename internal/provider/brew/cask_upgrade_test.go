package brew

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwts/managed-machine/internal/provider"
	"github.com/qwts/managed-machine/internal/provider/codesign"
)

// caskMac is a prefix with one installed app. upgrade is what brew upgrade
// does to it.
type caskMac struct {
	info, version, team string
	apps                string
	badSig, notarized   bool
	upgrade             func(*caskMac) Result
	calls               []string
	// plist is what plutil finds in the app's Info.plist.
	plist map[string]string
}

func (m *caskMac) run(_ context.Context, path string, args, _ []string) (Result, error) {
	switch path {
	case plutilPath:
		if id, ok := m.plist[args[1]]; ok {
			return Result{Stdout: []byte(id + "\n")}, nil
		}
		return Result{Exit: 1}, nil
	case codesign.CodesignPath:
		if args[0] == "-dv" {
			return Result{Stderr: []byte("Authority=Developer ID Application: X (" + m.team + ")\nTeamIdentifier=" + m.team + "\n")}, nil
		}
		if m.badSig || args[1] == "--check-notarization" && !m.notarized {
			return Result{Exit: 1}, nil
		}
		return Result{}, nil
	case codesign.SpctlPath:
		if m.notarized {
			return Result{Stderr: []byte("accepted\nsource=Notarized Developer ID\norigin=X (" + m.team + ")\n")}, nil
		}
		return Result{Exit: 3}, nil
	}
	call := strings.Join(args, " ")
	m.calls = append(m.calls, call)
	switch call {
	case "--version":
		return Result{Stdout: []byte("Homebrew 5.0.0\n")}, nil
	case "info --json=v2 --cask demo":
		return Result{Stdout: []byte(`{"casks":[` + m.info + `]}`)}, nil
	case "info --json=v2 --installed":
		return Result{Stdout: []byte(`{"casks":[` + m.info + `]}`)}, nil
	case "fetch --cask demo":
		return Result{}, nil
	case "upgrade --cask demo":
		return m.upgrade(m), nil
	case "install --cask demo --appdir=" + m.apps:
		if err := os.Mkdir(filepath.Join(m.apps, "Demo.app"), 0o755); err != nil {
			return Result{}, err
		}
		m.version = "2.0"
		return Result{}, nil
	case "uninstall --cask demo":
		return Result{}, os.Remove(filepath.Join(m.apps, "Demo.app"))
	case "list --cask --versions demo":
		return Result{Stdout: []byte("demo " + m.version + "\n")}, nil
	}
	return Result{Exit: 1, Stderr: []byte("Error: unexpected " + call)}, nil
}

const demoCask = `{"token":"demo","tap":"homebrew/cask","url":"https://dl.example.invalid/d.zip","version":"2.0","installed":"1.0","outdated":true,` +
	`"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
	`"artifacts":[{"uninstall":[{"quit":"com.example.demo"}]},{"app":["Demo.app"],"target":"/Applications/Demo.app"},{"zap":[{"trash":"~/x"}]}]}`

const demoReceipt = `{"uninstall_flight_blocks":false,"uninstall_artifacts":[{"uninstall":[{"quit":"com.example.demo"}]},{"app":["Demo.app"]},{"zap":[{"trash":"~/x"}]}]}`

// saveCask writes what Homebrew keeps about the installed version.
func saveCask(t *testing.T, prefix, receipt, file string) {
	t.Helper()
	meta := filepath.Join(prefix, "Caskroom", "demo", ".metadata")
	casks := filepath.Join(meta, "1.0", "20260101000000.000", "Casks")
	if err := os.MkdirAll(casks, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{filepath.Join(meta, "INSTALL_RECEIPT.json"): receipt, filepath.Join(casks, "demo.json"): file} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func demoMac(t *testing.T) (*Provider, *caskMac) {
	t.Helper()
	prefix, apps := t.TempDir(), t.TempDir()
	for _, d := range []string{filepath.Join(prefix, "bin"), filepath.Join(apps, "Demo.app")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(prefix, "bin", "brew"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	saveCask(t, prefix, demoReceipt, demoCask)
	m := &caskMac{info: demoCask, apps: apps, version: "1.0", team: "AAAAAAAAAA", upgrade: func(m *caskMac) Result {
		m.version = "2.0"
		return Result{}
	}}
	yes := func(string) bool { return true }
	return &Provider{Prefix: prefix, AppDir: apps, Run: m.run, Writable: yes, Owned: yes}, m
}

func demoRequest() Request {
	return Request{Software: "demo", Target: "global", Options: map[string]string{"cask": "demo", "action": "upgrade"}}
}

func upgradeDemo(t *testing.T, p *Provider) error {
	t.Helper()
	res, err := p.Plan(context.Background(), demoRequest())
	if err != nil || len(res.Operations) != 1 {
		t.Fatalf("plan %#v %v", res, err)
	}
	step, err := p.Step(res.Operations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := step.Apply(context.Background()); err != nil {
		return err
	}
	_, err = step.Verify(context.Background())
	return err
}

func TestCaskUpgradeKeepsTheSigner(t *testing.T) {
	p, _ := demoMac(t)
	if err := upgradeDemo(t, p); err != nil {
		t.Fatal(err)
	}
	p, m := demoMac(t)
	m.upgrade = func(m *caskMac) Result {
		m.version, m.team = "2.0", "BBBBBBBBBB"
		return Result{}
	}
	if err := upgradeDemo(t, p); !errors.Is(err, provider.ErrSignatureRejected) {
		t.Fatalf("a new signer was accepted: %v", err)
	}
	p, m = demoMac(t)
	m.upgrade = func(*caskMac) Result { return Result{} }
	if err := upgradeDemo(t, p); err == nil {
		t.Fatal("an upgrade that left the old version was accepted")
	}
	p, m = demoMac(t)
	m.upgrade = func(*caskMac) Result {
		return Result{Exit: 1, Stderr: []byte("Warning: x\nError: demo: Operation not permitted\n")}
	}
	if err := upgradeDemo(t, p); err == nil || !strings.Contains(err.Error(), "Operation not permitted (Demo.app still works)") {
		t.Fatalf("brew's error was lost: %v", err)
	}
	p, m = demoMac(t)
	m.upgrade = func(m *caskMac) Result {
		m.badSig = true
		return Result{Exit: 1, Stderr: []byte("Error: no\n")}
	}
	if err := upgradeDemo(t, p); err == nil || !strings.Contains(err.Error(), "Demo.app is damaged or missing") {
		t.Fatalf("a damaged app was not reported: %v", err)
	}
}

func TestCaskUpgradeRefusals(t *testing.T) {
	swap := func(old, new string) func(*testing.T, *Provider, *caskMac) {
		return func(t *testing.T, _ *Provider, m *caskMac) {
			if !strings.Contains(m.info, old) {
				t.Fatalf("no %s", old)
			}
			m.info = strings.Replace(m.info, old, new, 1)
		}
	}
	for name, change := range map[string]func(*testing.T, *Provider, *caskMac){
		"other tap":          swap("homebrew/cask", "example/tap"),
		"no digest":          swap(strings.Repeat("a", 64), "no_check"),
		"plain http":         swap("https://", "http://"),
		"pinned":             swap(`"outdated":true`, `"outdated":true,"pinned":true`),
		"not installed":      swap(`"installed":"1.0"`, `"installed":null`),
		"pkg":                swap(`{"app":["Demo.app"],"target":"/Applications/Demo.app"}`, `{"pkg":["Demo.pkg"]}`),
		"two apps":           swap(`{"zap"`, `{"app":["Other.app"]},{"zap"`),
		"no app":             swap(`{"app":["Demo.app"],"target":"/Applications/Demo.app"},`, ``),
		"renamed app":        swap(`"/Applications/Demo.app"`, `"/Applications/Else.app"`),
		"uninstall script":   swap(`{"quit":"com.example.demo"}`, `{"quit":"com.example.demo"},{"script":{"executable":"u.sh","sudo":true}}`),
		"launchctl":          swap(`"quit":"com.example.demo"`, `"launchctl":"com.example.demo"`),
		"cask dependency":    swap(`"sha256"`, `"depends_on":{"cask":["other"]},"sha256"`),
		"formula dependency": swap(`"sha256"`, `"depends_on":{"macos":{},"formula":["jq"]},"sha256"`),
		"old version runs a script": func(t *testing.T, p *Provider, _ *caskMac) {
			saveCask(t, p.Prefix, strings.Replace(demoReceipt, `"quit":"com.example.demo"`, `"script":"u.sh"`, 1), demoCask)
		},
		"old version has flight blocks": func(t *testing.T, p *Provider, _ *caskMac) {
			saveCask(t, p.Prefix, strings.Replace(demoReceipt, "false", "true", 1), demoCask)
		},
		"old version is another app": func(t *testing.T, p *Provider, _ *caskMac) {
			saveCask(t, p.Prefix, strings.Replace(demoReceipt, "Demo.app", "Old.app", 1), `{}`)
		},
		"saved cask file disagrees": func(t *testing.T, p *Provider, _ *caskMac) {
			saveCask(t, p.Prefix, demoReceipt, strings.Replace(demoCask, `"quit"`, `"delete"`, 1))
		},
		"saved cask file is Ruby": func(t *testing.T, p *Provider, _ *caskMac) {
			dir := filepath.Join(p.Prefix, "Caskroom", "demo", ".metadata", "1.0", "20260101000000.000", "Casks")
			if err := os.Rename(filepath.Join(dir, "demo.json"), filepath.Join(dir, "demo.rb")); err != nil {
				t.Fatal(err)
			}
		},
		"no receipt": func(t *testing.T, p *Provider, _ *caskMac) {
			if err := os.Remove(filepath.Join(p.Prefix, "Caskroom", "demo", ".metadata", "INSTALL_RECEIPT.json")); err != nil {
				t.Fatal(err)
			}
		},
		"broken signature": func(_ *testing.T, _ *Provider, m *caskMac) { m.badSig = true },
		"unsigned":         func(_ *testing.T, _ *Provider, m *caskMac) { m.team = "not set" },
		"app is missing": func(t *testing.T, p *Provider, _ *caskMac) {
			if err := os.Remove(filepath.Join(p.AppDir, "Demo.app")); err != nil {
				t.Fatal(err)
			}
		},
		"app of another account": func(_ *testing.T, p *Provider, _ *caskMac) {
			p.Writable = func(path string) bool { return !strings.HasSuffix(path, "Demo.app") }
		},
		"link outside the prefix": swap(`{"zap"`, `{"binary":["demo"],"target":"/usr/local/bin/demo"},{"zap"`),
		"link climbs out":         swap(`{"zap"`, `{"binary":["demo",{"target":"$HOMEBREW_PREFIX/../x"}]},{"zap"`),
		"link into a home":        swap(`{"zap"`, `{"binary":["demo",{"target":"~/x"}]},{"zap"`),
		"runs the new tool":       swap(`{"zap"`, `{"generate_completions_from_executable":["demo"]},{"zap"`),
		"appdir not writable": func(_ *testing.T, p *Provider, _ *caskMac) {
			p.Writable = func(path string) bool { return path != p.AppDir }
		},
	} {
		p, m := demoMac(t)
		change(t, p, m)
		if res, err := p.Plan(context.Background(), demoRequest()); err == nil {
			t.Errorf("%s: planned %#v", name, res)
		}
	}
	p, m := demoMac(t)
	m.info = strings.Replace(m.info, `"outdated":true`, `"outdated":false`, 1)
	if res, err := p.Plan(context.Background(), demoRequest()); err != nil || !res.Installed || len(res.Operations) != 0 {
		t.Fatalf("a current app: %#v %v", res, err)
	}
	for _, opts := range []map[string]string{
		{"cask": "demo", "action": "reinstall"},
		{"cask": "demo", "action": "install", "team_id": "AAAAAAAAAA"},
		{"cask": "demo", "action": "upgrade", "team_id": "AAAAAAAAAA"},
		{"cask": "../demo", "action": "upgrade"},
	} {
		if _, err := p.Plan(context.Background(), Request{Software: "demo", Target: "global", Options: opts}); !errors.Is(err, provider.ErrUnsupported) {
			t.Errorf("%v: %v", opts, err)
		}
	}
}

const toolLinks = `{"binary":["demo-bin",{"target":"demo"}],"target":"$HOMEBREW_PREFIX/bin/demo"},{"bash_completion":["c.bash"],"target":"$HOMEBREW_PREFIX/etc/bash_completion.d/demo"}`

// A cask of command-line tools changes only the prefix, so it needs no app,
// no signer and nothing in /Applications.
func TestCaskUpgradeOfTools(t *testing.T) {
	tool := func(s string) string {
		s = strings.Replace(s, `{"uninstall":[{"quit":"com.example.demo"}]},`, ``, 1)
		s = strings.Replace(s, `{"app":["Demo.app"],"target":"/Applications/Demo.app"}`, toolLinks, 1)
		return strings.Replace(s, `{"app":["Demo.app"]}`, `{"binary":["demo-bin",{"target":"demo"}]}`, 1)
	}
	p, m := demoMac(t)
	m.info, m.team = tool(demoCask), "not set"
	saveCask(t, p.Prefix, tool(demoReceipt), tool(demoCask))
	if err := os.RemoveAll(p.AppDir); err != nil { // tools need no Applications folder
		t.Fatal(err)
	}
	if err := upgradeDemo(t, p); err != nil {
		t.Fatal(err)
	}
	m.version, m.upgrade = "1.0", func(*caskMac) Result { return Result{} }
	if err := upgradeDemo(t, p); err == nil {
		t.Fatal("an upgrade that left the old version was accepted")
	}
	// An app that also links a tool is still held to its signer.
	p, m = demoMac(t)
	m.info = strings.Replace(demoCask, `{"zap"`, toolLinks+`,{"zap"`, 1)
	if err := upgradeDemo(t, p); err != nil {
		t.Fatal(err)
	}
	m.team = "not set"
	if _, err := p.Plan(context.Background(), demoRequest()); !errors.Is(err, provider.ErrSignatureRejected) {
		t.Fatalf("an unsigned app with a tool: %v", err)
	}
}

func TestCaskUpgradeWaitsForAnOpenApp(t *testing.T) {
	ctx := context.Background()
	const other = "/Applications/Demo.app.old/Contents/MacOS/Demo"
	// looks is what each look at the processes finds.
	upgrade := func(t *testing.T, looks func(p *Provider, m *caskMac) []string) (*caskMac, error) {
		t.Helper()
		p, m := demoMac(t)
		found := looks(p, m)
		p.Processes = func() ([]string, error) {
			m.calls = append(m.calls, "look")
			if len(found) == 0 {
				return nil, errors.New("no list")
			}
			path := found[0]
			found = found[1:]
			return []string{"/sbin/launchd", path}, nil
		}
		req := demoRequest()
		req.Options["action"] = ActionUpgradeClosed
		res, err := p.Plan(ctx, req)
		if err != nil || len(res.Operations) != 1 {
			t.Fatalf("plan %#v %v", res, err)
		}
		step, err := p.Step(res.Operations[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = step.Apply(ctx)
		return m, err
	}
	open := func(m *caskMac) string { return m.apps + "/Demo.app/Contents/MacOS/Demo" }

	m, err := upgrade(t, func(*Provider, *caskMac) []string { return []string{other, other} })
	if calls := strings.Join(m.calls, ","); err != nil || !strings.HasSuffix(calls, "look,fetch --cask demo,look,upgrade --cask demo") {
		t.Fatalf("closed: %v %s", err, calls)
	}
	for name, looks := range map[string]func(*Provider, *caskMac) []string{
		"open":                   func(_ *Provider, m *caskMac) []string { return []string{open(m)} },
		"opened during download": func(_ *Provider, m *caskMac) []string { return []string{other, open(m)} },
		"tool running":           func(p *Provider, _ *caskMac) []string { return []string{p.Prefix + "/Caskroom/demo/1.0/demo"} },
		"translocated": func(*Provider, *caskMac) []string {
			return []string{"/private/var/folders/x/T/AppTranslocation/ID/d/Demo.app/Contents/MacOS/Demo"}
		},
	} {
		m, err := upgrade(t, looks)
		if !errors.Is(err, errAppOpen) || strings.Contains(strings.Join(m.calls, ","), "upgrade --cask") {
			t.Errorf("%s: %v %v", name, err, m.calls)
		}
	}
	if m, err := upgrade(t, func(*Provider, *caskMac) []string { return nil }); err == nil || m.version != "1.0" {
		t.Errorf("no process list: %v", err)
	}
}

func TestInstalledNamesSparkleApps(t *testing.T) {
	const id = "com.example.demo"
	for name, tc := range map[string]struct {
		change func(*testing.T, *Provider, *caskMac)
		want   string
	}{
		"sparkle":    {want: id},
		"up to date": {func(_ *testing.T, _ *Provider, m *caskMac) { m.info = strings.Replace(m.info, "true", "false", 1) }, id},
		"own domain": {func(_ *testing.T, _ *Provider, m *caskMac) { m.plist["SUDefaultsDomain"] = "group.demo" }, "group.demo"},
		"odd domain": {func(_ *testing.T, _ *Provider, m *caskMac) { m.plist["SUDefaultsDomain"] = "a/../b" }, ""},
		"no checksum": {func(_ *testing.T, _ *Provider, m *caskMac) {
			m.info = strings.Replace(m.info, strings.Repeat("a", 64), "no_check", 1)
		}, ""},
		"other owner":      {func(_ *testing.T, p *Provider, _ *caskMac) { p.Writable = func(string) bool { return false } }, ""},
		"no Info.plist id": {func(_ *testing.T, _ *Provider, m *caskMac) { m.plist = nil }, ""},
		"another updater": {func(t *testing.T, p *Provider, _ *caskMac) {
			if err := os.RemoveAll(filepath.Join(p.AppDir, "Demo.app", "Contents")); err != nil {
				t.Fatal(err)
			}
		}, ""},
	} {
		p, m := demoMac(t)
		m.plist = map[string]string{"CFBundleIdentifier": id}
		if err := os.MkdirAll(filepath.Join(p.AppDir, "Demo.app", "Contents", "Frameworks", "Sparkle.framework"), 0o755); err != nil {
			t.Fatal(err)
		}
		if tc.change != nil {
			tc.change(t, p, m)
		}
		got, err := p.Installed(context.Background())
		if err != nil || len(got) != 1 || got[0].SparkleID != tc.want {
			t.Errorf("%s: %#v %v", name, got, err)
		}
	}
}

func TestCaskFirstInstall(t *testing.T) {
	ctx := context.Background()
	req := demoRequest()
	req.Options["action"] = ActionInstall
	fresh := func(t *testing.T) (*Provider, *caskMac) {
		p, m := demoMac(t)
		m.info, m.version, m.notarized = strings.Replace(demoCask, `"installed":"1.0","outdated":true`, `"installed":null`, 1), "", true
		if err := os.Remove(filepath.Join(p.AppDir, "Demo.app")); err != nil {
			t.Fatal(err)
		}
		return p, m
	}
	install := func(t *testing.T, p *Provider) error {
		t.Helper()
		res, err := p.Plan(ctx, req)
		if err != nil || len(res.Operations) != 1 {
			t.Fatalf("plan %#v %v", res, err)
		}
		step, err := p.Step(res.Operations[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := step.Apply(ctx); err != nil {
			return err
		}
		_, err = step.Verify(ctx)
		return err
	}
	p, _ := fresh(t)
	if err := install(t, p); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*caskMac){
		"not notarized": func(m *caskMac) { m.notarized = false },
		"unsigned":      func(m *caskMac) { m.team = "not set" },
	} {
		p, m := fresh(t)
		change(m)
		if err := install(t, p); !errors.Is(err, provider.ErrSignatureRejected) || !strings.Contains(err.Error(), "was removed again") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(p.AppDir, "Demo.app")); !os.IsNotExist(err) {
			t.Errorf("%s: the app stayed: %v", name, err)
		}
	}
	p, m := fresh(t)
	m.info = strings.Replace(m.info, strings.Repeat("a", 64), "no_check", 1)
	if _, err := p.Plan(ctx, req); !errors.Is(err, provider.ErrCaskRefused) {
		t.Fatalf("no digest: %v", err)
	}
	p, _ = fresh(t)
	if err := os.Mkdir(filepath.Join(p.AppDir, "Demo.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Plan(ctx, req); !errors.Is(err, provider.ErrOccupied) {
		t.Fatalf("an app from elsewhere: %v", err)
	}
	p, _ = demoMac(t)
	if res, err := p.Plan(ctx, req); err != nil || !res.Installed || len(res.Operations) != 0 {
		t.Fatalf("already installed: %#v %v", res, err)
	}
}

func TestInstalledSaysWhyNot(t *testing.T) {
	for why, change := range map[string]func(*Provider, string) string{
		"":            func(_ *Provider, s string) string { return s },
		WhyPinned:     func(_ *Provider, s string) string { return strings.Replace(s, `{"token"`, `{"pinned":true,"token"`, 1) },
		WhyTap:        func(_ *Provider, s string) string { return strings.Replace(s, "homebrew/cask", "example/tap", 1) },
		WhyNoChecksum: func(_ *Provider, s string) string { return strings.Replace(s, strings.Repeat("a", 64), "no_check", 1) },
		WhyExtraSteps: func(_ *Provider, s string) string { return strings.Replace(s, `"quit"`, `"launchctl"`, 1) },
		WhyOwner: func(p *Provider, s string) string {
			p.Writable = func(path string) bool { return !strings.HasSuffix(path, "Demo.app") }
			return s
		},
	} {
		p, m := demoMac(t)
		info := change(p, demoCask)
		p.Run = func(ctx context.Context, path string, args, env []string) (Result, error) {
			if args[0] == "info" {
				return Result{Stdout: []byte(`{"casks":[` + info + `]}`)}, nil
			}
			return m.run(ctx, path, args, env)
		}
		got, err := p.Installed(context.Background())
		if err != nil || len(got) != 1 || got[0].Why != why || got[0].Upgradable != (why == "") {
			t.Errorf("%q: %#v %v", why, got, err)
		}
	}
}

func TestInstalledMarksUpgradableCasks(t *testing.T) {
	pkg := strings.Replace(strings.Replace(demoCask, `"demo"`, `"other"`, 1), `{"app":["Demo.app"],"target":"/Applications/Demo.app"}`, `{"pkg":["Demo.pkg"]}`, 1)
	p, _ := scriptedProvider(t, map[string]Result{"info --json=v2 --installed": {Stdout: []byte(`{"casks":[` + demoCask + `,` + pkg + `]}`)}})
	saveCask(t, p.Prefix, demoReceipt, `{}`)
	got, err := p.Installed(context.Background())
	if err != nil || len(got) != 2 || !got[0].Upgradable || got[1].Upgradable || !got[1].Outdated {
		t.Fatalf("%#v %v", got, err)
	}
}
