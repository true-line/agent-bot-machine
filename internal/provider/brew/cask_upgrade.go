package brew

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/qwts/managed-machine/internal/execute"
	"github.com/qwts/managed-machine/internal/plan"
	"github.com/qwts/managed-machine/internal/provider/codesign"
)

// CaskTap is the only tap casks are installed or upgraded from.
const CaskTap = "homebrew/cask"

// upgradeStanzas are the uninstall directives an upgrade may carry. Homebrew
// runs the uninstall stanza of the old version during an upgrade, and the
// other directives remove files or jobs, often with sudo.
var upgradeStanzas = map[string]bool{"quit": true, "signal": true, "on_upgrade": true}

// upgradeApp is the one app bundle an upgrade of this cask replaces. It
// refuses a cask whose upgrade does anything besides swapping that bundle
// for a download with a pinned digest.
func upgradeApp(c *caskInfo, appDir string) (string, error) {
	refuse := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("%w: refusing to upgrade cask %s: %s", ErrCaskRefused, c.Token, fmt.Sprintf(format, args...))
	}
	if !formulaName.MatchString(c.Token) {
		return refuse("it is not a plain cask token")
	}
	if c.Tap != CaskTap {
		return refuse("it comes from %q; only %s casks are upgraded", c.Tap, CaskTap)
	}
	if c.Pinned {
		return refuse("it is pinned in Homebrew")
	}
	if strings.TrimSpace(c.Version) == "" {
		return refuse("it has no version")
	}
	if !sha256Pattern.MatchString(strings.ToLower(strings.TrimSpace(c.SHA256))) {
		return refuse("its download has no pinned sha256")
	}
	if u, err := url.Parse(strings.TrimSpace(c.URL)); err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return refuse("its download is not an https URL")
	}
	for _, kind := range []string{"cask", "formula"} {
		if raw := c.DependsOn[kind]; len(raw) > 0 && string(raw) != "null" && string(raw) != "[]" {
			return refuse("it depends on another %s", kind)
		}
	}
	app, err := swappedApp(c.Artifacts, appDir)
	if err != nil {
		return refuse("%v", err)
	}
	return app, nil
}

// swappedApp is the one app in a cask's artifacts, when installing or
// removing them moves that app and does nothing else but quit it.
func swappedApp(artifacts []map[string]json.RawMessage, appDir string) (string, error) {
	app := ""
	for _, art := range artifacts {
		if len(art) == 0 {
			return "", errors.New("empty artifact stanza")
		}
		for kind, raw := range art {
			switch kind {
			case "app":
				var names []string
				if err := json.Unmarshal(raw, &names); err != nil || len(names) != 1 || app != "" || !validAppName(names[0]) {
					return "", errNotOneApp
				}
				app = names[0]
			case "target":
				if err := checkAppTarget(art, raw, appDir); err != nil {
					return "", err
				}
			case "zap":
				// Runs only when a person asks brew to zap the app.
			case "uninstall":
				var steps []map[string]json.RawMessage
				if err := json.Unmarshal(raw, &steps); err != nil {
					return "", errors.New("malformed uninstall stanza")
				}
				for _, step := range steps {
					for directive := range step {
						if !upgradeStanzas[directive] {
							return "", fmt.Errorf("replacing the old version needs the uninstall step %q", directive)
						}
					}
				}
			default:
				return "", fmt.Errorf("artifact %q requires administrator or non-app handling", kind)
			}
		}
	}
	if app == "" {
		return "", errNotOneApp
	}
	return app, nil
}

var errNotOneApp = errors.New("it does not install exactly one app")

// installedApp is the one app the installed version put in place. An upgrade
// starts by removing that version with the steps Homebrew saved when it was
// installed, so those steps get the same check as the new version's.
func (p *Provider) installedApp(token, appDir string) (string, error) {
	refuse := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("%w: refusing to upgrade cask %s: the installed version: %s", ErrCaskRefused, token, fmt.Sprintf(format, args...))
	}
	meta := filepath.Join(p.Prefix, "Caskroom", token, ".metadata")
	body, err := os.ReadFile(filepath.Join(meta, "INSTALL_RECEIPT.json"))
	if err != nil {
		return refuse("Homebrew has no receipt for it")
	}
	var receipt struct {
		FlightBlocks bool                         `json:"uninstall_flight_blocks"`
		Artifacts    []map[string]json.RawMessage `json:"uninstall_artifacts"`
	}
	if err := json.Unmarshal(body, &receipt); err != nil {
		return refuse("its Homebrew receipt is malformed")
	}
	if receipt.FlightBlocks {
		return refuse("removing it runs a script")
	}
	app, err := swappedApp(receipt.Artifacts, appDir)
	if err != nil {
		return refuse("%v", err)
	}
	// Homebrew also loads the saved cask file. A Ruby one is code.
	saved, err := filepath.Glob(filepath.Join(meta, "*", "*", "Casks", "*"))
	if err != nil || len(saved) == 0 {
		return refuse("Homebrew has no saved cask file for it")
	}
	for _, path := range saved {
		if filepath.Ext(path) != ".json" {
			return refuse("its saved cask file is not JSON")
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return refuse("its saved cask file can't be read")
		}
		var file struct {
			Artifacts []map[string]json.RawMessage `json:"artifacts"`
		}
		if err := json.Unmarshal(body, &file); err != nil {
			return refuse("its saved cask file is malformed")
		}
		if file.Artifacts == nil {
			continue // Homebrew takes the steps from the receipt.
		}
		if same, err := swappedApp(file.Artifacts, appDir); err != nil || same != app {
			return refuse("its saved cask file does more than swap %s", app)
		}
	}
	return app, nil
}

// caskUpgradable is the part of the upgrade policy that needs no signature
// check. The signer is checked when the upgrade is planned.
func (p *Provider) caskUpgradable(c *caskInfo, appDir string) (string, error) {
	app, err := upgradeApp(c, appDir)
	if err != nil {
		return "", err
	}
	old, err := p.installedApp(c.Token, appDir)
	if err != nil {
		return "", err
	}
	if old != app {
		return "", fmt.Errorf("%w: refusing to upgrade cask %s: it replaces %s with %s", ErrCaskRefused, c.Token, old, app)
	}
	return app, nil
}

// planCaskUpgrade plans one brew upgrade of an installed app. The recipe
// names no Team ID: the app has to stay with the Developer ID team that
// signed the installed copy.
func (p *Provider) planCaskUpgrade(ctx context.Context, r Request) (*Resolution, error) {
	token := r.Options["cask"]
	switch {
	case len(r.Options) != 2 || r.Options["action"] != ActionUpgrade:
		return nil, fmt.Errorf("%w: a cask upgrade names a cask and the action %s only", ErrUnsupported, ActionUpgrade)
	case !formulaName.MatchString(token):
		return nil, fmt.Errorf("%w: %q is not a cask token", ErrUnsupported, token)
	case r.Target != "global":
		return nil, fmt.Errorf("%w: target %s; casks are upgraded in the global Applications directory", ErrUnsupported, r.Target)
	}
	appdir, err := p.resolveAppDir(r.Target)
	if err != nil {
		return nil, err
	}
	ver, err := p.Version(ctx)
	if err != nil {
		return nil, err
	}
	if !p.writable() {
		return nil, fmt.Errorf("%w (%s); managed-machine never elevates or runs brew as another user", ErrPrivilege, p.Prefix)
	}
	if !p.appdirWritable(appdir) {
		return nil, fmt.Errorf("%w (appdir %s is absent or not writable by the current user); managed-machine never elevates", ErrPrivilege, appdir)
	}
	info, err := p.readCask(ctx, token)
	if err != nil {
		return nil, err
	}
	installed := info.installedVersion()
	if installed == "" {
		return nil, fmt.Errorf("%w: %s is not installed, so there is nothing to upgrade", ErrUnsupported, token)
	}
	res := &Resolution{Package: token, ProviderVersion: ver, Preconditions: []plan.Precondition{
		{Kind: "software", Subject: Name, Requirement: "present at " + p.Prefix, Observed: ver},
		{Kind: "privilege", Subject: "homebrew-prefix", Requirement: "writable by the current user", Observed: "writable"},
		{Kind: "privilege", Subject: "appdir", Requirement: "writable by the current user", Observed: "writable"},
	}}
	if !info.Outdated {
		res.Installed, res.Version = true, installed
		return res, nil
	}
	app, err := p.caskUpgradable(info, appdir)
	if err != nil {
		return nil, err
	}
	bundle := filepath.Join(appdir, app)
	if fi, err := os.Lstat(bundle); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s is not an app bundle at %s, so there is nothing to upgrade", ErrUnsupported, app, bundle)
	}
	team, err := codesign.SignerWithEnv(ctx, p.Run, p.env(), bundle)
	if err != nil {
		return nil, fmt.Errorf("%w: the installed app: %v", ErrSignatureRejected, err)
	}
	if !teamIDPattern.MatchString(team) {
		return nil, fmt.Errorf("%w: the installed app has the Team ID %q", ErrSignatureRejected, team)
	}
	p.plannedCask = &caskOptions{cask: token, appName: app, teamID: team, appDir: appdir}
	res.Version = info.Version
	res.Operations = []plan.Operation{{ID: "1", Operation: "software:" + r.Software, Target: r.Target, Action: ActionUpgrade, Provider: Name,
		Params: map[string]string{"cask": token, "version": info.Version, "appdir": appdir}}}
	return res, nil
}

// caskUpgradeStep needs the plan made by this provider, which holds the
// signer the upgraded app is checked against.
func (p *Provider) caskUpgradeStep(op plan.Operation) (execute.Step, error) {
	c := p.plannedCask
	if c == nil || c.cask != op.Params["cask"] || c.appDir != op.Params["appdir"] || op.Params["version"] == "" || len(op.Params) != 3 {
		return nil, fmt.Errorf("%w: operation %s", ErrUnsupported, op.ID)
	}
	return &caskStep{p: p, cask: c.cask, version: op.Params["version"], appdir: c.appDir, appName: c.appName, teamID: c.teamID, upgrade: true}, nil
}

func (s *caskStep) applyUpgrade(ctx context.Context) (execute.Evidence, error) {
	r, err := s.p.run(ctx, "upgrade", "--cask", s.cask)
	if err != nil {
		return nil, err
	}
	ev := execute.Evidence{"command": "brew upgrade --cask " + s.cask, "exit": r.Exit}
	if r.Exit != 0 {
		return ev, fmt.Errorf("brew upgrade exited %d: %s", r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	return ev, nil
}
