package brew

import (
	"context"
	"encoding/json"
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
	app := ""
	for _, art := range c.Artifacts {
		if len(art) == 0 {
			return refuse("empty artifact stanza")
		}
		for kind, raw := range art {
			switch kind {
			case "app":
				var names []string
				if err := json.Unmarshal(raw, &names); err != nil || len(names) != 1 || app != "" || !validAppName(names[0]) {
					return refuse("it does not install exactly one app")
				}
				app = names[0]
			case "target":
				if err := checkAppTarget(art, raw, appDir); err != nil {
					return refuse("%v", err)
				}
			case "zap":
				// Runs only when a person asks brew to zap the app.
			case "uninstall":
				var steps []map[string]json.RawMessage
				if err := json.Unmarshal(raw, &steps); err != nil {
					return refuse("malformed uninstall stanza")
				}
				for _, step := range steps {
					for directive := range step {
						if !upgradeStanzas[directive] {
							return refuse("replacing the old version needs the uninstall step %q", directive)
						}
					}
				}
			default:
				return refuse("artifact %q requires administrator or non-app handling", kind)
			}
		}
	}
	if app == "" {
		return refuse("it does not install exactly one app")
	}
	return app, nil
}

// caskUpgradable is the part of the upgrade policy that needs only brew's
// own description. The signer is checked when the upgrade is planned.
func caskUpgradable(c *caskInfo) error {
	_, err := upgradeApp(c, "")
	return err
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
	app, err := upgradeApp(info, appdir)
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
