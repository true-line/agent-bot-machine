package brew

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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

// Why Machine will not upgrade an outdated package, for the packages page.
// An empty Package.Why with Upgradable false says that no reason is known.
const (
	WhyPinned     = "pinned"      // pinned in Homebrew
	WhyTap        = "tap"         // from another tap
	WhyNoChecksum = "no_checksum" // the cask pins no digest for its download
	WhyExtraSteps = "extra_steps" // the upgrade does more than swap files
	WhyOwner      = "owner"       // the app belongs to another account
)

// caskRefusal is a refused upgrade and its reason.
type caskRefusal struct {
	why string
	err error
}

func (e *caskRefusal) Error() string { return e.err.Error() }
func (e *caskRefusal) Unwrap() error { return e.err }

func refuseCask(why, token, format string, args ...any) error {
	return &caskRefusal{why, fmt.Errorf("%w: refusing cask %s: %s", ErrCaskRefused, token, fmt.Sprintf(format, args...))}
}

// refusalWhy is the reason in err, or "" when it names none.
func refusalWhy(err error) string {
	var r *caskRefusal
	if errors.As(err, &r) {
		return r.why
	}
	return ""
}

// upgradeApp is the one app bundle an upgrade of this cask replaces, or ""
// for a cask that only links command-line tools into the prefix. It refuses a
// cask whose upgrade does anything besides swapping those files for a
// download with a pinned digest.
func (p *Provider) upgradeApp(c *caskInfo, appDir string) (string, error) {
	refuse := func(why, format string, args ...any) (string, error) {
		return "", refuseCask(why, c.Token, format, args...)
	}
	if !formulaName.MatchString(c.Token) {
		return refuse("", "it is not a plain cask token")
	}
	if c.Tap != CaskTap {
		return refuse(WhyTap, "it comes from %q; only %s casks are upgraded", c.Tap, CaskTap)
	}
	if c.Pinned {
		return refuse(WhyPinned, "it is pinned in Homebrew")
	}
	if strings.TrimSpace(c.Version) == "" {
		return refuse("", "it has no version")
	}
	if !sha256Pattern.MatchString(strings.ToLower(strings.TrimSpace(c.SHA256))) {
		return refuse(WhyNoChecksum, "its download has no pinned sha256")
	}
	if u, err := url.Parse(strings.TrimSpace(c.URL)); err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return refuse("", "its download is not an https URL")
	}
	if kind := c.dependsOn(); kind != "" {
		return refuse(WhyExtraSteps, "it depends on another %s", kind)
	}
	app, err := p.swappedApp(c.Artifacts, appDir)
	if err != nil {
		return refuse(WhyExtraSteps, "%v", err)
	}
	return app, nil
}

// dependsOn is the kind of package that installing the cask also brings in,
// or "" when there is none.
func (c *caskInfo) dependsOn() string {
	for _, kind := range []string{"cask", "formula"} {
		if raw := c.DependsOn[kind]; len(raw) > 0 && string(raw) != "null" && string(raw) != "[]" {
			return kind
		}
	}
	return ""
}

// linkKinds are the artifacts Homebrew installs as one symlink.
var linkKinds = map[string]bool{"binary": true, "manpage": true, "bash_completion": true, "zsh_completion": true, "fish_completion": true}

// swappedApp is the one app in a cask's artifacts, when installing or
// removing them moves that app, links files into the prefix and does nothing
// else but quit the app. It is "" when there are only links.
func (p *Provider) swappedApp(artifacts []map[string]json.RawMessage, appDir string) (string, error) {
	app, links := "", 0
	for _, art := range artifacts {
		if len(art) == 0 {
			return "", errors.New("empty artifact stanza")
		}
		linked := false
		for kind, raw := range art {
			if linkKinds[kind] {
				if err := p.checkLink(raw, art["target"]); err != nil {
					return "", fmt.Errorf("artifact %q: %v", kind, err)
				}
				linked = true
				links++
			}
		}
		for kind, raw := range art {
			if linkKinds[kind] || linked && kind == "target" {
				continue
			}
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
	if app == "" && links == 0 {
		return "", errNotOneApp
	}
	return app, nil
}

// checkLink accepts a link artifact whose symlink lands in the prefix. raw is
// ["source"] or ["source", {"target": "..."}]; target is the resolved path
// that Homebrew's API lists beside it. A bare name lands in the prefix.
func (p *Provider) checkLink(raw, target json.RawMessage) error {
	var parts []json.RawMessage
	var source string
	if err := json.Unmarshal(raw, &parts); err != nil || len(parts) == 0 || len(parts) > 2 || json.Unmarshal(parts[0], &source) != nil || source == "" {
		return errors.New("malformed link")
	}
	var targets []string
	if len(parts) == 2 {
		var opts map[string]string
		if err := json.Unmarshal(parts[1], &opts); err != nil || len(opts) != 1 || opts["target"] == "" {
			return errors.New("malformed link options")
		}
		targets = append(targets, opts["target"])
	}
	if len(target) > 0 {
		var t string
		if err := json.Unmarshal(target, &t); err != nil || t == "" {
			return errors.New("malformed link target")
		}
		targets = append(targets, t)
	}
	for _, t := range targets {
		if !strings.ContainsAny(t, "/$~") && t != "." && t != ".." {
			continue
		}
		rel, ok := strings.CutPrefix(t, "$HOMEBREW_PREFIX/")
		if !ok {
			rel, ok = strings.CutPrefix(t, strings.TrimSuffix(p.Prefix, "/")+"/")
		}
		if !ok || !filepath.IsLocal(rel) || strings.ContainsAny(rel, "$~") {
			return fmt.Errorf("the link %q is outside Homebrew's prefix", t)
		}
	}
	return nil
}

// foreignDir is the first directory of the app that this account cannot
// write, or "". Homebrew replaces such an app with sudo, which has no one to
// ask for a password here, so it could fail with the app half replaced.
func (p *Provider) foreignDir(bundle string) (string, error) {
	found := ""
	err := filepath.WalkDir(bundle, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			return nil
		}
		if err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
		if err != nil || !p.writablePath(path) {
			found = path
			return filepath.SkipAll
		}
		return nil
	})
	return found, err
}

var errNotOneApp = errors.New("it does not install exactly one app")

// installedApp is the one app the installed version put in place. An upgrade
// starts by removing that version with the steps Homebrew saved when it was
// installed, so those steps get the same check as the new version's.
func (p *Provider) installedApp(token, appDir string) (string, error) {
	refuse := func(format string, args ...any) (string, error) {
		return "", refuseCask(WhyExtraSteps, token, "the installed version: "+format, args...)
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
	app, err := p.swappedApp(receipt.Artifacts, appDir)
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
		if same, err := p.swappedApp(file.Artifacts, appDir); err != nil || same != app {
			return refuse("its saved cask file does something else")
		}
	}
	return app, nil
}

// caskUpgradable is the part of the upgrade policy that needs no signature
// check. The signer is checked when the upgrade is planned.
func (p *Provider) caskUpgradable(c *caskInfo, appDir string) (string, error) {
	app, err := p.upgradeApp(c, appDir)
	if err != nil {
		return "", err
	}
	old, err := p.installedApp(c.Token, appDir)
	if err != nil {
		return "", err
	}
	if old != app {
		return "", refuseCask(WhyExtraSteps, c.Token, "it replaces %q with %q", old, app)
	}
	if app != "" {
		dir, err := p.foreignDir(filepath.Join(appDir, app))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if dir != "" {
			return "", refuseCask(WhyOwner, c.Token, "%s belongs to another account, so replacing it needs a password", dir)
		}
	}
	return app, nil
}

// planCaskAction plans one brew upgrade of an installed cask, or the first
// install of a missing one. The recipe names no Team ID. An upgraded app has
// to stay with the Developer ID team that signed the installed copy, and a
// new app needs a signature that Apple has notarized.
func (p *Provider) planCaskAction(ctx context.Context, r Request) (*Resolution, error) {
	token, action := r.Options["cask"], r.Options["action"]
	unlessOpen := action == ActionUpgradeClosed
	if unlessOpen {
		action = ActionUpgrade
	}
	switch {
	case len(r.Options) != 2 || action != ActionUpgrade && action != ActionInstall:
		return nil, fmt.Errorf("%w: this recipe names a cask and the action %s, %s or %s only", ErrUnsupported, ActionUpgrade, ActionUpgradeClosed, ActionInstall)
	case !formulaName.MatchString(token):
		return nil, fmt.Errorf("%w: %q is not a cask token", ErrUnsupported, token)
	case r.Target != "global":
		return nil, fmt.Errorf("%w: target %s; casks are changed in the global Applications directory", ErrUnsupported, r.Target)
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
	info, err := p.readCask(ctx, token)
	if err != nil {
		return nil, err
	}
	installed := info.installedVersion()
	if installed == "" && action == ActionUpgrade {
		return nil, fmt.Errorf("%w: %s is not installed, so there is nothing to upgrade", ErrUnsupported, token)
	}
	res := &Resolution{Package: token, ProviderVersion: ver, Preconditions: []plan.Precondition{
		{Kind: "software", Subject: Name, Requirement: "present at " + p.Prefix, Observed: ver},
		{Kind: "privilege", Subject: "homebrew-prefix", Requirement: "writable by the current user", Observed: "writable"},
	}}
	if action == ActionInstall && installed == "" {
		return p.planNewCask(r, res, info, appdir)
	}
	if action == ActionInstall || !info.Outdated {
		res.Installed, res.Version = true, installed
		return res, nil
	}
	app, err := p.caskUpgradable(info, appdir)
	if err != nil {
		return nil, err
	}
	if err := p.needAppDir(res, app, appdir); err != nil {
		return nil, err
	}
	res.Version = info.Version
	res.Operations = []plan.Operation{{ID: "1", Operation: "software:" + r.Software, Target: r.Target, Action: ActionUpgrade, Provider: Name,
		Params: map[string]string{"cask": token, "version": info.Version, "appdir": appdir}}}
	if app == "" {
		p.plannedCask = &caskOptions{cask: token, appDir: appdir, unlessOpen: unlessOpen}
		return res, nil // tools have no signer to keep; the digest is pinned, as for a formula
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
	p.plannedCask = &caskOptions{cask: token, appName: app, teamID: team, appDir: appdir, unlessOpen: unlessOpen}
	return res, nil
}

// needAppDir adds the Applications precondition to the plan of a cask with an
// app. Command-line tools go into the prefix only.
func (p *Provider) needAppDir(res *Resolution, app, appdir string) error {
	if app == "" {
		return nil
	}
	if !p.appdirWritable(appdir) {
		return fmt.Errorf("%w (appdir %s is absent or not writable by the current user); managed-machine never elevates", ErrPrivilege, appdir)
	}
	res.Preconditions = append(res.Preconditions, plan.Precondition{Kind: "privilege", Subject: "appdir", Requirement: "writable by the current user", Observed: "writable"})
	return nil
}

// planNewCask plans the first install of a cask under the same limits as an
// upgrade. It never replaces an app that Homebrew did not install.
func (p *Provider) planNewCask(r Request, res *Resolution, info *caskInfo, appdir string) (*Resolution, error) {
	if err := p.refuseBlocked(info.names()...); err != nil {
		return nil, err
	}
	app, err := p.upgradeApp(info, appdir)
	if err != nil {
		return nil, err
	}
	if err := p.needAppDir(res, app, appdir); err != nil {
		return nil, err
	}
	if app != "" {
		if _, err := os.Lstat(filepath.Join(appdir, app)); err == nil {
			return nil, fmt.Errorf("%w: %s is already in %s, and Homebrew did not install it", ErrOccupied, app, appdir)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	p.plannedCask = &caskOptions{cask: info.Token, appName: app, appDir: appdir, fresh: true}
	res.Version = info.Version
	res.Operations = []plan.Operation{{ID: "1", Operation: "software:" + r.Software, Target: r.Target, Action: "create", Provider: Name,
		Params: map[string]string{"cask": info.Token, "version": info.Version, "appdir": appdir}}}
	return res, nil
}

// notarizedSigner is the team that signed a newly installed app, which must
// have a Developer ID signature that Apple notarized.
func (p *Provider) notarizedSigner(ctx context.Context, bundle string) (string, error) {
	team, err := codesign.SignerWithEnv(ctx, p.Run, p.env(), bundle)
	if err != nil {
		return "", err
	}
	return team, codesign.NotarizedWithEnv(ctx, p.Run, p.env(), bundle)
}

// undoInstall removes a newly installed app whose signature was refused.
func (s *caskStep) undoInstall(ctx context.Context, reason error) error {
	reason = fmt.Errorf("%w: %v", ErrSignatureRejected, reason)
	if r, err := s.p.run(ctx, "uninstall", "--cask", s.cask); err != nil || r.Exit != 0 {
		return fmt.Errorf("%w (%s is still installed; brew uninstall --cask %s removes it)", reason, s.appName, s.cask)
	}
	return fmt.Errorf("%w (%s was removed again)", reason, s.appName)
}

// caskUpgradeStep needs the plan made by this provider, which holds the
// signer the upgraded app is checked against.
func (p *Provider) caskUpgradeStep(op plan.Operation) (execute.Step, error) {
	c := p.plannedCask
	if c == nil || c.cask != op.Params["cask"] || c.appDir != op.Params["appdir"] || op.Params["version"] == "" || len(op.Params) != 3 {
		return nil, fmt.Errorf("%w: operation %s", ErrUnsupported, op.ID)
	}
	return &caskStep{p: p, cask: c.cask, version: op.Params["version"], appdir: c.appDir, appName: c.appName, teamID: c.teamID, upgrade: true, unlessOpen: c.unlessOpen}, nil
}

// errAppOpen refuses an upgrade nobody asked for just now.
var errAppOpen = errors.New("the app is open")

// refuseOpen returns errAppOpen while a process of any account runs from the
// app or from the cask's own folder. brew upgrade would quit the app.
func (s *caskStep) refuseOpen() error {
	list := s.p.Processes
	if list == nil {
		list = runningExecutables
	}
	paths, err := list()
	if err != nil {
		return fmt.Errorf("it is not known whether %s is open: %w", s.cask, err)
	}
	room := filepath.ToSlash(filepath.Join(s.p.Prefix, "Caskroom", s.cask)) + "/"
	for _, path := range paths {
		path = filepath.ToSlash(path)
		open := strings.HasPrefix(path, room)
		if s.appName != "" {
			// macOS runs a downloaded app from a random read-only folder at first.
			open = open || strings.HasPrefix(path, filepath.ToSlash(filepath.Join(s.appdir, s.appName))+"/") ||
				strings.Contains(path, "/AppTranslocation/") && strings.Contains(path, "/"+s.appName+"/")
		}
		if open {
			return fmt.Errorf("%w: %s", errAppOpen, s.cask)
		}
	}
	return nil
}

// fetchClosed downloads the update before the last look at whether the app is
// open, so that little time is left for someone to open it.
func (s *caskStep) fetchClosed(ctx context.Context) error {
	if err := s.refuseOpen(); err != nil {
		return err
	}
	r, err := s.p.run(ctx, "fetch", "--cask", s.cask)
	if err != nil {
		return err
	}
	if r.Exit != 0 {
		return fmt.Errorf("brew fetch exited %d: %s", r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	return s.refuseOpen()
}

func (s *caskStep) applyUpgrade(ctx context.Context) (execute.Evidence, error) {
	if s.unlessOpen {
		if err := s.fetchClosed(ctx); err != nil {
			return nil, err
		}
	}
	r, err := s.p.run(ctx, "upgrade", "--cask", s.cask)
	if err != nil {
		return nil, err
	}
	ev := execute.Evidence{"command": "brew upgrade --cask " + s.cask, "exit": r.Exit}
	if r.Exit != 0 {
		err := fmt.Errorf("brew upgrade exited %d: %s", r.Exit, errorLine(r.Stderr, r.Stdout))
		if s.appName == "" {
			return ev, err
		}
		// Homebrew puts the old app back when an upgrade fails. Say so only
		// when that worked.
		if codesign.VerifyWithEnv(ctx, s.p.Run, s.p.env(), filepath.Join(s.appdir, s.appName), s.teamID, false) != nil {
			return ev, fmt.Errorf("%w (%s is damaged or missing; brew reinstall --cask %s restores it)", err, s.appName, s.cask)
		}
		return ev, fmt.Errorf("%w (%s still works)", err, s.appName)
	}
	return ev, nil
}
