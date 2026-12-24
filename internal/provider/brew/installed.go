package brew

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// CoreTap is the only tap formulae are installed or upgraded from.
const CoreTap = "homebrew/core"

// Package is one installed formula or cask as Homebrew reports it.
type Package struct {
	Name string `json:"name"`
	// Kind is formula or cask.
	Kind string `json:"kind"`
	Desc string `json:"desc,omitempty"`
	Tap  string `json:"tap,omitempty"`
	// Version is the newest installed version; Latest is the version
	// Homebrew's local index offers.
	Version  string `json:"version"`
	Latest   string `json:"latest,omitempty"`
	Outdated bool   `json:"outdated"`
	Pinned   bool   `json:"pinned,omitempty"`
	// Requested is false for a formula installed only as a dependency.
	Requested bool `json:"requested"`
	// Upgradable reports that Machine itself can upgrade it now.
	Upgradable bool `json:"upgradable"`
}

const maxDesc = 160

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Installed lists every installed formula and cask. It changes nothing and
// does not update Homebrew's index; Refresh does that.
func (p *Provider) Installed(ctx context.Context) ([]Package, error) {
	if _, err := p.Version(ctx); err != nil {
		return nil, err
	}
	r, err := p.run(ctx, "info", "--json=v2", "--installed")
	if err != nil {
		return nil, err
	}
	if r.Exit != 0 {
		return nil, fmt.Errorf("brew info --installed exited %d: %s", r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	var doc struct {
		Formulae []struct {
			formulaInfo
			Desc      string `json:"desc"`
			Installed []struct {
				Version   string `json:"version"`
				OnRequest bool   `json:"installed_on_request"`
			} `json:"installed"`
		} `json:"formulae"`
		Casks []struct {
			caskInfo
			Desc string `json:"desc"`
		} `json:"casks"`
	}
	if err := json.Unmarshal(r.Stdout, &doc); err != nil {
		return nil, fmt.Errorf("brew info --installed: %v", err)
	}
	out := make([]Package, 0, len(doc.Formulae)+len(doc.Casks))
	for _, f := range doc.Formulae {
		if len(f.Installed) == 0 {
			continue
		}
		last := f.Installed[len(f.Installed)-1]
		out = append(out, Package{
			Name: f.Name, Kind: "formula", Desc: clip(f.Desc, maxDesc), Tap: f.Tap,
			Version: last.Version, Latest: f.stable(), Outdated: f.Outdated, Pinned: f.Pinned,
			Requested:  last.OnRequest,
			Upgradable: f.Outdated && !f.Pinned && f.Tap == CoreTap && formulaName.MatchString(f.Name),
		})
	}
	for _, c := range doc.Casks {
		upgradable := false
		if c.Outdated && c.installedVersion() != "" {
			_, err := p.caskUpgradable(&c.caskInfo, "/Applications")
			upgradable = err == nil
		}
		out = append(out, Package{
			Name: c.Token, Kind: "cask", Desc: clip(c.Desc, maxDesc), Tap: c.Tap,
			Version: c.installedVersion(), Latest: c.Version, Outdated: c.Outdated, Pinned: c.Pinned, Requested: true,
			Upgradable: upgradable,
		})
	}
	return out, nil
}

// Refresh updates Homebrew's own index, so Installed sees new versions. It
// upgrades no package.
func (p *Provider) Refresh(ctx context.Context) error {
	if _, err := p.Version(ctx); err != nil {
		return err
	}
	if !p.writable() {
		return fmt.Errorf("%w (%s)", ErrPrivilege, p.Prefix)
	}
	r, err := p.run(ctx, "update", "--quiet")
	if err != nil {
		return err
	}
	if r.Exit != 0 {
		return fmt.Errorf("brew update exited %d: %s", r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	return nil
}

// errorLine is brew's "Error:" line, or its first line when it printed none:
// warnings often come before the error that stopped it.
func errorLine(bs ...[]byte) string {
	for _, b := range bs {
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "Error:") {
				return line
			}
		}
	}
	return firstLine(bs...)
}
