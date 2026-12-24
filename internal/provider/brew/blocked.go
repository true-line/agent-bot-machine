package brew

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// WhyBlocked marks a refusal that an admin of this Mac asked for.
const WhyBlocked = "blocked"

// ValidName reports whether s is a formula name or cask token without a tap.
func ValidName(s string) bool { return len(s) <= 128 && formulaName.MatchString(s) }

func (p *Provider) blocked() ([]string, error) {
	if p.Blocked == nil {
		return nil, nil
	}
	return p.Blocked()
}

// refuseBlocked refuses an install when an admin blocked one of the names a
// package goes by. A block holds for a formula and a cask of that name, from
// any tap. What is installed already stays, and is still kept up to date.
func (p *Provider) refuseBlocked(names ...string) error {
	blocked, err := p.blocked()
	if err != nil {
		return err
	}
	for _, name := range names {
		if name = path.Base(name); slices.Contains(blocked, name) {
			return &caskRefusal{WhyBlocked, fmt.Errorf("%w: an admin of this Mac blocked %s", ErrUnsupported, name)}
		}
	}
	return nil
}

func (i *formulaInfo) names() []string { return slices.Concat([]string{i.Name}, i.Aliases, i.OldNames) }
func (c *caskInfo) names() []string    { return append([]string{c.Token}, c.OldTokens...) }

// refuseBlockedDeps refuses a formula that would bring in a blocked one.
// bottled says whether Homebrew has a built package of the formula. When one
// that is needed has to be built here, what builds it counts too.
func (p *Provider) refuseBlockedDeps(ctx context.Context, formula string, bottled bool) error {
	if blocked, err := p.blocked(); err != nil || len(blocked) == 0 {
		return err
	}
	var needed []formulaInfo
	var err error
	if bottled {
		if needed, err = p.missingDeps(ctx, formula); err != nil {
			return err
		}
		bottled = !slices.ContainsFunc(needed, func(i formulaInfo) bool { return !i.Versions.Bottle })
	}
	if !bottled {
		if needed, err = p.missingDeps(ctx, formula, "--include-build", "--include-implicit"); err != nil {
			return err
		}
	}
	for _, dep := range needed {
		if err := p.refuseBlocked(dep.names()...); err != nil {
			return fmt.Errorf("%s depends on %s: %w", formula, dep.Name, err)
		}
	}
	return nil
}

// missingDeps describes the dependencies of a formula that are not installed.
func (p *Provider) missingDeps(ctx context.Context, formula string, include ...string) ([]formulaInfo, error) {
	r, err := p.run(ctx, slices.Concat([]string{"deps"}, include, []string{"--formula", formula})...)
	if err != nil {
		return nil, err
	}
	if r.Exit != 0 {
		return nil, fmt.Errorf("%w: brew deps %s exited %d: %s", ErrUnsupported, formula, r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	args := []string{"info", "--json=v2", "--formula"}
	for _, dep := range strings.Fields(string(r.Stdout)) {
		if _, err := os.Stat(filepath.Join(p.Prefix, "Cellar", path.Base(dep))); err != nil {
			args = append(args, dep)
		}
	}
	if len(args) == 3 {
		return nil, nil
	}
	if r, err = p.run(ctx, args...); err != nil {
		return nil, err
	}
	var doc struct {
		Formulae []formulaInfo `json:"formulae"`
	}
	if r.Exit != 0 {
		return nil, fmt.Errorf("%w: brew info exited %d: %s", ErrUnsupported, r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	if err := json.Unmarshal(r.Stdout, &doc); err != nil || len(doc.Formulae) != len(args)-3 {
		return nil, fmt.Errorf("%w: brew info did not describe what %s depends on", ErrUnsupported, formula)
	}
	return doc.Formulae, nil
}

// refuseUncheckedDeps refuses a cask that brings other packages in while
// there is a list, because they are not looked up here.
func (p *Provider) refuseUncheckedDeps(info *caskInfo) error {
	if blocked, err := p.blocked(); err != nil || len(blocked) == 0 {
		return err
	}
	if kind := info.dependsOn(); kind != "" {
		return fmt.Errorf("%w: cask %s depends on another %s, which is not checked against the list of blocked packages", ErrUnsupported, info.Token, kind)
	}
	return nil
}
