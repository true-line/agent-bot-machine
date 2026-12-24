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

// refuseBlocked refuses an install when an admin blocked one of the names a
// package goes by. A block holds for a formula and a cask of that name, from
// any tap. What is installed already stays, and is still kept up to date.
func (p *Provider) refuseBlocked(names ...string) error {
	for _, name := range names {
		if name = path.Base(name); slices.Contains(p.Blocked, name) {
			return &caskRefusal{WhyBlocked, fmt.Errorf("%w: an admin of this Mac blocked %s", ErrUnsupported, name)}
		}
	}
	return nil
}

func (i *formulaInfo) names() []string { return slices.Concat([]string{i.Name}, i.Aliases, i.OldNames) }
func (c *caskInfo) names() []string    { return append([]string{c.Token}, c.OldTokens...) }

// refuseBlockedDeps refuses a formula that would bring in a blocked one.
func (p *Provider) refuseBlockedDeps(ctx context.Context, formula string) error {
	if len(p.Blocked) == 0 {
		return nil
	}
	r, err := p.run(ctx, "deps", "--formula", formula)
	if err != nil {
		return err
	}
	if r.Exit != 0 {
		return fmt.Errorf("%w: brew deps %s exited %d: %s", ErrUnsupported, formula, r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	args := []string{"info", "--json=v2", "--formula"}
	for _, dep := range strings.Fields(string(r.Stdout)) {
		if _, err := os.Stat(filepath.Join(p.Prefix, "Cellar", path.Base(dep))); err != nil {
			args = append(args, dep)
		}
	}
	if len(args) == 3 {
		return nil
	}
	if r, err = p.run(ctx, args...); err != nil {
		return err
	}
	var doc struct {
		Formulae []formulaInfo `json:"formulae"`
	}
	if r.Exit != 0 {
		return fmt.Errorf("%w: brew info exited %d: %s", ErrUnsupported, r.Exit, errorLine(r.Stderr, r.Stdout))
	}
	if err := json.Unmarshal(r.Stdout, &doc); err != nil || len(doc.Formulae) != len(args)-3 {
		return fmt.Errorf("%w: brew info did not describe what %s depends on", ErrUnsupported, formula)
	}
	for _, dep := range doc.Formulae {
		if err := p.refuseBlocked(dep.names()...); err != nil {
			return fmt.Errorf("%s depends on %s: %w", formula, dep.Name, err)
		}
	}
	return nil
}
