package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/provider"
	"github.com/qwts/managed-machine/internal/provider/brew"
)

// packagesVerb lists the formulae and casks installed in the Homebrew
// prefix, for the packages page of HQ's local UI. option is "list", or
// "refresh" to update Homebrew's own index first so new versions show.
// Neither installs, upgrades or removes a package: that stays with plan and
// apply, where an item's declared "upgrade" option upgrades one formula or
// app.
const packagesVerb = "packages"

const (
	packagesList    = "list"
	packagesRefresh = "refresh"
	// packagesTimeout bounds one list or refresh.
	packagesTimeout = 5 * time.Minute
	// maxPackagesReply bounds the reply line. A prefix can hold many
	// hundreds of packages, more than maxMessage fits; HQ reads up to 1 MiB.
	maxPackagesReply = 1 << 20
)

// PackagesBody is the reply body of a packages request.
type PackagesBody struct {
	Homebrew string         `json:"homebrew"`
	Packages []brew.Package `json:"packages"`
}

type packageSource interface {
	Version(context.Context) (string, error)
	Installed(context.Context) ([]brew.Package, error)
	Refresh(context.Context) error
}

func packagesHook(ctx context.Context, root string) func(Request) Response {
	return func(req Request) Response {
		return handlePackages(ctx, req, func() (packageSource, error) {
			prefix := brew.DefaultPrefix(runtime.GOOS + "/" + runtime.GOARCH)
			if err := brewInstalled(prefix); err != nil {
				return nil, err
			}
			env := minimalEnv(root, nil)
			return &brew.Provider{Prefix: prefix, Run: brew.Exec, Environ: func() []string { return env }}, nil
		})
	}
}

func handlePackages(ctx context.Context, req Request, open func() (packageSource, error)) Response {
	if req.Option != packagesList && req.Option != packagesRefresh {
		return refused(diag.DaemonUndeclared, "packages takes the option list or refresh")
	}
	if req.Name != "" || req.Target != "" || req.PlanID != "" || req.Soul != "" || req.Harness != "" || req.SessionID != "" {
		return refused(diag.DaemonUndeclared, "packages takes an option only")
	}
	ctx, cancel := context.WithTimeout(ctx, packagesTimeout)
	defer cancel()
	src, err := open()
	if err != nil {
		return packagesRefused(err)
	}
	if req.Option == packagesRefresh {
		if err := src.Refresh(ctx); err != nil {
			return packagesRefused(err)
		}
	}
	version, err := src.Version(ctx)
	if err != nil {
		return packagesRefused(err)
	}
	list, err := src.Installed(ctx)
	if err != nil {
		return packagesRefused(err)
	}
	if list == nil {
		list = []brew.Package{}
	}
	body, err := json.Marshal(PackagesBody{Homebrew: version, Packages: list})
	if err != nil || len(body) > maxPackagesReply-4096 {
		return refused(diag.DaemonStatusFailed, "the package list could not be encoded")
	}
	return Response{OK: true, State: "listed", Body: body}
}

func packagesRefused(err error) Response {
	id := diag.DaemonStatusFailed
	switch {
	case errors.Is(err, provider.ErrMissing):
		id = diag.DaemonProviderMissing
	case errors.Is(err, provider.ErrPrivilege):
		id = diag.DaemonPrivilegeRequired
	}
	return refused(id, reasonText(err))
}

// failure holds why the last provider run failed, so an apply refusal can
// say more than its diagnostic. Applies run one at a time (installMu).
type failure struct {
	mu  sync.Mutex
	why string
}

func (f *failure) set(err error) error {
	if err != nil {
		f.mu.Lock()
		f.why = reasonText(err)
		f.mu.Unlock()
	}
	return err
}

func (f *failure) take() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	why := f.why
	f.why = ""
	return why
}

// reasonText is err as one bounded line.
func reasonText(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300])
	}
	return s
}
