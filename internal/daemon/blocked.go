package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/qwts/managed-machine/internal/cli"
	"github.com/qwts/managed-machine/internal/command"
	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/output"
	"github.com/qwts/managed-machine/internal/provider/brew"
)

// The names of Homebrew packages and apps that an admin does not allow on
// this Mac. The list is in Machine's private state directory, which HQ cannot
// reach, and no request changes it: only the command does.

func blockedPath(root string) string { return filepath.Join(stateDir(root), "blocked.json") }

// readBlocked fails on a list it cannot read, so that a damaged file blocks
// every install instead of none.
func readBlocked(root string) ([]string, error) {
	raw, err := os.ReadFile(blockedPath(root))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var names []string
	if err == nil {
		err = json.Unmarshal(raw, &names)
	}
	if err != nil {
		return nil, errors.New("the list of blocked packages cannot be read, so nothing is installed: " + err.Error())
	}
	return names, nil
}

// BlockedIn reads the list of the account whose home is root.
func BlockedIn(root string) func() ([]string, error) {
	return func() ([]string, error) { return readBlocked(root) }
}

func writeBlocked(root string, names []string) error {
	if _, err := ensureStateDirAndPeers(stateDir(root)); err != nil {
		return err
	}
	raw, err := json.Marshal(names)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(stateDir(root), ".blocked-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), blockedPath(root))
}

// blockCommand is `daemon block NAME`, `daemon unblock NAME` and
// `daemon blocked`, for the admin account that Machine runs as.
func blockCommand(deps Deps, args []string) cli.Result {
	verb := args[0]
	if verb == "blocked" && len(args) != 1 || verb != "blocked" && len(args) != 2 {
		return cli.Result{Diagnostic: command.UsageErr("use daemon block NAME, daemon unblock NAME or daemon blocked")}
	}
	caller, err := deps.caller()
	msg := ""
	if err != nil {
		msg = err.Error()
	} else if msg = caller.Refuse(); msg == "" && (caller.PrefixOwner == "" || (deps.GOOS == "darwin" || deps.GOOS == "" && hostOS() == "darwin") && !caller.DarwinAdmin) {
		msg = "blocking packages requires the Machine administrator"
	}
	if msg != "" {
		d := diag.New(diag.DaemonCallerRefused, msg)
		return cli.Result{Diagnostic: &d}
	}
	root, err := deps.root()
	if err != nil {
		return serviceFailed(err)
	}
	names, err := readBlocked(root)
	if err != nil {
		return serviceFailed(err)
	}
	if verb != "blocked" {
		name := args[1]
		if !brew.ValidName(name) {
			return cli.Result{Diagnostic: command.UsageErr("name a Homebrew package or app without its tap, such as discord")}
		}
		at := slices.Index(names, name)
		switch {
		case verb == "block" && at < 0:
			names = append(names, name)
			slices.Sort(names)
		case verb == "unblock" && at < 0:
			return cli.Result{Diagnostic: command.UsageErr("%s is not blocked", name)}
		case verb == "unblock":
			names = slices.Delete(names, at, at+1)
		}
		if err := writeBlocked(root, names); err != nil {
			return serviceFailed(err)
		}
	}
	human := "No package is blocked on this Mac.\n"
	if len(names) > 0 {
		human = "Blocked on this Mac: " + strings.Join(names, ", ") + "\nWhat is installed already stays until you remove it.\n"
	}
	rec := output.New().Set("service", "agent-machine").Set("state", "listed").Set("blocked", strings.Join(names, ","))
	return cli.Result{Records: []*output.Record{rec}, Human: human}
}
