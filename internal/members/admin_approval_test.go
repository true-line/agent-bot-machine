package members

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/target"
)

// adminWorld is a macOS host where the sudo caller is the account
// agent-machine runs as, with a saved plain HQ account plan.
func adminWorld(t *testing.T, members []string) (*world, Plan) {
	t.Helper()
	w := newWorld(emptyHost())
	w.deps.DaemonState = func(owner, home string) (string, string, error) { return machineDir, "owner", nil }
	w.deps.OwnerPinned = func(string) (bool, error) { return false, nil }
	p, err := Build(Input{HQAccount: DarwinHQAccount, Members: members, Invoker: "owner", Platform: PlatformDarwin}, w.h)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := p.Digest()
	raw, _ := json.Marshal(Saved{PlanID: applyID, PlanDigest: digest, Plan: p})
	w.h.files[filepath.Join("/home/owner", "Library", "Application Support", "managed-machine", "members", "plans", applyID+".json")] = string(raw)
	return w, p
}

func TestAdminApplyCreatesTheHQAccount(t *testing.T) {
	w, _ := adminWorld(t, nil)
	res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--admin"})
	if res.Diagnostic != nil {
		t.Fatalf("apply --admin: %+v", res.Diagnostic)
	}
	if got := strings.Join(w.r.log, "\n"); got != "useradd --system "+DarwinHQAccount {
		t.Fatalf("steps:\n%s", got)
	}
	// One apply per plan: the receipt still guards a second run.
	if res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--admin"}); res.Diagnostic == nil {
		t.Fatal("a second --admin apply ran")
	}
}

func TestAdminApplyRefusals(t *testing.T) {
	for name, edit := range map[string]func(*world){
		"another sudo caller": func(w *world) {
			w.deps.DaemonState = func(owner, home string) (string, string, error) { return machineDir, "machine", nil }
		},
		"owner pin present": func(w *world) { w.deps.OwnerPinned = func(string) (bool, error) { return true, nil } },
		"pin unreadable":    func(w *world) { w.deps.OwnerPinned = func(string) (bool, error) { return false, errors.New("bad") } },
		"no pin check":      func(w *world) { w.deps.OwnerPinned = nil },
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := adminWorld(t, nil)
			edit(w)
			res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--admin"})
			if res.Diagnostic == nil || res.Diagnostic.ID != diag.MembersNotApproved {
				t.Fatalf("%+v", res.Diagnostic)
			}
			if len(w.r.log) != 0 {
				t.Fatalf("ran steps: %v", w.r.log)
			}
		})
	}
	t.Run("credential accounts", func(t *testing.T) {
		w, _ := adminWorld(t, []string{"codex"})
		res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--admin"})
		if res.Diagnostic == nil || res.Diagnostic.ID != diag.MembersNotApproved || len(w.r.log) != 0 {
			t.Fatalf("%+v %v", res.Diagnostic, w.r.log)
		}
	})
	t.Run("linux", func(t *testing.T) {
		w := newWorld(emptyHost())
		w.deps.OwnerPinned = func(string) (bool, error) { return false, nil }
		w.planned(t, applyID)
		res := Command(w.deps).Run(on(target.LinuxAMD64), []string{"apply", applyID, "--admin"})
		if res.Diagnostic == nil || len(w.r.log) != 0 {
			t.Fatalf("%+v %v", res.Diagnostic, w.r.log)
		}
	})
	t.Run("usage", func(t *testing.T) {
		w, _ := adminWorld(t, nil)
		res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--approve"})
		if res.Diagnostic == nil || len(w.r.log) != 0 {
			t.Fatalf("%+v", res.Diagnostic)
		}
	})
}

func TestAdminApplyRefusesOtherShapes(t *testing.T) {
	t.Run("another HQ account", func(t *testing.T) {
		w, p := adminWorld(t, nil)
		p.HQAccount = "_other"
		digest, _ := p.Digest()
		raw, _ := json.Marshal(Saved{PlanID: applyID, PlanDigest: digest, Plan: p})
		w.h.files[filepath.Join("/home/owner", "Library", "Application Support", "managed-machine", "members", "plans", applyID+".json")] = string(raw)
		res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--admin"})
		if res.Diagnostic == nil || res.Diagnostic.ID != diag.MembersNotApproved || len(w.r.log) != 0 {
			t.Fatalf("%+v %v", res.Diagnostic, w.r.log)
		}
	})
	// Upgrade and harness plans have reconcile paths that run before the
	// approval check; --admin must be refused before them.
	t.Run("upgrade and harness plans refused first", func(t *testing.T) {
		w, p := adminWorld(t, nil)
		for name, saved := range map[string]Saved{
			"upgrade": {PlanID: applyID, Plan: p, UpgradeFrom: &priorServicePlan{}},
			"harness": {PlanID: applyID, Plan: p, HarnessLaunch: &HarnessPolicyRecord{Action: "install"}},
		} {
			if why := adminPlanShape(saved, PlatformDarwin); why == "" {
				t.Fatalf("%s: shape accepted", name)
			}
			raw, _ := json.Marshal(saved)
			w.h.files[filepath.Join("/home/owner", "Library", "Application Support", "managed-machine", "members", "plans", applyID+".json")] = string(raw)
			res := Command(w.deps).Run(on(target.DarwinARM64), []string{"apply", applyID, "--admin"})
			if res.Diagnostic == nil || res.Diagnostic.ID != diag.MembersNotApproved || !strings.Contains(res.Diagnostic.Message, "--admin") {
				t.Fatalf("%s: %+v", name, res.Diagnostic)
			}
		}
	})
}
