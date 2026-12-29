package purge

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/qwts/managed-machine/internal/provider/brew"
)

// machineTapURL is how install.sh names the tap when it asks for trust.
const machineTapURL = "https://github.com/true-line/agent-bot-machine.git"

// Inspect lists what a purge would destroy, without changing anything.
func Inspect(home string) (Inventory, error) {
	var inv Inventory
	state := filepath.Join(home, ".config", "agent-machine")
	for _, store := range []struct{ kind, dir string }{{"file", "secrets"}, {"enclave", "enclave-secrets"}} {
		entries, err := os.ReadDir(filepath.Join(state, store.dir))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return inv, err
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".") {
				inv.Secrets = append(inv.Secrets, e.Name()+" ("+store.kind+")")
			}
		}
	}
	keychain := filepath.Join(state, "secrets.keychain-db")
	if _, err := os.Lstat(keychain); err == nil {
		out, err := exec.Command("/usr/bin/security", "dump-keychain", keychain).Output()
		if err != nil {
			return inv, fmt.Errorf("cannot list the secrets in %s: %w", keychain, err)
		}
		for _, i := range keychainItems(string(out)) {
			inv.Secrets = append(inv.Secrets, i.account+" (keychain)")
		}
	}
	keys, err := loginKeydItems(defaultKeychain())
	if err != nil {
		return inv, err
	}
	for _, i := range keys {
		inv.KeydKeys = append(inv.KeydKeys, i.service+" "+i.account)
	}
	for _, p := range fleetPaths(home) {
		if _, err := os.Lstat(p); err == nil {
			inv.Kept = append(inv.Kept, p)
		}
	}
	return inv, nil
}

// defaultKeychain is where agent-bot-keyd keeps its items: the login
// keychain, unless the person chose another default.
func defaultKeychain() string {
	out, err := exec.Command("/usr/bin/security", "default-keychain", "-d", "user").Output()
	if err != nil {
		return ""
	}
	path := strings.Trim(strings.TrimSpace(string(out)), `"`)
	if _, err := os.Lstat(path); err != nil {
		return ""
	}
	return path
}

func loginKeydItems(keychain string) ([]keychainItem, error) {
	if keychain == "" {
		return nil, nil
	}
	out, err := exec.Command("/usr/bin/security", "dump-keychain", keychain).Output()
	if err != nil {
		return nil, fmt.Errorf("cannot list agent-bot-keyd's items in %s: %w", keychain, err)
	}
	return keydItems(keychainItems(string(out))), nil
}

// Elevate runs this executable's root step under sudo, in the same terminal.
func Elevate(executable string) error {
	cmd := exec.Command("/usr/bin/sudo", executable, "system-daemon", "purge")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the sudo step did not finish: %w", err)
	}
	return nil
}

// Root removes what root owns besides Machine's own LaunchDaemon: HQ's
// services and code, Machine's app, the HQ account with its home, and the
// receipt store. Every step tolerates an earlier partial run.
func Root() error {
	users, err := dscl("-list", "/Users", "UniqueID")
	if err != nil {
		return fmt.Errorf("cannot list accounts: %s", users)
	}
	for _, uid := range personUIDs(users) {
		if err := StopJob("gui/" + uid + "/" + hqSessionLabel); err != nil {
			return err
		}
	}
	if err := StopJob("system/" + hqLabel); err != nil {
		return err
	}
	for _, p := range []string{hqSessionPlist, hqPlist} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := App(); err != nil {
		return err
	}
	for _, p := range []string{hqCode, hqSessionDir} {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	if err := removeHQAccount(); err != nil {
		return err
	}
	return os.RemoveAll(receiptStore)
}

const lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

// InstallApp copies the app that names Machine's service to appDir and makes it
// known in every desktop login. macOS looks there for the app that a launchd
// job names, when the job is first loaded. It reports false when the package
// has no app.
func InstallApp(source string) (bool, error) {
	if info, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	} else if !info.IsDir() {
		return false, fmt.Errorf("%s is not an app", source)
	}
	if err := os.RemoveAll(appDir); err != nil {
		return false, err
	}
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		return false, err
	}
	app := filepath.Join(appDir, filepath.Base(source))
	for _, args := range [][]string{
		{"/usr/bin/ditto", "--noextattr", "--noqtn", source, app},
		{"/usr/sbin/chown", "-R", "root:wheel", appDir},
		{"/bin/chmod", "-R", "u=rwX,go=rX", appDir},
		{"/usr/bin/codesign", "--verify", "--strict", app},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return false, fmt.Errorf("install %s: %s: %w", filepath.Base(app), strings.TrimSpace(string(out)), err)
		}
	}
	return true, inDesktops(lsregister, "-f", app)
}

// App removes the app that names Machine's service, also from what macOS
// knows in every desktop login.
func App() error {
	apps, err := filepath.Glob(filepath.Join(appDir, "*.app"))
	if err != nil {
		return err
	}
	for _, app := range apps {
		if err := inDesktops(lsregister, "-u", app); err != nil {
			return err
		}
	}
	return os.RemoveAll(appDir)
}

// inDesktops runs a command as each person who is signed in to the desktop.
// Fast user switching allows more than one.
func inDesktops(args ...string) error {
	users, err := dscl("-list", "/Users", "UniqueID")
	if err != nil {
		return fmt.Errorf("cannot list accounts: %s", users)
	}
	for _, uid := range personUIDs(users) {
		if on, err := loaded("gui/" + uid); err != nil {
			return err
		} else if !on {
			continue
		}
		as := append([]string{"asuser", uid, "/usr/bin/sudo", "-u", "#" + uid}, args...)
		if out, err := exec.Command("/bin/launchctl", as...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %s: %w", filepath.Base(args[0]), strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

func loaded(target string) (bool, error) {
	err := exec.Command("/bin/launchctl", "print", target).Run()
	if err == nil {
		return true, nil
	}
	var exit *exec.ExitError
	// launchctl exits 113 for a service, and 112 for a domain, that is absent,
	// and 125 for the GUI domain of an account that is not signed in.
	if errors.As(err, &exit) && slices.Contains([]int{113, 112, 125}, exit.ExitCode()) {
		return false, nil
	}
	return false, fmt.Errorf("cannot read launchd job %s: %w", target, err)
}

// StopJob unloads a launchd job and waits until launchd has let go of it.
func StopJob(target string) error {
	on, err := loaded(target)
	if err != nil || !on {
		return err
	}
	out, bootErr := exec.Command("/bin/launchctl", "bootout", target).CombinedOutput()
	// bootout can return before launchd has finished stopping the job.
	for i := 0; i < 100; i++ {
		if on, err = loaded(target); err != nil || !on {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("launchd still has %s: %v %s", target, bootErr, strings.TrimSpace(string(out)))
}

func dscl(args ...string) (string, error) {
	out, err := exec.Command("/usr/bin/dscl", append([]string{"."}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// attr reads one single-valued attribute. found is false without the record.
func attr(record, name string) (value string, found bool, err error) {
	out, err := dscl("-read", record, name)
	if err != nil {
		if strings.Contains(out, "eDSRecordNotFound") {
			return "", false, nil
		}
		return "", false, fmt.Errorf("dscl -read %s %s: %s", record, name, out)
	}
	_, value, _ = strings.Cut(out, ":")
	return strings.TrimSpace(value), true, nil
}

// removeHQAccount deletes the role account Machine created for HQ, only
// while it still looks exactly like the account Machine creates.
func removeHQAccount() error {
	record := "/Users/" + hqAccount
	rawUID, exists, err := attr(record, "UniqueID")
	if err != nil {
		return err
	}
	if exists {
		uid, err := strconv.Atoi(rawUID)
		if err != nil || uid < 300 || uid > 399 {
			return fmt.Errorf("%s has UID %q, which Machine does not assign; the account was kept", hqAccount, rawUID)
		}
		for name, want := range map[string]string{"NFSHomeDirectory": hqHome, "RealName": hqRole, "PrimaryGroupID": rawUID} {
			if got, _, err := attr(record, name); err != nil {
				return err
			} else if got != want {
				return fmt.Errorf("%s has %s %q, not Machine's %q; the account was kept", hqAccount, name, got, want)
			}
		}
		if err := stopAccount(rawUID); err != nil {
			return err
		}
		// macOS makes a per-account temporary directory on demand.
		temps, _ := filepath.Glob("/private/var/folders/*/*")
		for _, dir := range temps {
			if info, err := os.Lstat(dir); err == nil && info.IsDir() && int(info.Sys().(*syscall.Stat_t).Uid) == uid {
				if err := os.RemoveAll(dir); err != nil {
					return err
				}
			}
		}
		if out, err := dscl("-delete", record); err != nil {
			return fmt.Errorf("macOS refused to delete the %s account (%s). Give your terminal Full Disk Access in System Settings > Privacy & Security, then run this again", hqAccount, out)
		}
	}
	group := "/Groups/" + hqAccount
	if label, exists, err := attr(group, "RealName"); err != nil {
		return err
	} else if exists && label == hqRole {
		if out, err := dscl("-delete", group); err != nil {
			return fmt.Errorf("cannot delete the %s group: %s", hqAccount, out)
		}
	}
	return os.RemoveAll(hqHome)
}

// stopAccount ends the account's launchd domain and its helper processes,
// such as cfprefsd, which outlive the HQ job.
func stopAccount(uid string) error {
	_ = exec.Command("/bin/launchctl", "bootout", "user/"+uid).Run()
	for i := 0; i < 50; i++ {
		err := exec.Command("/usr/bin/pkill", "-KILL", "-U", uid).Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("processes of %s are still running", hqAccount)
}

// User removes Machine's state from the administrator's account. The
// services must be stopped.
func User(home, prefix string) error {
	state := filepath.Join(home, ".config", "agent-machine")
	for _, name := range []string{"daemon.keychain-db", "secrets.keychain-db"} {
		path := filepath.Join(state, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		// This also takes the keychain out of the account's search list.
		if out, err := exec.Command("/usr/bin/security", "delete-keychain", path).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot delete %s: %s", path, strings.TrimSpace(string(out)))
		}
	}
	login := defaultKeychain()
	items, err := loginKeydItems(login)
	if err != nil {
		return err
	}
	for _, i := range items {
		if out, err := exec.Command("/usr/bin/security", "delete-generic-password", "-s", i.service, "-a", i.account, login).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot delete the keychain item %s %s: %s", i.service, i.account, strings.TrimSpace(string(out)))
		}
	}
	for _, p := range userPaths(home, prefix) {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	// agent-bot's own state may share this directory; drop it only if empty.
	_ = os.Remove(filepath.Join(home, ".local", "state", "agent-bot"))
	return nil
}

func runBrew(prefix string, env []string, args ...string) error {
	cmd := exec.Command(filepath.Join(prefix, "bin", "brew"), args...)
	cmd.Env = append(append(env, brew.Env...), "HOMEBREW_NO_AUTOREMOVE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("brew %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// HQFormula uninstalls the HQ package when it is installed.
func HQFormula(prefix string, env []string) error {
	if _, err := os.Lstat(filepath.Join(prefix, "Cellar", hqFormula)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// An upgrade can leave older versions installed; --force removes them all.
	return runBrew(prefix, env, "uninstall", "--force", "--formula", brew.MachineTap+"/"+hqFormula)
}

// untrustTap withdraws the trust in the tap that install.sh asked Homebrew
// for; "brew untap" keeps it. Older Homebrew has no trust to withdraw.
func untrustTap(prefix string, env []string) error {
	cmd := exec.Command(filepath.Join(prefix, "bin", "brew"), "commands", "--quiet")
	cmd.Env = append(append([]string{}, env...), brew.Env...)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("brew commands: %w", err)
	}
	if !slices.Contains(strings.Fields(string(out)), "untrust") {
		return nil
	}
	// Homebrew keeps its trust list under XDG_CONFIG_HOME when that is set.
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		env = append(append([]string{}, env...), "XDG_CONFIG_HOME="+dir)
	}
	return runBrew(prefix, env, "untrust", "--tap", machineTapURL, brew.MachineTap)
}

// Finish drops the tap both formulas came from, and what Homebrew itself
// keeps of an uninstalled formula: its download, its logs and its lock.
// It also removes crash reports, now that nothing is left to crash.
func Finish(home, prefix string, env []string) error {
	if err := untrustTap(prefix, env); err != nil {
		return err
	}
	if err := runBrew(prefix, env, "untap", brew.MachineTap); err != nil {
		return err
	}
	for _, pattern := range append(homebrewTraces(home, prefix), crashReports(home)...) {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			return err
		}
		for _, p := range paths {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
	}
	return nil
}
