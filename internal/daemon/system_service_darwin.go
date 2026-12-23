//go:build darwin

package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"

	"github.com/qwts/managed-machine/internal/cli"
)

const darwinBrewPrefix = "/opt/homebrew"

// SystemDaemonInstalled reports whether the system LaunchDaemon plist exists.
func SystemDaemonInstalled() bool {
	_, err := os.Lstat(SystemDaemonPath)
	return err == nil
}

// sudoOwner returns the prefix owner who invoked sudo. Machine is installed
// by that administrator, never by root acting alone or for another account.
func sudoOwner() (*user.User, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("system-daemon install and uninstall need root: run them with sudo")
	}
	owner, err := PrefixOwner(darwinBrewPrefix)
	if err != nil {
		return nil, err
	}
	if owner == "" || owner == "root" {
		return nil, fmt.Errorf("cannot find a non-root owner of %s", darwinBrewPrefix)
	}
	invoker := os.Getenv("SUDO_USER")
	if invoker != owner {
		return nil, fmt.Errorf("run with sudo from the Homebrew prefix owner's account (%s), not %q", owner, invoker)
	}
	u, err := user.Lookup(owner)
	if err != nil {
		return nil, err
	}
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) {
		return nil, fmt.Errorf("prefix owner %s has no registered home", owner)
	}
	return u, nil
}

func installSystemDaemon(ctx cli.Context) (string, error) {
	owner, err := sudoOwner()
	if err != nil {
		return "", err
	}
	if ctx.Executable == nil {
		return "", errors.New("daemon executable is not configured")
	}
	executable, err := ctx.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	executable = stableHomebrewExecutable(darwinBrewPrefix, executable)
	if _, err := os.Stat(executable); err != nil {
		return "", fmt.Errorf("daemon executable %s: %w", executable, err)
	}
	body, err := systemDaemonPlist(executable, owner.Username, filepath.Clean(owner.HomeDir))
	if err != nil {
		return "", err
	}
	// Stop the per-user agent first so two daemons never share the socket.
	for _, domain := range []string{"gui", "user"} {
		_ = launchctl("bootout", domain+"/"+owner.Uid+"/"+darwinServiceLabel)
	}
	agent := filepath.Join(owner.HomeDir, "Library", "LaunchAgents", darwinServiceLabel+".plist")
	if err := os.Remove(agent); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove per-user agent %s: %w", agent, err)
	}
	if err := writeRootFile(SystemDaemonPath, []byte(body), 0o644); err != nil {
		return "", err
	}
	_ = launchctl("bootout", "system/"+darwinServiceLabel)
	if err := launchctl("bootstrap", "system", SystemDaemonPath); err != nil {
		return "", fmt.Errorf("launchctl bootstrap system: %w", err)
	}
	// The load started it; -k would kill that new process.
	if err := launchctl("kickstart", "system/"+darwinServiceLabel); err != nil {
		return "", fmt.Errorf("launchctl kickstart: %w", err)
	}
	return "running", nil
}

// writeRootFile publishes a root:wheel file atomically.
func writeRootFile(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".machine-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chown(0, 0); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func uninstallSystemDaemon() (string, error) {
	if _, err := sudoOwner(); err != nil {
		return "", err
	}
	if err := launchctl("bootout", "system/"+darwinServiceLabel); err != nil {
		return "", err
	}
	if err := os.Remove(SystemDaemonPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return "absent", nil
}

func systemDaemonStatus() (string, error) {
	if !SystemDaemonInstalled() {
		return "absent", nil
	}
	if launchctl("print", "system/"+darwinServiceLabel) != nil {
		return "installed", nil
	}
	if SocketListening(ChannelSocket()) {
		return "running", nil
	}
	return "loaded", nil
}
