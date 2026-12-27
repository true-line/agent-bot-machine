package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/qwts/managed-machine/internal/purge"
)

// installApp copies the app from the package that holds executable to
// purge.AppDir and makes it known in every desktop login, where macOS looks
// for the app a job names. It reports false for a package without the app.
func installApp(executable string) (bool, error) {
	source := filepath.Join(filepath.Dir(filepath.Dir(executable)), appName)
	if info, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	} else if !info.IsDir() {
		return false, fmt.Errorf("%s is not an app", source)
	}
	if err := os.RemoveAll(purge.AppDir); err != nil {
		return false, err
	}
	if err := os.MkdirAll(purge.AppDir, 0o755); err != nil {
		return false, err
	}
	app := filepath.Join(purge.AppDir, appName)
	for _, args := range [][]string{
		{"/usr/bin/ditto", "--noextattr", "--noqtn", source, app},
		{"/usr/sbin/chown", "-R", "root:wheel", purge.AppDir},
		{"/bin/chmod", "-R", "u=rwX,go=rX", purge.AppDir},
		{"/usr/bin/codesign", "--verify", "--strict", app},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return false, fmt.Errorf("install %s: %s: %w", appName, strings.TrimSpace(string(out)), err)
		}
	}
	return true, purge.RegisterApp(app)
}
