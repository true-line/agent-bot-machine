//go:build !darwin

package daemon

import (
	"errors"

	"github.com/qwts/managed-machine/internal/cli"
)

var errSystemDaemonDarwin = errors.New("the system LaunchDaemon is macOS only in v1")

func installSystemDaemon(cli.Context) (string, error) { return "", errSystemDaemonDarwin }
func uninstallSystemDaemon() (string, error)          { return "", errSystemDaemonDarwin }
func purgeSystem() (string, error)                    { return "", errSystemDaemonDarwin }
func systemDaemonStatus() (string, error)             { return "", errSystemDaemonDarwin }

// SystemDaemonInstalled reports whether the system LaunchDaemon plist exists.
func SystemDaemonInstalled() bool { return false }
