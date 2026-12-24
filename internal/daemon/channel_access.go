package daemon

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
)

// channelACE is the macOS access rule that lets one account connect to the
// channel socket. Connecting needs write permission.
func channelACE(account string) string {
	return "user:" + account + " allow read,write"
}

// channelAccount says who may connect to the channel besides the account
// Machine runs as and root. With open, every account may: the debug client
// runs in any account, HQ may be enrolled without being bound to an account,
// and the owner-presence pairing takes reports from other accounts.
// Otherwise it is the account HQ is bound to, or nobody before HQ is paired.
func channelAccount(dir string) (name string, open bool, err error) {
	debug, err := debugClientEnabled(dir)
	if err != nil {
		return "", false, err
	}
	pairing, err := loadPairing(dir)
	if err != nil {
		return "", false, err
	}
	hq := len(pairing.AgentDaemon) != 0
	if debug || pairing.OwnerPresenceRequired || hq && !pairing.AgentDaemonBound {
		return "", true, nil
	}
	if !hq {
		return "", false, nil
	}
	// The account is gone after HQ alone was removed. Setting HQ up again
	// pairs it again, which updates the socket.
	name, err = usernameForUID(pairing.AgentDaemonUID)
	var gone user.UnknownUserIdError
	if errors.As(err, &gone) {
		return "", false, nil
	}
	return name, false, err
}

// limitChannel applies channelAccount to the socket, so an unrelated program
// is turned away before Machine reads anything from it. macOS only: it uses
// an access rule because the owner cannot give the socket to HQ's group
// without root. The signature on each request stays the authorization.
func limitChannel(dir string) error {
	channel := ChannelDir()
	if runtime.GOOS != "darwin" || channel == "" {
		return nil
	}
	sock := filepath.Join(channel, "daemon.sock")
	if _, err := os.Lstat(sock); errors.Is(err, os.ErrNotExist) {
		return nil // the daemon does this when it starts
	} else if err != nil {
		return err
	}
	name, open, err := channelAccount(dir)
	if err != nil {
		return err
	}
	if err := stripDarwinACL(sock); err != nil {
		return err
	}
	if open {
		return os.Chmod(sock, 0o666)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return err
	}
	if name == "" {
		return nil
	}
	return runKeyHelperCmd("/bin/chmod", "+a", channelACE(name), sock)
}
