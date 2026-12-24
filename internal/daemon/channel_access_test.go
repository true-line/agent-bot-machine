package daemon

import (
	"encoding/hex"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestOnlyTheAccountHQIsBoundToMayConnect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the named pipe has its own access list")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := stateDir(root)
	check := func(when, name string, open bool) {
		t.Helper()
		got, all, err := channelAccount(dir)
		if err != nil || got != name || all != open {
			t.Fatalf("%s: %q open=%v, %v", when, got, all, err)
		}
	}
	if _, err := ensureStateDirAndPeers(dir); err != nil {
		t.Fatal(err)
	}
	check("before pairing", "", false)
	pub, _ := keyPair(t)
	if _, err := EnrollClient(root, "agent-daemon", hex.EncodeToString(pub), publicFingerprint(pub)); err != nil {
		t.Fatal(err)
	}
	check("HQ not bound to an account", "", true)
	bind := func(uid string) {
		t.Helper()
		if err := os.WriteFile(agentDaemonUIDPath(dir), []byte(uid+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bind("399399")
	check("HQ's account removed", "", false)
	if me.Uid != "0" {
		bind(me.Uid)
		check("HQ bound", me.Username, false)
	}
	if err := SetDebugClient(root, true); err != nil {
		t.Fatal(err)
	}
	check("debug client on", "", true)
}

func TestLimitChannelSetsSocketAccess(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS access rules")
	}
	base, err := os.MkdirTemp("/tmp", "mm-acl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	t.Setenv(channelEnv, filepath.Join(base, "channel"))
	root := filepath.Join(base, "home")
	dir := stateDir(root)
	if _, err := ensureStateDirAndPeers(dir); err != nil {
		t.Fatal(err)
	}
	if err := limitChannel(dir); err != nil {
		t.Fatalf("without a socket: %v", err)
	}
	ln, err := ListenChannel(ChannelDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mode := func() os.FileMode {
		t.Helper()
		info, err := os.Stat(ChannelSocket())
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	pub, _ := keyPair(t)
	if _, err := EnrollClient(root, "agent-daemon", hex.EncodeToString(pub), publicFingerprint(pub)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentDaemonUIDPath(dir), []byte(strconv.Itoa(os.Getuid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := limitChannel(dir); err != nil || mode() != 0o600 {
		t.Fatalf("bound: %o, %v", mode(), err)
	}
	conn, err := net.Dial("unix", ChannelSocket())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if err := SetDebugClient(root, true); err != nil {
		t.Fatal(err)
	}
	if err := limitChannel(dir); err != nil || mode() != 0o666 {
		t.Fatalf("debug: %o, %v", mode(), err)
	}
}
