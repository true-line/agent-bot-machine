package daemon

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/qwts/managed-machine/internal/diag"
)

func TestOnlyHQsAccountIsReadOnceBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the named pipe has its own access list")
	}
	root := t.TempDir()
	dir := stateDir(root)
	if _, err := ensureStateDirAndPeers(dir); err != nil {
		t.Fatal(err)
	}
	const hq, stranger = 399399, 399400
	g := &Gate{Dir: dir}
	check := func(when string, strangers bool) {
		t.Helper()
		if !g.admits(hq) || !g.admits(0) || !g.admits(os.Geteuid()) {
			t.Fatalf("%s: HQ, root or the owner was turned away", when)
		}
		if g.admits(stranger) != strangers {
			t.Fatalf("%s: stranger admitted = %v", when, !strangers)
		}
	}
	pub, _ := keyPair(t)
	if _, err := EnrollClient(root, "agent-daemon", hex.EncodeToString(pub), publicFingerprint(pub)); err != nil {
		t.Fatal(err)
	}
	check("not bound", true)
	if err := os.WriteFile(agentDaemonUIDPath(dir), []byte(strconv.Itoa(hq)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("bound", false)
	if err := SetDebugClient(root, true); err != nil {
		t.Fatal(err)
	}
	check("debug client on", true)
}

// A program that is not paired must not be able to hold up the ones that are.
func TestSilentConnectionsDoNotHoldUpPairedRequests(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket")
	}
	pub, priv := keyPair(t)
	_, dpriv := keyPair(t)
	// A short path: macOS limits a socket path to 104 bytes.
	base, err := os.MkdirTemp("/tmp", "mm-flood")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	dir := filepath.Join(base, "state")
	ln, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The test connects from one account, so the order stands in for the
	// peer: everything before the last connection is the stranger.
	const flood = peerConns + 8
	accepted := 0
	peer := func(net.Conn) (int, error) {
		if accepted++; accepted <= flood {
			return 502, nil
		}
		return 501, nil
	}
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, &Gate{Pairing: Pairing{Live: pub}}, dpriv, peer, Hooks{}) }()

	dial := func() net.Conn {
		conn, err := net.Dial("unix", filepath.Join(dir, "daemon.sock"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	var last net.Conn
	for range flood {
		last = dial()
	}
	conn := dial()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(append(signed(t, priv, Request{Verb: "status", Timestamp: time.Now().Unix(), Nonce: "paired"}), '\n')); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("paired request held up by silent connections: %v", err)
	}
	var res Response
	if err := json.Unmarshal(line, &res); err != nil || !res.OK {
		t.Fatalf("response %#v, %v", res, err)
	}
	_ = last.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := last.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("a connection over the account's limit stayed open: %v", err)
	}
	cancel()
	<-done
}

func TestGateRemembersOnlyAcceptedRequestsWhileTheyAreFresh(t *testing.T) {
	pub, priv := keyPair(t)
	_, stranger := keyPair(t)
	now := time.Unix(1_700_000_000, 0)
	g := &Gate{Pairing: Pairing{Live: pub}, Now: func() time.Time { return now }}
	for i := range 100 {
		raw := signed(t, stranger, Request{Verb: "status", Timestamp: now.Unix(), Nonce: strconv.Itoa(i)})
		if _, id, _ := g.verify(502, raw); id != diag.DaemonUnknownKey {
			t.Fatalf("stranger got %q", id)
		}
	}
	if len(g.seen) != 0 {
		t.Fatalf("%d refused requests remembered", len(g.seen))
	}
	// A clock ahead of Machine's keeps a request acceptable for longest.
	first := signed(t, priv, Request{Verb: "status", Timestamp: now.Add(timestampSkew).Unix(), Nonce: "first"})
	if _, id, _ := g.verify(501, first); id != "" {
		t.Fatal(id)
	}
	accept := func(nonce string) {
		t.Helper()
		if _, id, _ := g.verify(501, signed(t, priv, Request{Verb: "status", Timestamp: now.Unix(), Nonce: nonce})); id != "" {
			t.Fatal(id)
		}
	}
	now = now.Add(2 * timestampSkew)
	accept("second")
	if _, id, _ := g.verify(501, first); id != diag.DaemonReplay {
		t.Fatalf("replay while still fresh: %q", id)
	}
	now = now.Add(time.Second)
	accept("third")
	if _, id, _ := g.verify(501, first); id != diag.DaemonStale {
		t.Fatalf("replay when stale: %q", id)
	}
	if _, ok := g.seen["first"]; ok || len(g.seen) != 2 {
		t.Fatalf("stale nonce kept: %v", g.seen)
	}
}
