package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// An install holds its connection for as long as the package manager runs,
// while the accept loop keeps answering short requests.
func TestServeApplyRunsOffTheAcceptLoop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket permissions are not the Windows pipe")
	}
	pub, priv := keyPair(t)
	dpub, dpriv := keyPair(t)
	g := &Gate{Pairing: Pairing{Live: pub}, PeerUID: 501}
	// A short path: macOS limits a socket path to 104 bytes.
	base, err := os.MkdirTemp("/tmp", "mm-inst")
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
	release := make(chan struct{})
	applying := make(chan struct{})
	hooks := Hooks{Apply: func(planID, name, option, target, soul, harness, session string) string {
		close(applying)
		<-release
		return ""
	}}
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, g, dpriv, func(net.Conn) (int, error) { return 501, nil }, hooks) }()

	send := func(req Request) net.Conn {
		conn, err := net.Dial("unix", filepath.Join(dir, "daemon.sock"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(append(signed(t, priv, req), '\n')); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	read := func(conn net.Conn) Response {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var res Response
		if err := json.Unmarshal(line, &res); err != nil {
			t.Fatal(err)
		}
		if !VerifyResponse(dpub, res) {
			t.Fatal("response signature did not verify")
		}
		return res
	}

	apply := send(Request{Verb: "apply", PlanID: "plan-1", Timestamp: time.Now().Unix(), Nonce: "apply-1"})
	defer apply.Close()
	<-applying
	status := send(Request{Verb: "status", Timestamp: time.Now().Unix(), Nonce: "status-1"})
	defer status.Close()
	if res := read(status); !res.OK || res.RequestNonce != "status-1" {
		t.Fatalf("status while applying: %#v", res)
	}
	close(release)
	if res := read(apply); !res.OK || res.State != "applied" || res.RequestNonce != "apply-1" {
		t.Fatalf("apply: %#v", res)
	}
	cancel()
	<-done
}

func TestInstallVerbs(t *testing.T) {
	for verb, want := range map[string]bool{"apply": true, "update": true, "plan": false, "status": false, "catalog": false} {
		if installVerb(verb) != want {
			t.Fatalf("installVerb(%q) = %v", verb, !want)
		}
	}
}
