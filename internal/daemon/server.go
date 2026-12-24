package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/members"
)

// peerConns is how many connections one local account may have waiting for
// their request to be read. One that opens more is turned away and cannot use
// up the room other accounts need.
const peerConns = 32

// Serve accepts one JSON line per connection, checks the peer and the
// signature, and writes one signed JSON line back. Connections are read at
// the same time, so a caller that sends nothing holds up nobody else, and
// their requests are handled one at a time. It returns when ctx is
// cancelled, once the request being handled is answered.
func Serve(ctx context.Context, ln net.Listener, g *Gate, priv ed25519.PrivateKey, peer func(net.Conn) (int, error), hooks Hooks) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var turn sync.Mutex
	// Kept locked, so no request starts after Serve returns.
	defer turn.Lock()
	slots := peerSlots{open: map[int]int{}}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		uid := -1
		var peerErr error
		if peer != nil {
			if uid, peerErr = peer(conn); peerErr != nil {
				uid = -1
			}
		}
		if !g.admits(uid) || !slots.take(uid) {
			_ = conn.Close()
			continue
		}
		go func() {
			defer slots.release(uid)
			line, err := readRequest(conn)
			if err == nil {
				err = peerErr
			}
			turn.Lock()
			defer turn.Unlock()
			answer(conn, g, priv, uid, line, err, hooks)
		}()
	}
}

// admits reports whether Machine reads anything from this account. Once HQ is
// bound to an account, that is HQ's account, the one Machine runs as, and
// root; others are disconnected. The debug client runs in any account, and
// the owner-presence pairing takes reports from other accounts, so those let
// everyone in. The kernel names the account. File permissions cannot do this:
// giving the socket to HQ's group needs root, and macOS keeps applying an
// access rule to the old account after HQ is removed and set up again.
func (g *Gate) admits(uid int) bool {
	if g.Dir == "" || runtime.GOOS == "windows" || uid == 0 || uid == os.Geteuid() {
		return true
	}
	if debug, err := debugClientEnabled(g.Dir); debug || err != nil {
		return true
	}
	p, err := loadPairing(g.Dir)
	if err != nil || p.OwnerPresenceRequired || !p.AgentDaemonBound {
		return true // verify refuses with the reason
	}
	return uid == p.AgentDaemonUID
}

type peerSlots struct {
	mu   sync.Mutex
	open map[int]int
}

func (p *peerSlots) take(uid int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open[uid] >= peerConns {
		return false
	}
	p.open[uid]++
	return true
}

func (p *peerSlots) release(uid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open[uid]--; p.open[uid] == 0 {
		delete(p.open, uid)
	}
}

func readRequest(conn net.Conn) ([]byte, error) {
	_ = conn.SetDeadline(stage2aConnDeadline(time.Now(), ""))
	return bufio.NewReader(io.LimitReader(conn, maxMessage)).ReadBytes('\n')
}

// answer handles one request, given its line or the error from reading it or
// from identifying the peer, and closes the connection.
func answer(conn net.Conn, g *Gate, priv ed25519.PrivateKey, uid int, line []byte, err error, hooks Hooks) {
	async := false
	defer func() {
		if !async {
			_ = conn.Close()
		}
	}()
	// The time spent waiting for a turn does not count against the request.
	started := time.Now()
	_ = conn.SetDeadline(stage2aConnDeadline(started, ""))
	var res Response
	var requestNonce string
	if err != nil {
		res = refused(diag.DaemonTampered, err.Error())
	} else {
		// The sole unpaired qualification input is received directly from the
		// existing world-reachable Machine socket. Its Darwin kernel peer is
		// checked against the exact live sibling child wrapper by Stage2a.
		var kind struct {
			Verb string `json:"verb"`
		}
		if json.Unmarshal(line, &kind) == nil && kind.Verb == stage2aT03DirectChildWitnessVerb {
			if hooks.Stage2a == nil || g == nil || g.Dir == "" {
				res = refused(diag.DaemonUnimplemented, "protected T03 child witness is unavailable")
			} else if uid < 0 {
				res = refused(diag.DaemonPeerRefused, "protected T03 child witness requires a local peer")
			} else if q, parseErr := members.ParseStage2aT03DirectChildWitnessRequest(line); parseErr != nil {
				res = refused(diag.DaemonUndeclared, "invalid direct T03 child credential witness")
			} else if pairing, pairErr := currentDevicePairing(g.Dir); pairErr != nil ||
				!stage2aT03DirectPairingAllows(pairing, q.HQEpoch) ||
				!dedicatedMembersPlanPeer(pairing.AgentDaemonUID) {
				res = refused(diag.DaemonPeerRefused, "protected T03 child witness requires the current HQ pairing")
			} else if pid, pidErr := stage2aPeerPID(conn); pidErr != nil {
				res = refused(diag.DaemonPeerRefused, "protected T03 child witness requires a kernel peer PID")
			} else {
				res = hooks.reply(Request{Verb: kind.Verb, stage2aT03SiblingWitness: q,
					stage2aEpoch: q.HQEpoch, peerUID: uid, peerPID: pid})
			}
			// This route only ingests a child observation. It never signs a
			// Machine authority response or invokes a protected operation.
			writeStage2aDirectReceipt(conn, res)
			return
		}
		req, id, msg := g.verify(uid, line)
		requestNonce = req.Nonce
		if id != "" {
			res = refused(id, msg)
		} else if req.Verb == "bootstrap" {
			res = bootstrapReply(priv)
		} else if isStage2aVerb(req.Verb) && hooks.Stage2a != nil {
			if stage2aWitnessVerb(req.Verb) {
				req.peerPID, err = stage2aPeerPID(conn)
				if err != nil {
					res = refused(diag.DaemonPeerRefused, "Stage 2a witness requires the measured HQ process")
					writeConnResponse(conn, priv, res, requestNonce)
					return
				}
			}
			if stage2aLongQVerb(req.Verb) {
				// The Q exchange is bounded but may run for two minutes. The
				// accept loop must remain available for HQ's five-second live
				// lease refresh while Q waits for its independent observer.
				async = true
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(stage2aConnDeadline(started, req.Verb))
					unlock, e := lockStage2aPairing(g.Dir, req)
					var response Response
					if e != nil {
						response = refused(diag.DaemonPeerRefused, "Stage 2a requires the current protected HQ pairing")
					} else {
						response = hooks.reply(req)
						_ = unlock()
					}
					writeConnResponse(conn, priv, response, requestNonce)
				}()
				return
			}
			// Cooperative stop may wait for its untrusted R child to exit. Give
			// only the cutoff verbs enough time for a bounded cancel and signature;
			// other Stage 2a requests retain the five-second deadline.
			if req.Verb == stage2aCooperativeStopVerb || req.Verb == stage2aCooperativeAbortVerb {
				_ = conn.SetDeadline(stage2aConnDeadline(started, req.Verb))
			}
			unlock, err := lockStage2aPairing(g.Dir, req)
			if err != nil {
				res = refused(diag.DaemonPeerRefused, "Stage 2a requires the current protected HQ pairing")
			} else {
				defer unlock()
				if req.Verb == stage2aReserveVerb {
					// HQ allows ten seconds after sending a reservation request.
					// Keep the initial read budget distinct from A's local
					// qualification and response budget.
					_ = conn.SetWriteDeadline(time.Now().Add(9 * time.Second))
				}
				res = hooks.reply(req)
			}
		} else if installVerb(req.Verb) {
			// An install runs a package manager and can take minutes. It runs
			// off the accept loop, one at a time, so status and other short
			// requests are still answered while Homebrew works.
			async = true
			go func() {
				defer conn.Close()
				// Queue time behind another install does not count
				// against this one; the read side of the connection is
				// already done.
				installMu.Lock()
				_ = conn.SetDeadline(time.Now().Add(installTimeout))
				response := hooks.reply(req)
				installMu.Unlock()
				writeConnResponse(conn, priv, response, requestNonce)
			}()
			return
		} else if req.Verb == packagesVerb {
			// brew takes seconds to describe what is installed, and a
			// refresh downloads its index, so this also runs off the loop.
			async = true
			go func() {
				defer conn.Close()
				if req.Option == packagesRefresh {
					installMu.Lock()
					defer installMu.Unlock()
				}
				_ = conn.SetDeadline(time.Now().Add(packagesTimeout + 10*time.Second))
				writeConnResponseMax(conn, priv, hooks.reply(req), requestNonce, maxPackagesReply)
			}()
			return
		} else {
			if req.Verb == stage2aCooperativeRecoveryVerb || req.Verb == upgradeVerb ||
				req.Verb == recoveryVerb {
				// A service plan rebuild can inspect the protected HQ signer and
				// release bytes. Keep its response below HQ's ten-second limit.
				_ = conn.SetDeadline(stage2aConnDeadline(started, req.Verb))
			}
			res = hooks.reply(req)
			if req.Verb == deviceVerb && res.OK {
				unlock, err := lockDeviceDelivery(g.Dir, req, res.Body)
				if err != nil {
					res = deviceUnavailable()
				} else {
					defer unlock()
				}
			}
		}
	}
	writeConnResponse(conn, priv, res, requestNonce)
}

func stage2aT03DirectPairingAllows(p Pairing, epoch string) bool {
	return p.HQEpoch != "" && epoch == p.HQEpoch &&
		devicePairAllows(p, p.AgentDaemonUID, p.AgentDaemon)
}

func writeStage2aDirectReceipt(conn net.Conn, res Response) {
	line, err := formatLine(struct {
		OK bool `json:"ok"`
	}{res.OK})
	if err == nil {
		_, _ = conn.Write(line)
	}
}

func writeConnResponse(conn net.Conn, priv ed25519.PrivateKey, res Response, requestNonce string) {
	writeConnResponseMax(conn, priv, res, requestNonce, maxMessage)
}

func writeConnResponseMax(conn net.Conn, priv ed25519.PrivateKey, res Response, requestNonce string, limit int) {
	res.RequestNonce = requestNonce
	res.Timestamp = time.Now().Unix()
	nonce, nerr := newNonce()
	if nerr == nil {
		res.Nonce = nonce
	}
	if priv != nil {
		signResponse(priv, &res)
	}
	body, merr := formatLineMax(res, limit)
	if merr == nil {
		_, _ = conn.Write(body)
	}
}

func stage2aConnDeadline(started time.Time, verb string) time.Time {
	if stage2aLongQVerb(verb) {
		return started.Add(130 * time.Second)
	}
	if verb == stage2aCooperativeStopVerb || verb == stage2aCooperativeAbortVerb ||
		verb == stage2aCooperativeRecoveryVerb || verb == upgradeVerb || verb == recoveryVerb {
		return started.Add(9 * time.Second)
	}
	return started.Add(5 * time.Second)
}

func stage2aLongQVerb(verb string) bool {
	return verb == stage2aCooperativeQBeginVerb || verb == stage2aCooperativeQFinishVerb
}

// Hooks supplies the read-only bodies for status and receipts and the
// catalog plan and apply actions. A nil function keeps the previous
// placeholder for status and refuses the other verbs.
type Hooks struct {
	Status   func() (string, []byte, error)
	Receipts func() ([]byte, error)
	Plan     func(name, option, target string) (string, string)
	Apply    func(planID, name, option, target, soul, harness, session string) string
	Update   func(name, soul, harness, session string) (string, string)
	Catalog  func(req Request) (string, string, string)
	// Defaults reads or writes one macOS user default (defaults.go).
	Defaults func(req Request) Response
	// Relaunch restarts the Dock or Finder (relaunch.go).
	Relaunch func(req Request) Response
	// Packages lists installed Homebrew packages (packages.go).
	Packages func(req Request) Response
	// Reason returns and clears why the apply that just ran failed.
	Reason func() string
	// MembersPlans lists or fetches fixed saved plans from the prefix owner's store.
	MembersPlans    func(option, id string) ([]byte, error)
	ServiceRecovery func(Request) Response
	HQDevice        func(Request) Response
	Stage2a         func(Request) Response
	// ApproveMembers records the approval of a member accounts plan and
	// returns the approval as the response body. It runs nothing.
	ApproveMembers func(planID, digest string) ([]byte, string, string)
	OnReceipt      func()
}

func (h Hooks) reply(req Request) Response {
	switch req.Verb {
	case "status":
		if h.Status == nil {
			return Response{OK: true, State: "idle"}
		}
		state, body, err := h.Status()
		if err != nil {
			return refused(diag.DaemonStatusFailed, "status could not be read")
		}
		return Response{OK: true, State: state, Body: body}
	case "receipts":
		if h.Receipts == nil {
			return refused(diag.DaemonUnimplemented, "receipts is not served yet")
		}
		body, err := h.Receipts()
		if err != nil {
			return refused(diag.DaemonStatusFailed, "receipts could not be read")
		}
		return Response{OK: true, State: "listed", Body: body}
	case "plan":
		if h.Plan == nil {
			return refused(diag.DaemonUnimplemented, "plan is not served yet")
		}
		id, diagID := h.Plan(req.Name, req.Option, req.Target)
		if diagID != "" {
			return refused(diagID, "selection is not a pinned catalog item")
		}
		return Response{OK: true, State: "saved", Message: id}
	case "apply":
		if h.Apply == nil {
			return refused(diag.DaemonUnimplemented, "apply is not served yet")
		}
		if diagID := h.Apply(req.PlanID, req.Name, req.Option, req.Target, req.Soul, req.Harness, req.SessionID); diagID != "" {
			msg := "saved plan was not applied"
			if h.Reason != nil {
				if why := h.Reason(); why != "" {
					msg += ": " + why
				}
			}
			return refused(diagID, msg)
		}
		if h.OnReceipt != nil {
			h.OnReceipt()
		}
		return Response{OK: true, State: "applied", Message: req.PlanID}
	case "update":
		if h.Update == nil {
			return refused(diag.DaemonUnimplemented, "update is not served yet")
		}
		ids, diagID := h.Update(req.Name, req.Soul, req.Harness, req.SessionID)
		if diagID != "" {
			return refused(diagID, "flavor was not updated")
		}
		if h.OnReceipt != nil {
			h.OnReceipt()
		}
		return Response{OK: true, State: "updated", Message: ids}
	case defaultsVerb:
		if h.Defaults == nil {
			return refused(diag.DaemonUnimplemented, "defaults is only served on macOS")
		}
		return h.Defaults(req)
	case relaunchVerb:
		if h.Relaunch == nil {
			return refused(diag.DaemonUnimplemented, "relaunch is only served on macOS")
		}
		return h.Relaunch(req)
	case packagesVerb:
		if h.Packages == nil {
			return refused(diag.DaemonUnimplemented, "packages is not served yet")
		}
		return h.Packages(req)
	case "catalog":
		if h.Catalog == nil {
			return refused(diag.DaemonUnimplemented, "catalog is not served yet")
		}
		state, message, diagID := h.Catalog(req)
		if diagID != "" {
			return refused(diagID, message)
		}
		return Response{OK: true, State: state, Message: message}
	case deviceVerb:
		if h.HQDevice == nil {
			return deviceUnavailable()
		}
		return h.HQDevice(req)
	case stage2aReserveVerb, stage2aExecVerb, stage2aVerifyBVerb, stage2aLookupVerb, stage2aListVerb, stage2aPrepareBVerb, stage2aStopVerb, stage2aFinalizeBVerb, stage2aLiveVerb, stage2aT03PositiveVerb, stage2aT03PrewriteVerb, stage2aT03ReadyVerb, stage2aT03CompleteVerb, stage2aT03SiblingWitnessVerb, stage2aT03DirectChildWitnessVerb, stage2aProviderVerb, stage2aChildReadyVerb, stage2aHelloStartVerb, stage2aHelloFinalizeVerb, stage2aHelloAbortVerb, stage2aPeerRoleVerb, stage2aCooperativeReserveVerb, stage2aCooperativeReserveResultVerb, stage2aCooperativeAttachVerb, stage2aCooperativeStopVerb, stage2aCooperativeProjectionVerb, stage2aCooperativeProviderVerb, stage2aCooperativeLookupVerb, stage2aCooperativeLiveVerb, stage2aCooperativeAbortVerb, stage2aCooperativeQBeginVerb, stage2aCooperativeQFinishVerb, stage2aCooperativeQWitnessBeginVerb, stage2aCooperativeQWitnessFinishVerb:
		if h.Stage2a == nil {
			return refused(diag.DaemonUnimplemented, "Stage 2a reserve authority is unavailable")
		}
		return h.Stage2a(req)
	case recoveryVerb, upgradeVerb, harnessAccountsVerb, soulRunnerAccountsVerb, soulBridgeAccountsVerb, harnessInstallVerb, harnessRetireVerb, harnessQualificationVerb, members.SoulProtectedLaunchInstallPurpose, members.SoulProtectedLaunchRetirePurpose, members.SoulCooperativeLaunchInstallPurpose, stage2aCooperativeRecoveryVerb:
		if h.ServiceRecovery == nil {
			return refused(diag.DaemonUnimplemented, "service recovery is unavailable")
		}
		return h.ServiceRecovery(req)
	case membersPlansVerb:
		if h.MembersPlans == nil {
			return refused(diag.DaemonUnimplemented, "members-plans is not available")
		}
		body, err := h.MembersPlans(req.Option, req.PlanID)
		if err != nil {
			return refused(diag.MembersPlanFailed, "the requested members plans could not be read")
		}
		state := "listed"
		if req.Option == "get" {
			state = "found"
		}
		return Response{OK: true, State: state, Body: body}
	case approveMembersVerb:
		if h.ApproveMembers == nil {
			return refused(diag.DaemonUnimplemented, "approve-members is not served yet")
		}
		body, diagID, message := h.ApproveMembers(req.PlanID, req.PlanDigest)
		if diagID != "" {
			return refused(diagID, message)
		}
		return Response{OK: true, State: "approved", Message: req.PlanID, Body: body}
	default:
		return refused(diag.DaemonUnimplemented, req.Verb+" is not served yet")
	}
}

func bootstrapReply(priv ed25519.PrivateKey) Response {
	if priv == nil {
		return refused(diag.DaemonStatusFailed, "daemon key is missing")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return refused(diag.DaemonStatusFailed, "daemon key is not ed25519")
	}
	body, err := json.Marshal(struct {
		PublicKey string `json:"public_key"`
	}{PublicKey: hex.EncodeToString(pub)})
	if err != nil {
		return refused(diag.DaemonStatusFailed, "daemon public key could not be encoded")
	}
	return Response{OK: true, State: "enrolled", Body: body}
}

func responsePayload(res Response) []byte {
	return []byte(strings.Join([]string{
		strconv.FormatBool(res.OK), res.Diagnostic, res.Message, res.State, string(res.Body),
		strconv.FormatInt(res.Timestamp, 10), res.Nonce, res.RequestNonce,
	}, "\n"))
}

// VerifyResponse checks the daemon's signature over a response.
func VerifyResponse(pub ed25519.PublicKey, res Response) bool {
	sig, err := base64.StdEncoding.DecodeString(res.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, responsePayload(res), sig)
}
