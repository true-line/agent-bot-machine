---
status: active
overview: v1 step 1 of the owner statement. Machine holds secrets three ways (file, keychain, Secure Enclave) and runs as a LaunchDaemon in the system launchd domain, with the user-account CLI as its shim.
related_prs: []
---

# Machine step 1: secrets and the system daemon

## Intent

The owner statement (agent-bot-platform `docs/00-governance/owner-statement.md`)
sets step 1 as done when Machine installs on one Mac, holds secrets as a file,
in the keychain and with the Secure Enclave, and runs one Homebrew install on
request. Machine is the privileged local daemon, and the user account has at
most a shim executable. A clean-install check of v0.12.7 found no secret
command and Machine running as a per-user LaunchAgent.

## Target

- `managed-machine secret put|get|delete|list NAME --store file|keychain|enclave`
  (`internal/secret`). Values are 1 to 65536 bytes on stdin; get writes the
  raw value to stdout.
  - file: `~/.config/agent-machine/secrets/NAME`, directory 0700, file 0600,
    owned by the caller. Wider modes, other owners and symlinks are refused.
  - keychain: Machine's own file keychain `secrets.keychain-db` beside its
    state, service `ai.true-line.agent-bot-machine.secret`, account NAME. The
    item ACL trusts only the Machine executable (the daemon.key code path).
  - enclave: `agent-bot-keyd enclave-seal` creates a new Secure Enclave P-256
    key-agreement key per secret, derives an AES-GCM key by ECDH with a
    one-use software key and HKDF-SHA256, and returns
    `ABMS1 | u16 len | enclave key reference | ephemeral point | GCM box`.
    Machine stores the blob 0600 in `enclave-secrets/`. `enclave-open`
    reverses it. The blob opens only on the Mac that sealed it.
  - Agent accounts and agent sessions are refused (`Caller.RefuseClient`).
- `sudo managed-machine system-daemon install|uninstall`, `system-daemon status`.
  install writes `/Library/LaunchDaemons/ai.true-line.agent-bot-machine.plist`
  (root:wheel 0644) with `UserName` set to the Homebrew prefix owner, boots
  out and removes the per-user LaunchAgent and the LaunchDaemon of releases up
  to v0.12.14 (`dev.qwts.agent-machine`), then bootstraps and kickstarts
  `system/ai.true-line.agent-bot-machine`, without killing the process the load just
  started. The job runs as the prefix owner, never
  root, because Homebrew refuses root. The program path is the Homebrew `opt`
  link so upgrades keep working. keyd stays a per-user LaunchAgent. While the
  LaunchDaemon exists, `daemon install|start|stop|uninstall` refuse and
  `daemon status` reports `scope=system`.
- `managed-machine uninstall --all` (`internal/purge`) removes everything
  Machine and the pilot HQ leave on the Mac outside software installed on
  request. It names the secrets it destroys and asks first, runs its root step
  as `sudo managed-machine system-daemon purge`, and removes the Machine
  formula last so a failed run can be repeated. It then withdraws Homebrew's
  trust in the tap, which `install.sh` asked for and `brew untap` keeps, and
  deletes the crash reports macOS filed for Machine's programs. HQ's login
  helper, a LaunchAgent, is stopped for every account signed in to the
  desktop. After a plain
  `brew uninstall`, the LaunchDaemon's `KeepAlive` path condition and the
  service's own check stop Machine within about a minute.
- The user-account `managed-machine` CLI is the shim: it reaches the daemon
  over the existing signed local socket.

## Acceptance

- On a Mac: put, get and delete round-trip for each store; the file store
  shows 0700/0600; enclave reports the Secure Enclave as unavailable in a VM.
- After `sudo managed-machine system-daemon install`, `launchctl print
  system/ai.true-line.agent-bot-machine` shows the job running as the prefix owner,
  it survives logout and reboot, and `managed-machine daemon status` reports
  `scope=system` and `channel=signed`.
- `tests/fixtures/complete-uninstall.sh` compares a macOS runner before
  installation and after `uninstall --all`: twice in a row, and after a plain
  `brew uninstall`. No path, account, launchd job, keychain or keychain item
  of Machine or HQ remains, and Homebrew no longer trusts the tap. A unit
  test covers which crash reports are removed. The same comparison also runs
  through `tests/fixtures/as-separate-homebrew-admin.sh`: Homebrew belongs to
  an administrator who only uses a terminal and never signs in to the desktop.

## Replay

Tested so far: Go unit tests on Linux; darwin cross-vet; a Tart VM run of the
file and keychain stores (pass, unsigned build). Not yet tested: the enclave
store on real Apple silicon with a signed keyd, and the LaunchDaemon install.
Post-v1: daemon-mediated secret access for agent accounts, Linux and Windows.
