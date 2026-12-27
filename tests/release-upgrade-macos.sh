#!/bin/bash
# Disposable runner only. Upgrade a Mac that runs the published Machine and HQ
# to a new signed Machine, the way a person does, then remove everything.
#   tests/release-upgrade-macos.sh managed-machine_X.Y.Z_darwin_arm64.tar.gz
# Version cut runs this with the signed draft before it tags a release. The
# archive's own version may already be published, to try this script.
set -euo pipefail
[[ "$#" == 1 && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "$(uname -sm)" == 'Darwin arm64' && "$(id -u)" != 0 &&
   "$(stat -f %u /opt/homebrew)" == "$(id -u)" ]] || exit 1
root="$(cd "$(dirname "$0")/.." && pwd)"
archive="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[[ "$(basename "$archive")" =~ ^managed-machine_([0-9]+\.[0-9]+\.[0-9]+)_darwin_arm64\.tar\.gz$ ]] || exit 1
version="${BASH_REMATCH[1]}"
prefix=/opt/homebrew
mm=$prefix/bin/managed-machine
hq=$prefix/bin/agent-bot-hq
tap=true-line/agent-bot-machine
# An upgrade leaves the old version installed, as with install.sh. A complete
# removal has to take it too.
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1 PATH="$prefix/bin:$PATH"
work="$(mktemp -d)"
trap 'code=$?; [[ $code == 0 ]] || { sudo launchctl list | grep -E "agent-?(bot|machine)"; ls -l /Library/LaunchDaemons; } || true; rm -rf "$work"; exit $code' EXIT
step() { echo "--- $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ours() {
    {
        sudo find /Library /private/etc /private/tmp /private/var "$HOME" "$prefix" \
            \( -path "$HOME/work" -o -path "$HOME/src" -o -path "$HOME/go" -o -path "$HOME/.cargo" -o -path "$HOME/.rustup" -o -path /private/var/folders \
               -o -path /private/var/db/uuidtext -o -path /private/var/db/diagnostics -o -path "$prefix/Library/Homebrew" \) -prune -o -print 2>/dev/null
        dscl . -list /Users; dscl . -list /Groups
        sudo launchctl list | awk '{print $3}'; launchctl list | awk '{print $3}'
        security list-keychains -d user
    } | grep -Ei 'agent-?bot|agent-machine|managed-machine|true-line|keyd' | sort -u || true
}
machine_jobs() { sudo launchctl list | awk '$3 == "dev.qwts.agent-machine" || $3 == "ai.true-line.agent-bot-machine" { print $3 }'; }
check() {
    [[ "$(machine_jobs)" == "$1" ]] || fail "expected only the service $1, found: $(machine_jobs)"
    sudo launchctl print "system/$1" | grep -q 'state = running' || fail "$1 does not run"
    [[ "$("$mm" secret get ci-file)" == 'file secret' ]] || fail 'the file secret is not readable'
    [[ "$("$mm" secret get ci-keychain --store keychain)" == 'keychain secret' ]] || fail 'the keychain secret is not readable'
    (cd / && sudo -u _agent-bot-hq -H "$hq" machine status --json) | jq -e '.machine.state == "reported"' || fail 'HQ and Machine are not paired'
}
ours > "$work/before"

step 'Install and set up the published packages'
curl --proto '=https' --proto-redir '=https' -fsSL "https://raw.githubusercontent.com/$tap/main/install.sh" -o "$work/install.sh"
/bin/bash "$work/install.sh"
brew install "$tap/agent-bot-hq"
"$hq" setup --json | jq -e '.machine == "reported"'
brew list --versions managed-machine agent-bot-hq
printf 'file secret' | "$mm" secret put ci-file --store file
printf 'keychain secret' | "$mm" secret put ci-keychain --store keychain
old="$(machine_jobs)"
check "$old"

step "Upgrade Machine to the signed $version"
installed="$(brew list --versions managed-machine | awk '{print $2}')"
formula_version="$version"
[[ "$installed" != "$version" ]] || formula_version="$version.1"
formula="$(brew --repository "$tap")/Formula/managed-machine.rb"
# Homebrew can't clone the shallow, detached checkout of a workflow.
mkdir "$work/source"
git -C "$root" archive HEAD | tar -x -C "$work/source"
git -C "$work/source" init -q
git -C "$work/source" add -A -f
git -C "$work/source" -c user.name=ci -c user.email=ci@invalid -c commit.gpgsign=false commit -qm 'The release under test'
git -C "$work/source" tag "v$version"
python3 -I - "$root" "$archive" "$formula_version" "$work/source" "$version" "$formula" <<'PY'
import hashlib, pathlib, re, sys
root, archive, version, source, tag, out = sys.argv[1:]
text = pathlib.Path(root, "Formula/managed-machine.rb").read_text()
digest = hashlib.sha256(pathlib.Path(archive).read_bytes()).hexdigest()
for old, new in (
    (r'url "https://github\.com/true-line/agent-bot-machine\.git",\n(\s+)using: :git,\n\s+tag:\s+"[^"]+"',
     rf'url "file://{source}",\n\1using: :git,\n\1tag:   "v{tag}"'),
    (r'^  version "[^"]+"', f'  version "{version}"'),
    (r'url "https://github\.com/[^"]+_darwin_arm64\.tar\.gz"\n(\s+)sha256 "[0-9a-f]{64}"',
     rf'url "file://{archive}"\n\1sha256 "{digest}"'),
):
    text, n = re.subn(old, new, text, flags=re.M)
    if n != 1:
        raise SystemExit(f"the formula has changed: {old} matches {n} times")
pathlib.Path(out).write_text(text)
PY
brew upgrade --formula "$tap/managed-machine"
brew list --versions managed-machine | grep -F "$formula_version"
[[ "$("$mm" --version)" == "$version" ]] || fail 'the new program is not installed'

step 'The running service survives the upgrade until setup runs'
check "$old"

step 'Setup moves to the new version'
"$hq" setup --json | jq -e '.machine == "reported"'
tar -tzf "$archive" > "$work/files"
if grep -q '^Agent-Bot Machine\.app/' "$work/files"; then new=ai.true-line.agent-bot-machine; else new=dev.qwts.agent-machine; fi
check "$new"
"$hq" setup --json | jq -e '.machine == "reported"'
check "$new"

step 'Remove everything'
# Up to v0.12.14, which has no app, Machine refuses while an old version is left.
[[ "$new" == ai.true-line.agent-bot-machine ]] || brew cleanup managed-machine
"$mm" uninstall --all --yes
ours > "$work/after"
if comm -13 "$work/before" "$work/after" | grep .; then fail 'the removal left something behind'; fi
echo "PASS: $installed upgrades to the signed $version, and is removed completely"
