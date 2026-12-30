#!/bin/bash
# Disposable runner only. Install Machine with its LaunchDaemon, the HQ
# account and secrets, remove everything, and compare the Mac with how it was
# before. Runs twice, because a removal must also allow a clean reinstall.
set -euo pipefail
[[ "$#" == 1 && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${MM_KEYD_CUSTODY_TEST:-}" == 1 && "$(id -u)" != 0 ]] || exit 1
source_tap=$1
prefix=/opt/homebrew
brew=$prefix/bin/brew
mm=$prefix/bin/managed-machine
tap=true-line/agent-bot-machine
label=ai.true-line.agent-bot-machine
old_label=dev.qwts.agent-machine
app='/Library/Application Support/agent-bot-machine/Agent-Bot Machine.app'
app_id=ai.true-line.agent-bot-machine.app
hq=ai.true-line.agent-bot-hq-core
session=ai.true-line.agent-bot-hq-session
desktop="$(stat -f %u /dev/console)"
hq_code='/Library/Application Support/agent-bot-hq'
work="$(mktemp -d)"
trap 'sudo launchctl print system/$label 2>/dev/null | head -40 || true; rm -rf "$work"' EXIT
step() { echo "--- $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# Everything a removal must put back: files in the places Machine and HQ
# write, accounts, groups, launchd jobs, keychains and keychain items.
snapshot() {
    {
        sudo find /Library /usr/local /private/etc /private/tmp /private/var /Users/Shared "$HOME" "$prefix" \
            \( -path "$HOME/work" -o -path "$work" -o -path /private/var/folders -o -path /private/var/db/uuidtext \
               -o -path /private/var/db/diagnostics -o -path "$HOME/go" -o -path "$HOME/Library/Caches/go-build" \
               -o -path "$prefix/Library" \) -prune -o -print 2>/dev/null
        find "$prefix/Library/Taps" -maxdepth 2
        sudo find /private/var/folders -maxdepth 2
        dscl . -list /Users | sed 's/^/user /'
        dscl . -list /Groups | sed 's/^/group /'
        sudo launchctl list | awk '{print "system job " $3}'
        launchctl list | awk '{print "user job " $3}'
        security list-keychains -d user | sed 's/^ */keychain /'
        security default-keychain -d user | sed 's/^ */default keychain /'
        security dump-keychain "$(security default-keychain -d user | tr -d ' "')" | grep '"svce"' | sort -u | sed 's/^ */item /' || true
    } | sort -u > "$1"
}
# What macOS knows about apps in the desktop login, where it looks up the name
# of a background service.
lsregister() {
    sudo launchctl asuser "$desktop" sudo -u "#$desktop" \
        /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister "$@"
}
app_known() {
    lsregister -dump > "$work/apps"
    grep -q "$app_id" "$work/apps"
}
# Releases up to v0.12.14 ran the LaunchDaemon under the per-user agent's
# label. An install must replace that job, or two services share the socket.
add_old_daemon() {
    sudo tee "/Library/LaunchDaemons/$old_label.plist" >/dev/null <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$old_label</string>
<key>ProgramArguments</key><array><string>/bin/sleep</string><string>100000</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
PLIST
    sudo launchctl bootstrap system "/Library/LaunchDaemons/$old_label.plist"
}
# The service as a release up to v0.12.14 left it: the same program, under the
# old label and without the app's name.
to_old_daemon() {
    sudo cp "/Library/LaunchDaemons/$label.plist" "$work/old.plist"
    sudo plutil -replace Label -string "$old_label" "$work/old.plist"
    sudo plutil -remove AssociatedBundleIdentifiers "$work/old.plist"
    sudo launchctl bootout "system/$label"
    for ((i=0;i<100;i++)); do sudo launchctl print "system/$label" >/dev/null 2>&1 || break; sleep 0.1; done
    lsregister -u "$app"
    sudo rm -rf "/Library/LaunchDaemons/$label.plist" "$(dirname "$app")"
    sudo install -o root -g wheel -m 0644 "$work/old.plist" "/Library/LaunchDaemons/$old_label.plist"
    sudo launchctl bootstrap system "/Library/LaunchDaemons/$old_label.plist"
}
still_paired() {
    wait_for answers _agent-bot-hq
    if answers nobody; then fail 'Machine answers an unrelated account'; fi
    [[ "$("$mm" secret get ci-file)" == 'file secret' ]] || fail 'the file secret is lost'
    [[ "$("$mm" secret get ci-keychain --store keychain)" == 'keychain secret' ]] || fail 'the keychain secret is lost'
}
check_name() {
    [[ ! -e "/Library/LaunchDaemons/$old_label.plist" ]] || fail 'the old LaunchDaemon is still there'
    if sudo launchctl print "system/$old_label" >/dev/null 2>&1; then fail 'the old service still runs'; fi
    [[ "$(plutil -extract AssociatedBundleIdentifiers raw "/Library/LaunchDaemons/$label.plist")" == "$app_id" ]] || fail 'the service does not name its app'
    [[ "$(stat -f %Su "$app")" == root ]] || fail 'root does not own the app'
    codesign --verify --strict "$app"
    app_known || fail 'macOS does not know the app in the desktop login'
}
compare() {
    if app_known; then fail 'macOS still knows the app'; fi
    if sudo launchctl print "gui/$desktop/$session" >/dev/null 2>&1; then fail 'the login helper still runs'; fi
    if trusted; then fail 'Homebrew still trusts the tap'; fi
    comm -13 "$work/before" "$1" > "$work/new"
    # Anything that names Machine, HQ or keyd is ours.
    if grep -Ei 'agent-?bot|agent-machine|managed-machine|true-line|keyd' "$work/new" > "$work/left"; then
        cat "$work/left"; fail 'the removal left something behind'
    fi
    # macOS rewrites most of ~/Library, /private/var and /private/tmp at any
    # time. In ~/Library, look only where a removal deletes things.
    comm -23 "$work/before" "$1" | awk '
        /^(system|user) job / || /^\/private\/(var|tmp|etc\/cups\/certs)/ { next }
        # macOS writes a crash or usage report under a hidden name first.
        /^\/Library\/Logs\/DiagnosticReports\// { next }
        /^\/Users\/[^\/]*\/Library\// && !/^\/Users\/[^\/]*\/Library\/(LaunchAgents|Keychains)\// { next }
        /\/com\.apple\./ { next }
        { print }' > "$work/lost"
    echo "other new paths, for review:"; grep -Ev '^((system|user) job )' "$work/new" | head -60 || true
    if [[ -s "$work/lost" ]]; then head -40 "$work/lost"; fail 'the removal took something that was there before'; fi
}
wait_for() {
    local i
    for ((i=0;i<200;i++)); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.1; done
    fail "timed out waiting for: $*"
}
running() { sudo launchctl print "system/$label" > "$work/job" && grep -q 'state = running' "$work/job"; }
# install.sh trusts the tap by its public URL where Homebrew asks for that.
if "$brew" commands --quiet | grep -qx trust; then has_trust=true; else has_trust=false; fi
trusted() { { grep -rl true-line/agent-bot-machine "$HOME/.homebrew" "${XDG_CONFIG_HOME:-$HOME/.config}/homebrew" 2>/dev/null || true; } | grep .; }
# Once HQ is paired, Machine answers HQ's account and disconnects unrelated
# ones, also after it restarts, and when HQ's account is created again.
check_channel() {
    local key
    answers() { (cd / && printf '{}\n' | sudo -u "$1" /usr/bin/nc -U "$prefix/var/agent-machine/daemon.sock" 2>/dev/null) | grep -q MM_DAEMON; }
    answers nobody || fail 'found no answer to compare with before pairing'
    key="$(openssl rand -hex 32)"
    "$mm" daemon pair --client agent-daemon --enroll "$key" \
        --fingerprint "$(printf %s "$key" | xxd -r -p | shasum -a 256 | cut -d' ' -f1)" --json
    answers _agent-bot-hq || fail 'Machine does not answer the paired account'
    if answers nobody; then fail 'Machine answers an unrelated account'; fi
    sudo launchctl kickstart -k "system/$label"
    wait_for answers _agent-bot-hq
    if answers nobody; then fail 'Machine answers an unrelated account after a restart'; fi
}
install_all() {
    if [[ "$has_trust" == true ]]; then
        "$brew" trust https://github.com/true-line/agent-bot-machine.git
        trusted >/dev/null || fail 'found no trust record to check'
    fi
    "$brew" install --formula "$tap/managed-machine"
    "$mm" daemon install
    add_old_daemon
    sudo "$mm" system-daemon install
    check_name
    # Installing again is how an upgrade restarts the service.
    sudo "$mm" system-daemon install
    check_name
    wait_for running
    wait_for test -S "$prefix/var/agent-machine/daemon.sock"
    plan="$("$mm" members plan --json | jq -r '.. | .plan_id? // empty' | head -1)"
    sudo "$mm" members apply "$plan" --admin --json
    check_channel
    printf 'file secret' | "$mm" secret put ci-file --store file
    printf 'keychain secret' | "$mm" secret put ci-keychain --store keychain
    # Stands in for "agent-bot-hq service install": same paths and account.
    sudo mkdir -p "$hq_code/core"
    sudo tee "/Library/LaunchDaemons/$hq.plist" >/dev/null <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$hq</string>
<key>UserName</key><string>_agent-bot-hq</string>
<key>ProgramArguments</key><array><string>/bin/sleep</string><string>100000</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
PLIST
    sudo launchctl bootstrap system "/Library/LaunchDaemons/$hq.plist"
    # HQ's login helper, loaded for whoever is signed in to the desktop.
    sudo mkdir -p /var/agent-bot-hq-session
    sudo tee "/Library/LaunchAgents/$session.plist" >/dev/null <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$session</string>
<key>ProgramArguments</key><array><string>/bin/sleep</string><string>100000</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
PLIST
    sudo launchctl bootstrap "gui/$desktop" "/Library/LaunchAgents/$session.plist"
    sudo -u _agent-bot-hq defaults read -g AppleLocale >/dev/null 2>&1 || true
}

rm -rf "$HOME/Library/Caches/Homebrew/downloads/"*managed-machine* "$HOME/Library/Caches/Homebrew/managed-machine--"*
snapshot "$work/before"
for round in first second; do
    step "$round round: install"
    "$brew" tap "$tap" "file://$source_tap"
    install_all

    step 'the wrong answer changes nothing'
    if echo no | "$mm" uninstall --all 2> "$work/warning"; then fail 'removed without agreement'; fi
    cat "$work/warning"
    grep -q 'ci-file (file)' "$work/warning" || fail 'the warning does not name the file secret'
    grep -q 'ci-keychain (keychain)' "$work/warning" || fail 'the warning does not name the keychain secret'
    sudo launchctl print "system/$label" >/dev/null || fail 'the service stopped without agreement'

    # The first round removes only the new service. The second one also has the
    # old service, and an older version that an upgrade left installed.
    if [[ "$round" == second ]]; then
        add_old_daemon
        cp -R "$(cd "$prefix/opt/managed-machine" && pwd -P)" "$prefix/Cellar/managed-machine/0.0.1"
    fi
    step "$round round: remove everything"
    echo remove | "$mm" uninstall --all --json
    snapshot "$work/after"
    compare "$work/after"
done

step 'after an upgrade the old service keeps working until an install replaces it'
"$brew" tap "$tap" "file://$source_tap"
install_all
to_old_daemon
still_paired
"$mm" system-daemon status --json | grep -q running || fail 'the status misses the old service'
if "$mm" daemon install > "$work/refusal" 2>&1; then fail 'installed a second service'; fi
grep -q 'brew upgrade agent-bot-hq' "$work/refusal" || fail 'the refusal does not say to upgrade HQ'
sudo "$mm" system-daemon install
check_name
wait_for running
still_paired

step 'the removal also works with only the old service'
to_old_daemon
still_paired
"$mm" uninstall --all --yes
snapshot "$work/after"
compare "$work/after"

step 'an install says how to go on from what an older one left, and then does'
"$brew" tap "$tap" "file://$source_tap"
if [[ "$has_trust" == true ]]; then "$brew" trust https://github.com/true-line/agent-bot-machine.git; fi
"$brew" install --formula "$tap/managed-machine"
channel=$prefix/var/agent-machine
mkdir -p "$channel"
openssl rand 32 > "$channel/daemon.pub"
cp "$channel/daemon.pub" "$work/old.pub"
if "$mm" daemon install > "$work/refusal" 2>&1; then fail 'took over the published key without being told'; fi
grep -F 'daemon install --new-identity' "$work/refusal" || { cat "$work/refusal"; fail 'the refusal does not say how to go on'; }
cmp "$channel/daemon.pub" "$work/old.pub" || fail 'the refusal changed the published key'
"$mm" daemon install --new-identity
sudo "$mm" system-daemon install
wait_for running
wait_for test -S "$channel/daemon.sock"
if cmp -s "$channel/daemon.pub" "$work/old.pub"; then fail 'the old key is still published'; fi
cmp "$channel"/daemon.pub.retired-* "$work/old.pub" || fail 'the old key was not kept'
apply_plan() {
    plan="$("$mm" members plan --json | jq -r '.. | .plan_id? // empty' | head -1)"
    sudo "$mm" members apply "$plan" --admin --json
}
says_how() {
    if apply_plan > "$work/refusal" 2>&1; then fail "made the HQ account over an old $1"; fi
    grep -F 'agent-bot-hq service purge' "$work/refusal" || { cat "$work/refusal"; fail "the refusal does not say how to clear the $1"; }
}
sudo dscl . -create /Groups/_agent-bot-hq
# macOS refuses an id that another group has.
gid=399
while dscl . -list /Groups PrimaryGroupID | awk -v id="$gid" '$NF == id { used = 1 } END { exit !used }'; do gid=$((gid - 1)); done
sudo dscl . -create /Groups/_agent-bot-hq PrimaryGroupID "$gid"
sudo dscl . -create /Groups/_agent-bot-hq RealName 'Agent Bot HQ'
says_how group
sudo dscl . -delete /Groups/_agent-bot-hq
sudo mkdir -m 0700 /var/agent-bot-hq
says_how home
if dscl . -read /Groups/_agent-bot-hq >/dev/null 2>&1; then fail 'the refused account left its group'; fi
sudo rmdir /var/agent-bot-hq
apply_plan
"$mm" uninstall --all --yes
snapshot "$work/after"
compare "$work/after"

step 'a plain brew uninstall stops the service, and a reinstall can finish the removal'
"$brew" tap "$tap" "file://$source_tap"
install_all
pid="$(sudo launchctl print "system/$label" | awk '/^\tpid = /{print $3}')"
"$brew" uninstall managed-machine
for ((i=0;i<90;i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
if kill -0 "$pid" 2>/dev/null; then fail 'Machine kept running after brew uninstall'; fi
"$brew" install --formula "$tap/managed-machine"
"$mm" uninstall --all --yes
snapshot "$work/after"
compare "$work/after"
echo 'PASS: complete removal left nothing of Machine or HQ, twice, and after a plain brew uninstall'
