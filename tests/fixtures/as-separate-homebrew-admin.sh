#!/bin/bash
# Disposable runner only. Give Homebrew to a new administrator who is not
# signed in to the desktop, then run a command from this checkout as that
# account through "su -", as a person does from their own Terminal.
set -euo pipefail
[[ "$#" -gt 0 && "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "$(id -u)" != 0 && "$(stat -f %u /opt/homebrew)" == "$(id -u)" ]] || exit 1
admin=brewadmin
home=/Users/$admin
sudo sysadminctl -addUser "$admin" -fullName 'Homebrew owner' -password "$(uuidgen)" -admin
echo "$admin ALL=(ALL) NOPASSWD: ALL" | sudo tee "/etc/sudoers.d/$admin" >/dev/null
[[ -d "$home" ]] || sudo createhomedir -c -u "$admin" >/dev/null
sudo chown -R "$admin:admin" /opt/homebrew
root="$(git rev-parse --show-toplevel)"
sudo cp -R "$root" "$home/src"
sudo chown -R "$admin:staff" "$home/src"
# rustup writes to its own directory, so the account gets a copy of it.
if [[ -d "$HOME/.rustup" ]]; then
    sudo cp -cR "$HOME/.rustup" "$home/.rustup"
    sudo chown -R "$admin:staff" "$home/.rustup"
fi
chmod o+x "$HOME"
chmod -R o+rX "$HOME/hostedtoolcache"
tools="$(dirname "$(command -v go)"):$(dirname "$(command -v cargo)")"
run="$(mktemp /private/tmp/separate-admin.XXXXXX)"
trap 'sudo rm -f "$run"' EXIT
{
    echo 'set -euo pipefail'
    printf 'export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_SHA=%q PATH=%q\n' \
        "$GITHUB_SHA" "$tools:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    cat <<'PROBE'
cd "$HOME/src"
mkdir -p "$HOME/Library/Keychains"
security create-keychain -p '' "$HOME/Library/Keychains/login.keychain-db"
security default-keychain -d user -s "$HOME/Library/Keychains/login.keychain-db"
[[ "$(stat -f %u /dev/console)" != "$(id -u)" ]] || { echo 'this account is signed in to the desktop' >&2; exit 1; }
for target in "gui/$(id -u)" "gui/$(id -u)/dev.qwts.agent-machine" "user/$(id -u)/dev.qwts.agent-machine"; do
    code=0; out="$(launchctl print "$target" 2>&1 >/dev/null)" || code=$?
    echo "launchctl print ${target%%/*} exits $code: $out"
done
PROBE
    printf '%q ' "$@"
} > "$run"
chmod 0644 "$run"
sudo su - "$admin" -c "/bin/bash $run"
