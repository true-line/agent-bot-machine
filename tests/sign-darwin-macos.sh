#!/bin/bash
# Disposable runner only. Run the release's signing script with a throwaway
# certificate, so that only Apple's own checks are new when a release runs it.
# Stand-ins: notarytool accepts everything, and the two requirements that only
# a certificate from Apple can meet are left out.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "$(uname -sm)" == 'Darwin arm64' ]] || exit 1
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
team=Z5DM34QS5U
version="$(cat VERSION)"
work="$(mktemp -d)"
keychain="$work/sign.keychain-db"
previous=()
while IFS= read -r kc; do previous+=("$kc"); done < <(security list-keychains -d user | sed -E 's/^ *"(.*)"$/\1/')
cleanup() {
    security list-keychains -d user -s "${previous[@]}" || true
    security delete-keychain "$keychain" || true
    sudo security remove-trusted-cert -d "$work/cert.pem" || true
    [[ ! -s "$work/trust-rule" ]] || sudo security authorizationdb write com.apple.trust-settings.admin < "$work/trust-rule" || true
    sudo security delete-certificate -c "Developer ID Application: Throwaway ($team)" /Library/Keychains/System.keychain || true
    rm -rf "$work"
}
trap cleanup EXIT

cat > "$work/cert.conf" <<CONF
[req]
distinguished_name = name
x509_extensions = signing
prompt = no
[name]
CN = Developer ID Application: Throwaway ($team)
OU = $team
[signing]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
CONF
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$work/cert.conf" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
/usr/bin/openssl pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" -out "$work/identity.p12" -passout pass:throwaway
security create-keychain -p throwaway "$keychain"
security unlock-keychain -p throwaway "$keychain"
security import "$work/identity.p12" -k "$keychain" -P throwaway -f pkcs12 -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -k throwaway "$keychain" >/dev/null
security list-keychains -d user -s "$keychain" "${previous[@]}"
# Without this macOS asks for the change of trust on the screen, and waits.
sudo security authorizationdb read com.apple.trust-settings.admin > "$work/trust-rule" 2>/dev/null
sudo security authorizationdb write com.apple.trust-settings.admin allow
sudo security add-trusted-cert -d -r trustRoot -p codeSign -k /Library/Keychains/System.keychain "$work/cert.pem"

mkdir "$work/bin"
cat > "$work/bin/xcrun" <<'STUB'
#!/bin/bash
[[ "${1:-}" == notarytool ]] || exec /usr/bin/xcrun "$@"
/usr/bin/unzip -l "$3" >&2
echo '{"id":"none","status":"Accepted"}'
STUB
# Only a certificate from Apple gives codesign the team by itself.
cat > "$work/bin/codesign" <<STUB
#!/bin/bash
args=()
for arg in "\$@"; do
    case "\$arg" in --check-notarization|-R=*) ;; *) args+=("\$arg") ;; esac
done
case " \$* " in *" -s -"*) ;; *" -s "*) args=(--team-identifier $team "\${args[@]}") ;; esac
exec /usr/bin/codesign "\${args[@]}"
STUB
chmod +x "$work/bin/"*
touch "$work/notary.p8"
go run ./cmd/mm-release build -version "$version" -out "$work/unsigned"
PATH="$work/bin:$PATH" SIGN_KEYCHAIN="$keychain" NOTARY_KEY_PATH="$work/notary.p8" NOTARY_KEY_ID=none NOTARY_ISSUER_ID=none \
    scripts/sign-darwin "$version" "$work/unsigned" "$work/signed"

# What a Mac gets from the archive.
mkdir "$work/tree"
tar -xzf "$work/signed/managed-machine_${version}_darwin_arm64.tar.gz" -C "$work/tree"
for name in managed-machine agent-bot-keyd 'Agent-Bot Machine.app'; do codesign --verify --strict --verbose=2 "$work/tree/$name"; done
"$work/tree/Agent-Bot Machine.app/Contents/MacOS/Agent-Bot Machine"
[[ "$(plutil -extract CFBundleShortVersionString raw "$work/tree/Agent-Bot Machine.app/Contents/Info.plist")" == "$version" ]]
echo 'PASS: the signing script signs, packs and verifies the CLI, keyd and the app'
