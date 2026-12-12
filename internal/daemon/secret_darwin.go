//go:build darwin

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SecretLimit bounds an operator secret in every Machine secret store.
const SecretLimit = 65536

const secretKeychainService = "ai.true-line.agent-bot-machine.secret"

// secretKeychain is a generic-password item in Machine's own file keychain
// beside its state. Like daemon.key, the item's ACL trusts only this signed
// executable, and the keychain needs no GUI login session.
func secretKeychain(state, name string) darwinKeychainStore {
	return darwinKeychainStore{
		service:      secretKeychainService,
		account:      name,
		keychainPath: filepath.Join(state, "secrets.keychain-db"),
		secretLimit:  SecretLimit,
	}
}

// KeychainSecretPut stores value under name in Machine's keychain.
func KeychainSecretPut(state, name string, value []byte) error {
	return secretKeychain(state, name).Save(value)
}

// KeychainSecretGet returns the value under name and whether it exists.
func KeychainSecretGet(state, name string) ([]byte, bool, error) {
	return secretKeychain(state, name).Load(true)
}

// KeychainSecretDelete removes name. An absent item is success.
func KeychainSecretDelete(state, name string) error {
	return secretKeychain(state, name).Delete()
}

// EnclaveSeal seals plaintext with a new Secure Enclave key through the
// bundled, code-verified keyd. The result opens only on this Mac.
func EnclaveSeal(ctx context.Context, home string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 || len(plaintext) > SecretLimit {
		return nil, fmt.Errorf("secret must be 1 to %d bytes", SecretLimit)
	}
	return runEnclaveKeyd(ctx, home, "enclave-seal", plaintext)
}

// EnclaveOpen opens a blob that EnclaveSeal produced on this Mac.
func EnclaveOpen(ctx context.Context, home string, sealed []byte) ([]byte, error) {
	if len(sealed) == 0 || len(sealed) > SecretLimit+8192 {
		return nil, errors.New("sealed secret has an invalid size")
	}
	return runEnclaveKeyd(ctx, home, "enclave-open", sealed)
}

func runEnclaveKeyd(ctx context.Context, home, verb string, input []byte) ([]byte, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	path, _, err := deviceKeydPackagePath(executable)
	if err != nil {
		return nil, err
	}
	parent, cwd, err := openDeviceKeydParent(path)
	if err != nil {
		return nil, fmt.Errorf("bundled keyd is not usable for Secure Enclave secrets: %w", err)
	}
	defer parent.Close()
	if err := verifyDeviceCode(ctx, cwd, "agent-bot-keyd", deviceKeydRequirement); err != nil {
		return nil, fmt.Errorf("bundled keyd %q failed code signature verification", path)
	}
	cmd := exec.CommandContext(ctx, "./agent-bot-keyd", verb)
	cmd.Dir = cwd
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	cmd.Stdin = bytes.NewReader(input)
	out := keydOutput{limit: SecretLimit + 8192}
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(stderr.String()), "agent-bot-keyd:"))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("keyd %s: %s", verb, msg)
	}
	return out.buf.Bytes(), nil
}
