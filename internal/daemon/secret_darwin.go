//go:build darwin

package daemon

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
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
// It never repairs: the daemon seed's stale-ACL recovery may delete and
// regenerate its item, but an operator secret cannot be regenerated, so a
// stale or foreign ACL is returned as an error and the item is kept.
func KeychainSecretGet(state, name string) ([]byte, bool, error) {
	return secretKeychain(state, name).Load(false)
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
