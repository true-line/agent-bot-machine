// Package secret is Machine's secret custody for v1 step 1: one secret, by
// name, in one of three stores.
//
//   - file: a 0600 file in a 0700 directory under Machine's state.
//   - keychain: a generic password in Machine's own file keychain, whose
//     item ACL trusts only the signed Machine executable.
//   - enclave: a blob sealed with a per-secret Secure Enclave key by the
//     bundled keyd, stored 0600 like a file secret. It opens only on the Mac
//     that sealed it.
package secret

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/qwts/managed-machine/internal/daemon"
)

// Limit is the largest secret value in bytes.
const Limit = daemon.SecretLimit

// sealedLimit bounds a stored enclave blob: the plaintext plus the enclave
// key reference, the ephemeral point and the AES-GCM framing.
const sealedLimit = Limit + 8192

// ErrNotFound means the named secret is not in the store.
var ErrNotFound = errors.New("secret not found")

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func checkName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("secret name %q must be 1 to 128 letters, digits, '.', '_' or '-', starting with a letter or digit", name)
	}
	return nil
}

func checkValue(value []byte) error {
	if len(value) == 0 {
		return errors.New("secret value is empty")
	}
	if len(value) > Limit {
		return fmt.Errorf("secret value exceeds %d bytes", Limit)
	}
	return nil
}

// Store is one secret backend.
type Store interface {
	Put(name string, value []byte) error
	Get(name string) ([]byte, error)
	Delete(name string) error
	// List returns secret names. A store that cannot enumerate says so.
	List() ([]string, error)
}

// Kinds are the store names accepted by --store.
var Kinds = []string{"file", "keychain", "enclave"}

// Open returns the named store rooted at Machine's state directory for home.
func Open(kind, home string) (Store, error) {
	state := daemon.StateDir(home)
	switch kind {
	case "file":
		return FileStore{Dir: filepath.Join(state, "secrets")}, nil
	case "keychain":
		return keychainStore{state: state}, nil
	case "enclave":
		return enclaveStore{home: home, blobs: FileStore{Dir: filepath.Join(state, "enclave-secrets")}}, nil
	default:
		return nil, fmt.Errorf("unknown secret store %q (use file, keychain or enclave)", kind)
	}
}

type keychainStore struct{ state string }

func (k keychainStore) Put(name string, value []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkValue(value); err != nil {
		return err
	}
	return daemon.KeychainSecretPut(k.state, name, value)
}

func (k keychainStore) Get(name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	value, ok, err := daemon.KeychainSecretGet(k.state, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	return value, nil
}

func (k keychainStore) Delete(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if _, err := k.Get(name); err != nil {
		return err
	}
	return daemon.KeychainSecretDelete(k.state, name)
}

func (keychainStore) List() ([]string, error) {
	return nil, errors.New("the keychain store does not list names; use get with a known name")
}

// enclaveStore keeps only sealed blobs on disk; keyd seals and opens them.
type enclaveStore struct {
	home  string
	blobs FileStore
	seal  func(context.Context, string, []byte) ([]byte, error)
	open  func(context.Context, string, []byte) ([]byte, error)
}

func (e enclaveStore) sealer() func(context.Context, string, []byte) ([]byte, error) {
	if e.seal != nil {
		return e.seal
	}
	return daemon.EnclaveSeal
}

func (e enclaveStore) opener() func(context.Context, string, []byte) ([]byte, error) {
	if e.open != nil {
		return e.open
	}
	return daemon.EnclaveOpen
}

func (e enclaveStore) Put(name string, value []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkValue(value); err != nil {
		return err
	}
	sealed, err := e.sealer()(context.Background(), e.home, value)
	if err != nil {
		return err
	}
	return e.blobs.putBlob(name, sealed)
}

func (e enclaveStore) Get(name string) ([]byte, error) {
	sealed, err := e.blobs.Get(name)
	if err != nil {
		return nil, err
	}
	return e.opener()(context.Background(), e.home, sealed)
}

func (e enclaveStore) Delete(name string) error { return e.blobs.Delete(name) }

func (e enclaveStore) List() ([]string, error) { return e.blobs.List() }
