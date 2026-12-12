//go:build !darwin

package daemon

import (
	"context"
	"errors"
)

// SecretLimit bounds an operator secret in every Machine secret store.
const SecretLimit = 65536

var errSecretDarwinOnly = errors.New("this secret store requires macOS")

func KeychainSecretPut(string, string, []byte) error { return errSecretDarwinOnly }

func KeychainSecretGet(string, string) ([]byte, bool, error) {
	return nil, false, errSecretDarwinOnly
}

func KeychainSecretDelete(string, string) error { return errSecretDarwinOnly }

func EnclaveSeal(context.Context, string, []byte) ([]byte, error) {
	return nil, errSecretDarwinOnly
}

func EnclaveOpen(context.Context, string, []byte) ([]byte, error) {
	return nil, errSecretDarwinOnly
}
