//go:build windows

package secret

import "errors"

// FileStore is macOS and Linux only in v1; Windows is post-v1.
type FileStore struct {
	Dir string
}

var errWindows = errors.New("Machine secrets are not supported on Windows in v1")

func (FileStore) Put(string, []byte) error     { return errWindows }
func (FileStore) putBlob(string, []byte) error { return errWindows }
func (FileStore) Get(string) ([]byte, error)   { return nil, errWindows }
func (FileStore) Delete(string) error          { return errWindows }
func (FileStore) List() ([]string, error)      { return nil, errWindows }
