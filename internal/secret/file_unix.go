//go:build !windows

package secret

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// FileStore keeps each secret as one file in Dir. Dir is 0700 and every
// secret file is 0600, both owned by the effective user. A wider mode, a
// foreign owner or a symbolic link is refused rather than repaired, because
// it means something other than Machine touched the store.
type FileStore struct {
	Dir string
}

func (f FileStore) dir(create bool) (bool, error) {
	info, err := os.Lstat(f.Dir)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return false, nil
		}
		if err := os.MkdirAll(filepath.Dir(f.Dir), 0o700); err != nil {
			return false, err
		}
		if err := os.Mkdir(f.Dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return false, err
		}
		if err := os.Chmod(f.Dir, 0o700); err != nil {
			return false, err
		}
		info, err = os.Lstat(f.Dir)
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false, fmt.Errorf("secret directory %s is not a plain directory", f.Dir)
	}
	if err := private(info, f.Dir, 0o700); err != nil {
		return false, err
	}
	return true, nil
}

func private(info os.FileInfo, path string, want os.FileMode) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read the owner of %s", path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not uid %d", path, st.Uid, os.Geteuid())
	}
	if perm := info.Mode().Perm(); perm != want {
		return fmt.Errorf("%s has mode %04o; Machine requires %04o", path, perm, want)
	}
	return nil
}

func (f FileStore) Put(name string, value []byte) error {
	if err := checkValue(value); err != nil {
		return err
	}
	return f.put(name, value)
}

// putBlob stores an enclave-sealed blob, which is larger than its plaintext.
func (f FileStore) putBlob(name string, blob []byte) error {
	if len(blob) == 0 || len(blob) > sealedLimit {
		return fmt.Errorf("sealed secret is %d bytes; Machine accepts 1 to %d", len(blob), sealedLimit)
	}
	return f.put(name, blob)
}

func (f FileStore) put(name string, value []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if _, err := f.dir(true); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.Dir, ".put-*")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(value); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(f.Dir, name)); err != nil {
		return err
	}
	done = true
	return nil
}

func (f FileStore) Get(name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	ok, err := f.dir(false)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	path := filepath.Join(f.Dir, name)
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := private(info, path, 0o600); err != nil {
		return nil, err
	}
	value, err := io.ReadAll(io.LimitReader(file, sealedLimit+1))
	if err != nil {
		return nil, err
	}
	if len(value) > sealedLimit {
		return nil, fmt.Errorf("%s is larger than any Machine secret", path)
	}
	return value, nil
}

func (f FileStore) Delete(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	ok, err := f.dir(false)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	err = os.Remove(filepath.Join(f.Dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func (f FileStore) List() ([]string, error) {
	ok, err := f.dir(false)
	if err != nil || !ok {
		return nil, err
	}
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || !e.Type().IsRegular() || checkName(e.Name()) != nil {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}
