//go:build !windows

package secret

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwts/managed-machine/internal/daemon"
	"github.com/qwts/managed-machine/internal/diag"
)

func TestFileStoreModesAndRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "secrets")
	f := FileStore{Dir: dir}
	if _, err := f.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get before create: %v", err)
	}
	if err := f.Put("api.token", []byte("s3cret\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v %v", info, err)
	}
	info, err = os.Stat(filepath.Join(dir, "api.token"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v %v", info, err)
	}
	got, err := f.Get("api.token")
	if err != nil || string(got) != "s3cret\n" {
		t.Fatalf("get %q %v", got, err)
	}
	if err := f.Put("api.token", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.Get("api.token"); string(got) != "v2" {
		t.Fatalf("overwrite %q", got)
	}
	names, err := f.List()
	if err != nil || len(names) != 1 || names[0] != "api.token" {
		t.Fatalf("list %v %v", names, err)
	}
	if err := f.Delete("api.token"); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete("api.token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete %v", err)
	}
}

func TestFileStoreRefusesWideModesAndLinks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	f := FileStore{Dir: dir}
	if err := f.Put("a", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("a"); err == nil || !strings.Contains(err.Error(), "mode 0644") {
		t.Fatalf("wide file accepted: %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, "a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.Put("b", []byte("x")); err == nil {
		t.Fatal("wide directory accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("link"); err == nil {
		t.Fatal("symlinked secret accepted")
	}
	linked := FileStore{Dir: filepath.Join(t.TempDir(), "linkdir")}
	if err := os.Symlink(dir, linked.Dir); err != nil {
		t.Fatal(err)
	}
	if _, err := linked.Get("a"); err == nil {
		t.Fatal("symlinked directory accepted")
	}
}

func TestNamesAndValuesAreBounded(t *testing.T) {
	f := FileStore{Dir: filepath.Join(t.TempDir(), "s")}
	for _, bad := range []string{"", ".hidden", "../x", "a/b", strings.Repeat("a", 129)} {
		if err := f.Put(bad, []byte("x")); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
	if err := f.Put("empty", nil); err == nil {
		t.Fatal("empty value accepted")
	}
	if err := f.Put("big", make([]byte, Limit+1)); err == nil {
		t.Fatal("oversized value accepted")
	}
}

func TestEnclaveStoreKeepsOnlySealedBlob(t *testing.T) {
	blobs := FileStore{Dir: filepath.Join(t.TempDir(), "enclave-secrets")}
	e := enclaveStore{
		home:  "/home/x",
		blobs: blobs,
		seal: func(_ context.Context, _ string, p []byte) ([]byte, error) {
			return append([]byte("SEALED:"), bytes.ToUpper(p)...), nil
		},
		open: func(_ context.Context, _ string, s []byte) ([]byte, error) {
			return bytes.ToLower(bytes.TrimPrefix(s, []byte("SEALED:"))), nil
		},
	}
	if err := e.Put("k", []byte("plain")); err != nil {
		t.Fatal(err)
	}
	raw, _ := blobs.Get("k")
	if string(raw) != "SEALED:PLAIN" {
		t.Fatalf("stored %q", raw)
	}
	if got, err := e.Get("k"); err != nil || string(got) != "plain" {
		t.Fatalf("open %q %v", got, err)
	}
	// A maximum-size secret seals to a larger blob, which must still store.
	e.seal = func(_ context.Context, _ string, p []byte) ([]byte, error) {
		return append(make([]byte, 500), p...), nil
	}
	if err := e.Put("max", make([]byte, Limit)); err != nil {
		t.Fatalf("max-size enclave secret refused: %v", err)
	}
}

func human() (daemon.Caller, error) {
	home := "/Users/owner"
	return daemon.Caller{Username: "owner", UID: 501, Home: home, RegisteredHome: home}, nil
}

func TestCommandPutGetDelete(t *testing.T) {
	home := t.TempDir()
	var out bytes.Buffer
	deps := Deps{Caller: human, Home: func() (string, error) { return home, nil }, Stdout: &out}
	deps.Stdin = strings.NewReader("value-1")
	if r := run(deps, []string{"put", "db", "--store", "file"}); r.Diagnostic != nil {
		t.Fatalf("put: %+v", r.Diagnostic)
	}
	if r := run(deps, []string{"get", "db"}); r.Diagnostic != nil || out.String() != "value-1" {
		t.Fatalf("get: %+v %q", r.Diagnostic, out.String())
	}
	if r := run(deps, []string{"delete", "--store=file", "db"}); r.Diagnostic != nil {
		t.Fatalf("delete: %+v", r.Diagnostic)
	}
	if r := run(deps, []string{"get", "db"}); r.Diagnostic == nil || r.Diagnostic.ID != diag.SecretNotFound {
		t.Fatalf("get after delete: %+v", r.Diagnostic)
	}
	if _, err := os.Stat(filepath.Join(daemon.StateDir(home), "secrets")); err != nil {
		t.Fatal(err)
	}
}

func TestCommandUsageAndCallerRefusal(t *testing.T) {
	deps := Deps{Caller: human, Home: func() (string, error) { return t.TempDir(), nil }}
	for _, args := range [][]string{nil, {"put"}, {"put", "a", "b"}, {"get", "a", "--store", "vault"}, {"list", "a"}, {"rotate", "a"}, {"get", "a", "--store"}} {
		r := run(deps, args)
		if r.Diagnostic == nil || r.Diagnostic.ID != diag.Usage {
			t.Fatalf("%v: %+v", args, r.Diagnostic)
		}
	}
	deps.Caller = func() (daemon.Caller, error) {
		c, _ := human()
		c.Env = map[string]string{"CLAUDECODE": "1"}
		return c, nil
	}
	r := run(deps, []string{"get", "a"})
	if r.Diagnostic == nil || r.Diagnostic.ID != diag.DaemonCallerRefused {
		t.Fatalf("agent session allowed: %+v", r.Diagnostic)
	}
}
