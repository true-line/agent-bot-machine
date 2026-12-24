package brew

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// A process started under another name still counts as its own file.
func TestRunningExecutables(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	tool, link := filepath.Join(dir, "tool"), filepath.Join(dir, "link")
	if err := os.WriteFile(tool, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tool, link); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(link, "-test.run=^TestRunningExecutablesHelper$")
	cmd.Args[0] = "renamed"
	cmd.Env = append(os.Environ(), "BREW_TEST_WAIT=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	paths, err := runningExecutables()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(paths, tool) {
		t.Errorf("%s is not among %d paths", tool, len(paths))
	}
	if !slices.Contains(paths, "/sbin/launchd") {
		t.Error("root's launchd is missing")
	}
}

func TestRunningExecutablesHelper(t *testing.T) {
	if os.Getenv("BREW_TEST_WAIT") == "" {
		t.Skip("run by TestRunningExecutables")
	}
	_, _ = os.Stdin.Read(make([]byte, 1))
}
