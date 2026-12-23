package daemon

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfirmRemovalNeedsTheTypedWord(t *testing.T) {
	for answer, ok := range map[string]bool{"remove\n": true, "remove": true, "y\n": false, "\n": false, "": false} {
		var out strings.Builder
		err := confirmRemoval("secret list\n", false, strings.NewReader(answer), &out)
		if (err == nil) != ok || !strings.HasPrefix(out.String(), "secret list\n") {
			t.Fatalf("%q: %v, printed %q", answer, err, out.String())
		}
	}
	if err := confirmRemoval("w", true, strings.NewReader(""), io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestServiceStopsOnlyWhenItsProgramStaysGone(t *testing.T) {
	program := filepath.Join(t.TempDir(), "managed-machine")
	if err := os.WriteFile(program, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stopWhenRemoved(ctx, cancel, program, 10*time.Millisecond)
	select {
	case <-ctx.Done():
		t.Fatal("stopped while its program was installed")
	case <-time.After(100 * time.Millisecond):
	}
	if err := os.Remove(program); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("kept running after its program was removed")
	}
}
