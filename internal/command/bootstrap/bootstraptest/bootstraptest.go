// Package bootstraptest holds the test shared by the binaries' run
// functions.
package bootstraptest

import (
	"log/slog"
	"os"
	"testing"
)

// RunExitCodes checks that run exits 0 on --help and 2 on an unknown flag,
// restoring os.Args and the default logger afterwards.
func RunExitCodes(t *testing.T, run func() int) {
	t.Helper()
	prevArgs, prevLogger := os.Args, slog.Default()
	t.Cleanup(func() { os.Args = prevArgs; slog.SetDefault(prevLogger) })
	t.Chdir(t.TempDir()) // no stray .env

	for args, want := range map[string]int{"--help": 0, "--bogus": 2} {
		os.Args = []string{"test-bin", args}
		if got := run(); got != want {
			t.Errorf("run(%s) = %d, want %d", args, got, want)
		}
	}
}
