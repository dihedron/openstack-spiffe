package main

import (
	"log/slog"
	"os"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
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
