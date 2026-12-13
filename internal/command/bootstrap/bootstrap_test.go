package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"

	"github.com/dihedron/openstack-spiffe/pkg/metadata"
	"github.com/dihedron/openstack-spiffe/pkg/syslog"
	"github.com/jessevdk/go-flags"
)

func saveDefaultLogger(t *testing.T) {
	t.Helper()
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
}

func TestEnvVar(t *testing.T) {
	tests := []struct {
		binary, suffix, want string
	}{
		{"/usr/bin/openstack-spire-issuer", "LOG_LEVEL", "OPENSTACK_SPIRE_ISSUER_LOG_LEVEL"},
		{"openstack-agent-plugin", "CPU_PROFILE", "OPENSTACK_AGENT_PLUGIN_CPU_PROFILE"},
		{"./openstack-server-plugin", "MEM_PROFILE", "OPENSTACK_SERVER_PLUGIN_MEM_PROFILE"},
	}
	for _, tt := range tests {
		if got := EnvVar(tt.binary, tt.suffix); got != tt.want {
			t.Errorf("EnvVar(%q, %q) = %q, want %q", tt.binary, tt.suffix, got, tt.want)
		}
	}
}

func TestCreatePrivatePermissions(t *testing.T) {
	dir := t.TempDir()

	// newly created file gets 0600
	fresh := filepath.Join(dir, "fresh.prof")
	f, err := createPrivate(fresh)
	if err != nil {
		t.Fatalf("createPrivate(%q): %v", fresh, err)
	}
	_ = f.Close()
	info, err := os.Stat(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("fresh file mode = %04o, want 0600", perm)
	}

	// pre-existing file with looser permissions is tightened to 0600
	loose := filepath.Join(dir, "loose.prof")
	if err := os.WriteFile(loose, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err = createPrivate(loose)
	if err != nil {
		t.Fatalf("createPrivate(%q): %v", loose, err)
	}
	_ = f.Close()
	info, err = os.Stat(loose)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("pre-existing file mode = %04o, want 0600", perm)
	}
}

func TestInitUnwritableCPUProfileDoesNotStartProfiler(t *testing.T) {
	saveDefaultLogger(t)
	badPath := filepath.Join(t.TempDir(), "missing-dir", "cpu.prof")
	t.Setenv("TEST_BIN_CPU_PROFILE", badPath)

	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: LevelNone})
	defer cleanup()

	// if Init mistakenly called pprof.StartCPUProfile(nil), starting a real
	// CPU profile here would fail with "cpu profiling already in use"
	var buf bytes.Buffer
	if err := pprof.StartCPUProfile(&buf); err != nil {
		t.Fatalf("CPU profiler was left running after failed open: %v", err)
	}
	pprof.StopCPUProfile()
}

func TestInitProfileFilesWrittenWithPrivateMode(t *testing.T) {
	saveDefaultLogger(t)
	dir := t.TempDir()
	cpuPath := filepath.Join(dir, "cpu.prof")
	memPath := filepath.Join(dir, "mem.prof")
	t.Setenv("TEST_BIN_CPU_PROFILE", cpuPath)
	t.Setenv("TEST_BIN_MEM_PROFILE", memPath)

	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: LevelNone})
	cleanup()

	for _, p := range []string{cpuPath, memPath} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode = %04o, want 0600", p, perm)
		}
		if info.Size() == 0 {
			t.Errorf("%s is empty after cleanup", p)
		}
	}
}

func TestInitLogLevelOffInstallsHandler(t *testing.T) {
	saveDefaultLogger(t)
	t.Setenv("TEST_BIN_LOG_LEVEL", "off")

	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: slog.LevelInfo, KeepAudit: false})
	defer cleanup()

	h := slog.Default().Handler()
	if h.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("LOG_LEVEL=off without KeepAudit still has LevelInfo enabled")
	}
	if h.Enabled(context.Background(), slog.LevelError) {
		t.Error("LOG_LEVEL=off without KeepAudit still has LevelError enabled")
	}
}

func TestInitLogLevelOffWithKeepAuditKeepsAuditOnly(t *testing.T) {
	saveDefaultLogger(t)
	t.Setenv("TEST_BIN_LOG_LEVEL", "off")

	var buf bytes.Buffer
	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: slog.LevelInfo, KeepAudit: true, writer: &buf})
	defer cleanup()

	slog.Info("ordinary message")
	slog.Info("token issued", syslog.AuditKey, "token_issued")

	out := buf.String()
	if strings.Contains(out, "ordinary message") {
		t.Errorf("ordinary info logged with LOG_LEVEL=off:\n%s", out)
	}
	if !strings.Contains(out, "token issued") {
		t.Errorf("audit record dropped with LOG_LEVEL=off and KeepAudit=true:\n%s", out)
	}
}

func TestInitDotEnvFailureDoesNotLogSuccess(t *testing.T) {
	saveDefaultLogger(t)
	prevVar := metadata.DotEnvVarName
	metadata.DotEnvVarName = "TEST_BOOTSTRAP_DOTENV"
	t.Cleanup(func() { metadata.DotEnvVarName = prevVar })

	t.Setenv("TEST_BOOTSTRAP_DOTENV", filepath.Join(t.TempDir(), "does-not-exist.env"))

	var buf bytes.Buffer
	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: slog.LevelInfo, writer: &buf})
	defer cleanup()

	out := buf.String()
	if strings.Contains(out, "successfully loaded .env file") {
		t.Errorf("logged success after failed .env load:\n%s", out)
	}
	if !strings.Contains(out, "error loading .env file") {
		t.Errorf("expected error log for missing .env file:\n%s", out)
	}
}

type codedError struct {
	code int
	msg  string
}

func (e codedError) Error() string { return e.msg }
func (e codedError) ExitCode() int { return e.code }

func TestExitCode(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "flags help exits 0 and writes stdout",
			err:        &flags.Error{Type: flags.ErrHelp, Message: "Usage: app"},
			wantCode:   0,
			wantStdout: "Usage: app\n",
		},
		{
			name:       "flags unknown option exits 2 and writes stderr",
			err:        &flags.Error{Type: flags.ErrUnknownFlag, Message: "unknown flag `-z'"},
			wantCode:   2,
			wantStderr: "error: unknown flag `-z'\n",
		},
		{
			name:       "custom coded error with message",
			err:        codedError{code: 3, msg: "bad config"},
			wantCode:   3,
			wantStderr: "error: bad config\n",
		},
		{
			name:     "custom coded error already reported (empty message)",
			err:      codedError{code: 1, msg: ""},
			wantCode: 1,
		},
		{
			name:       "generic error exits 1",
			err:        errors.New("boom"),
			wantCode:   1,
			wantStderr: "error: boom\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			got := ExitCode(tt.err, &out, &errBuf)
			if got != tt.wantCode {
				t.Errorf("ExitCode = %d, want %d", got, tt.wantCode)
			}
			if out.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", out.String(), tt.wantStdout)
			}
			if errBuf.String() != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", errBuf.String(), tt.wantStderr)
			}
		})
	}
}

func TestOpenLogStreamFileFailureFallsBackToStderr(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	t.Chdir(dir)

	w, f, err := openLogStream("test-bin", "file")
	if err == nil {
		t.Fatal("openLogStream(file) in a read-only directory: err = nil, want an error")
	}
	if w != os.Stderr || f != nil {
		t.Fatalf("openLogStream fallback = (%v, %v), want (os.Stderr, nil)", w, f)
	}
}

func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		in   string
		want slog.Level
	}{
		{"trace", slog.LevelDebug}, {"DEBUG", slog.LevelDebug},
		{"info", slog.LevelInfo}, {"warn", slog.LevelWarn},
		{"error", slog.LevelError}, {"fatal", slog.LevelError},
		{"off", LevelNone}, {"bogus", slog.LevelWarn},
	}
	for _, tt := range tests {
		if got := parseLogLevel(tt.in, slog.LevelWarn); got != tt.want {
			t.Errorf("parseLogLevel(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestOpenLogStream(t *testing.T) {
	t.Chdir(t.TempDir())
	for stream, want := range map[string]io.Writer{"stderr": os.Stderr, "out": os.Stdout, "bogus": os.Stderr} {
		w, f, err := openLogStream("test-bin", stream)
		if w != want || f != nil || err != nil {
			t.Errorf("openLogStream(%q) = (%v, %v, %v), want (%v, nil, nil)", stream, w, f, err, want)
		}
	}

	w, f, err := openLogStream("test-bin", "file")
	if err != nil || f == nil || w != io.Writer(f) {
		t.Fatalf("openLogStream(file) = (%v, %v, %v), want a private log file", w, f, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("log file mode = %o, want 600", perm)
	}
}

func TestInitLogsToFileStream(t *testing.T) {
	saveDefaultLogger(t)
	t.Chdir(t.TempDir())
	t.Setenv("TEST_BIN_LOG_STREAM", "file")

	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: slog.LevelInfo})
	slog.Info("to the file")
	cleanup()

	logs, err := filepath.Glob("test-bin-*.log")
	if err != nil || len(logs) != 1 {
		t.Fatalf("log files = %v (%v), want one", logs, err)
	}
	data, err := os.ReadFile(logs[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "to the file") {
		t.Errorf("log file lacks the record:\n%s", data)
	}
}

func TestInitDotEnvSuccessIsLogged(t *testing.T) {
	saveDefaultLogger(t)
	prevVar := metadata.DotEnvVarName
	metadata.DotEnvVarName = "TEST_BOOTSTRAP_DOTENV"
	t.Cleanup(func() { metadata.DotEnvVarName = prevVar })

	path := filepath.Join(t.TempDir(), "test.env")
	if err := os.WriteFile(path, []byte("TEST_BOOTSTRAP_FROM_DOTENV=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_BOOTSTRAP_DOTENV", path)
	t.Setenv("TEST_BOOTSTRAP_FROM_DOTENV", "")
	_ = os.Unsetenv("TEST_BOOTSTRAP_FROM_DOTENV") // t.Setenv restores it afterwards

	var buf bytes.Buffer
	cleanup := Init(Options{Binary: "test-bin", DefaultLevel: slog.LevelInfo, writer: &buf})
	defer cleanup()

	if got := os.Getenv("TEST_BOOTSTRAP_FROM_DOTENV"); got != "yes" {
		t.Errorf("variable from .env = %q, want yes", got)
	}
	if !strings.Contains(buf.String(), "successfully loaded .env file") {
		t.Errorf("no success log after loading .env:\n%s", buf.String())
	}
}

func TestLoadDotEnv(t *testing.T) {
	saveDefaultLogger(t)
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Chdir(t.TempDir())

	LoadDotEnv() // no .env: silent
	if buf.Len() != 0 {
		t.Errorf("missing .env logged:\n%s", buf.String())
	}

	if err := os.Mkdir(".env", 0o700); err != nil { // exists, cannot be read as a file
		t.Fatal(err)
	}
	LoadDotEnv()
	if !strings.Contains(buf.String(), "error loading .env file") {
		t.Errorf("unreadable .env not logged:\n%s", buf.String())
	}
}
