// Package bootstrap provides shared process startup for the openstack-spiffe
// binaries: .env loading, structured logging, private CPU/memory profiling,
// and consistent CLI exit-code mapping.
package bootstrap

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"

	"github.com/dihedron/openstack-spiffe/pkg/metadata"
	"github.com/dihedron/openstack-spiffe/pkg/syslog"
	"github.com/jessevdk/go-flags"
	"github.com/joho/godotenv"
)

// LevelNone disables ordinary log records while keeping a custom slog
// handler installed.
const LevelNone = slog.Level(1000)

// Options configures Init.
type Options struct {
	// Binary overrides the executable name used to derive <BIN>_* environment
	// variables; empty defaults to filepath.Base(os.Args[0]).
	Binary string
	// DefaultLevel is the log level used when <BIN>_LOG_LEVEL is unset.
	DefaultLevel slog.Level
	// KeepAudit wraps the log handler with syslog.KeepAudit so audit records
	// are always logged even when ordinary logging is turned off.
	KeepAudit bool
	// writer overrides the default stderr stream in tests.
	writer io.Writer
}

// EnvVar returns the environment variable name for binary and suffix, e.g.
// EnvVar("/usr/bin/openstack-spire-issuer", "LOG_LEVEL") returns
// "OPENSTACK_SPIRE_ISSUER_LOG_LEVEL".
func EnvVar(binary, suffix string) string {
	base := strings.ReplaceAll(strings.ToUpper(filepath.Base(binary)), "-", "_")
	return base + "_" + suffix
}

// Init loads an explicit dotenv file (if metadata.DotEnvVarName is set),
// installs the default slog handler according to <BIN>_LOG_LEVEL and
// <BIN>_LOG_STREAM, and starts optional private CPU/memory profiling from
// <BIN>_CPU_PROFILE and <BIN>_MEM_PROFILE. The returned cleanup function
// flushes profiles and closes any open profile or log files; callers should
// defer it at the top of main.
func Init(opts Options) func() {
	binary := opts.Binary
	if binary == "" {
		binary = filepath.Base(os.Args[0])
	}

	// Load explicit .env first so it may set <BIN>_LOG_* and <BIN>_*_PROFILE;
	// log the outcome once the configured handler is in place.
	logDotEnv := loadExplicitDotEnv()

	logFile, streamErr := installLogging(binary, opts)
	if streamErr != nil {
		slog.Warn("could not create log file, logging to stderr", "error", streamErr)
	}
	logDotEnv()

	stopProfiling := startProfiling(binary)

	return func() {
		stopProfiling()
		if logFile != nil {
			if err := logFile.Close(); err != nil {
				slog.Error("could not close log file", "file", logFile.Name(), "error", err)
			}
		}
	}
}

// loadExplicitDotEnv loads the dotenv file named by metadata.DotEnvVarName,
// if set, and returns a function that logs the outcome.
func loadExplicitDotEnv() func() {
	path, ok := os.LookupEnv(metadata.DotEnvVarName)
	if metadata.DotEnvVarName == "" || !ok {
		return func() {
			// no explicit dotenv file: nothing was loaded, nothing to report
		}
	}
	err := godotenv.Load(path)
	return func() {
		if err != nil {
			slog.Error("error loading .env file", "path", path, "error", err)
		} else {
			slog.Info("successfully loaded .env file", "path", path)
		}
	}
}

// installLogging sets the default slog handler from <BIN>_LOG_LEVEL and
// <BIN>_LOG_STREAM. It returns the log file to close on exit, if any, and
// the error that made it fall back to stderr, for the caller to log.
func installLogging(binary string, opts Options) (*os.File, error) {
	configured := opts.DefaultLevel
	if level, ok := os.LookupEnv(EnvVar(binary, "LOG_LEVEL")); ok {
		configured = parseLogLevel(level, configured)
	}

	writer := opts.writer
	var logFile *os.File
	var streamErr error
	if writer == nil {
		writer = os.Stderr
		if stream, ok := os.LookupEnv(EnvVar(binary, "LOG_STREAM")); ok {
			writer, logFile, streamErr = openLogStream(binary, stream)
		}
	}

	handlerOpts := &slog.HandlerOptions{
		Level:     configured,
		AddSource: true,
	}
	var handler slog.Handler
	if opts.KeepAudit {
		// Audit records are always logged, even with LOG_LEVEL=off, so the
		// underlying text handler must accept slog.LevelInfo.
		handlerOpts.Level = min(configured, slog.LevelInfo)
		handler = syslog.KeepAudit(slog.NewTextHandler(writer, handlerOpts), configured)
	} else {
		handler = slog.NewTextHandler(writer, handlerOpts)
	}
	slog.SetDefault(slog.New(handler))
	return logFile, streamErr
}

// startProfiling starts the private CPU and memory profiles the operator
// asked for with <BIN>_CPU_PROFILE and <BIN>_MEM_PROFILE, and returns the
// function that flushes and closes them. Profiling is off unless one of
// these variables is set, and the files are created 0600 (I-5).
func startProfiling(binary string) func() {
	var cpuprof, memprof *os.File
	if filename := os.Getenv(EnvVar(binary, "CPU_PROFILE")); filename != "" {
		f, err := createPrivate(filename)
		if err != nil {
			slog.Error("could not create CPU profile", "error", err)
		} else if err := pprof.StartCPUProfile(f); err != nil {
			slog.Error("could not start CPU profile", "error", err)
			closeProfile(f)
		} else {
			cpuprof = f
		}
	}

	if filename := os.Getenv(EnvVar(binary, "MEM_PROFILE")); filename != "" {
		f, err := createPrivate(filename)
		if err != nil {
			slog.Error("could not create memory profile", "error", err)
		} else {
			memprof = f
		}
	}

	return func() {
		if cpuprof != nil {
			pprof.StopCPUProfile()
			closeProfile(cpuprof)
		}
		if memprof != nil {
			runtime.GC() // get up-to-date statistics
			// Opt-in operator diagnostics, off unless <BIN>_MEM_PROFILE is set.
			if err := pprof.WriteHeapProfile(memprof); err != nil { // NOSONAR go:S4507
				slog.Error("could not write memory profile", "error", err)
			}
			closeProfile(memprof)
		}
	}
}

// LoadDotEnv loads an optional .env file from the current working directory,
// logging a warning if the file exists but cannot be loaded.
func LoadDotEnv() {
	if err := godotenv.Load(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("error loading .env file", "error", err)
	}
}

// ExitCode reports err to stdout (for --help) or stderr and returns the
// process exit code: commands may carry their own code (e.g. "config check"),
// command-line usage errors exit with 2, --help exits with 0, and any other
// failure exits with 1.
func ExitCode(err error, stdout, stderr io.Writer) int {
	var coder interface{ ExitCode() int }
	if errors.As(err, &coder) {
		if message := err.Error(); message != "" { // empty: already reported
			_, _ = fmt.Fprintf(stderr, "error: %s\n", message)
		}
		return coder.ExitCode()
	}
	var flagsErr *flags.Error
	if errors.As(err, &flagsErr) {
		if flagsErr.Type == flags.ErrHelp {
			_, _ = fmt.Fprintln(stdout, flagsErr.Message)
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	return 1
}

func parseLogLevel(value string, fallback slog.Level) slog.Level {
	switch strings.ToLower(value) {
	case "debug", "dbg", "d", "trace", "trc", "t":
		return slog.LevelDebug
	case "informational", "info", "inf", "i":
		return slog.LevelInfo
	case "warning", "warn", "wrn", "w":
		return slog.LevelWarn
	case "error", "err", "e", "fatal", "ftl", "f":
		return slog.LevelError
	case "off", "none", "null", "nil", "no", "n":
		return LevelNone
	default:
		return fallback
	}
}

// openLogStream returns the writer for LOG_STREAM and, for "file", the file
// to close on exit; if the file cannot be created it falls back to stderr
// and returns the error, for the caller to log once logging is set up.
func openLogStream(binary, stream string) (io.Writer, *os.File, error) {
	switch strings.ToLower(stream) {
	case "stderr", "error", "err", "e":
		return os.Stderr, nil, nil
	case "stdout", "output", "out", "o":
		return os.Stdout, nil, nil
	case "file":
		filename := fmt.Sprintf("%s-%d.log", filepath.Base(binary), os.Getpid())
		f, err := createPrivate(filename)
		if err != nil {
			return os.Stderr, nil, fmt.Errorf("creating log file %s: %w", filename, err)
		}
		return f, f, nil
	default:
		return os.Stderr, nil, nil
	}
}

// closeProfile closes a profile file, reporting a failure, which can lose
// the end of the profile.
func closeProfile(f *os.File) {
	if err := f.Close(); err != nil {
		slog.Error("could not close profile", "file", f.Name(), "error", err)
	}
}

// createPrivate creates (or truncates) a file only its owner can read, even
// if it already existed with a looser mode: profiles and debug logs may hold
// private keys or instance identity tokens (I-5).
func createPrivate(name string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Clean(name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // G703: profile or log path chosen by the operator via environment variables
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
