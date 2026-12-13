package main

import (
	"log/slog"
	"os"

	"github.com/dihedron/openstack-spiffe/cmd/openstack-spire-issuer/command"
	"github.com/dihedron/openstack-spiffe/internal/command/bootstrap"
	"github.com/jessevdk/go-flags"
)

func main() {
	os.Exit(run())
}

func run() int {
	// info by default: a running signer must report security-relevant
	// events (rejected callers, verification failures) without any setup
	defer bootstrap.Init(bootstrap.Options{
		DefaultLevel: slog.LevelInfo,
		KeepAudit:    true,
	})()

	bootstrap.LoadDotEnv()

	options := command.Commands{}
	if _, err := flags.NewParser(&options, flags.HelpFlag|flags.PassDoubleDash).Parse(); err != nil {
		return bootstrap.ExitCode(err, os.Stdout, os.Stderr)
	}
	return 0
}
