package main

import (
	"os"

	"github.com/dihedron/openstack-spiffe/cmd/openstack-server-plugin/command"
	"github.com/dihedron/openstack-spiffe/internal/command/bootstrap"
	"github.com/dihedron/openstack-spiffe/internal/plugin/server/openstackiid"
	"github.com/jessevdk/go-flags"
	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
)

func main() {
	os.Exit(run())
}

func run() int {
	defer bootstrap.Init(bootstrap.Options{
		DefaultLevel: bootstrap.LevelNone,
	})()

	// SPIRE Server starts the plugin without arguments
	if len(os.Args) == 1 {
		plugin := openstackiid.New()
		defer plugin.Close()
		pluginmain.Serve(
			nodeattestorv1.NodeAttestorPluginServer(plugin),
			configv1.ConfigServiceServer(plugin),
		)
		return 0
	}

	bootstrap.LoadDotEnv()

	options := command.Commands{}
	if _, err := flags.NewParser(&options, flags.HelpFlag|flags.PassDoubleDash).Parse(); err != nil {
		return bootstrap.ExitCode(err, os.Stdout, os.Stderr)
	}
	return 0
}
