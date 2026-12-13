package main

import (
	"testing"

	"github.com/dihedron/openstack-spiffe/internal/command/bootstrap/bootstraptest"
)

func TestRunExitCodes(t *testing.T) { bootstraptest.RunExitCodes(t, run) }
