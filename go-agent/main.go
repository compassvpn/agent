//go:build linux

// compassvpn-agent is the whole CompassVPN agent in one binary.
//
//	compassvpn-agent setup|start|stop|run|update|configs|logs|version
//	compassvpn-agent xray|caddy|node-exporter|xray-exporter [args]
//
// The second form runs a linked tool, each one the upstream code at the
// version go.mod pins. The agent starts every tool as a child process of this
// same binary, so each one still runs and restarts on its own.
package main

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/caddyserver/caddy/v2"
	"github.com/xtls/xray-core/core"

	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
	"github.com/compassvpn/agent/run"
	"github.com/compassvpn/agent/service"
	"github.com/compassvpn/agent/setup"
)

var version = "dev" // set at build time, see build.sh

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	name, args := os.Args[1], os.Args[2:]
	if tool, ok := tools[name]; ok {
		os.Args = append([]string{name}, args...)
		tool()
		return
	}
	var err error
	switch name {
	case "setup":
		err = setup.Run(load())
	case "start":
		envFile := "env_file"
		if len(args) > 0 {
			envFile = args[0]
		}
		err = service.Start(envFile, version)
	case "stop":
		err = service.Stop()
	case "run":
		err = run.Main(load(), version)
	case "update":
		err = service.Update(version)
	case "configs":
		err = service.Configs()
	case "logs":
		err = service.Logs(args)
	case "version":
		printVersions()
	default:
		usage()
	}
	if err != nil {
		logx.Error("Failed", "command", name, "error", err)
		os.Exit(1)
	}
}

// load reads the agent's env file and sets the log level from DEBUG.
func load() env.Env {
	e, err := env.Load(env.File)
	if err != nil {
		logx.Error("Couldn't read the env file", "path", env.File, "error", err)
		os.Exit(1)
	}
	logx.SetDebug(e.On("DEBUG"))
	return e
}

func printVersions() {
	caddyVersion, _ := caddy.Version()
	fmt.Println("compassvpn-agent", version)
	fmt.Println("xray", core.Version())
	fmt.Println("caddy", caddyVersion)
	deps := map[string]string{}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, m := range bi.Deps {
			deps[m.Path] = m.Version
		}
	}
	fmt.Println("node-exporter", deps["github.com/prometheus/node_exporter"])
	fmt.Println("xray-exporter", deps["github.com/compassvpn/xray-exporter"])
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: compassvpn-agent <command>

  start [env_file]  install and start the agent (default ./env_file)
  stop              stop the agent and remove what start installed
  update            update to the latest release
  configs           print the client links and their test results
  logs [args]       show the agent's logs (journalctl args, e.g. -f)
  version           print the agent and tool versions
  setup, run       what the systemd unit runs

  xray, caddy, node-exporter, xray-exporter [args]   run a linked tool
`)
	os.Exit(2)
}
