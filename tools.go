//go:build linux

package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/alecthomas/kingpin/v2"
	_ "github.com/caddy-dns/cloudflare"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	exporter "github.com/compassvpn/xray-exporter/app"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/node_exporter/collector"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/main/commands/all"
	xraycmd "github.com/xtls/xray-core/main/commands/base"
	_ "github.com/xtls/xray-core/main/distro/all"
)

var tools = map[string]func(){
	"xray":          xrayMain,
	"caddy":         caddycmd.Main,
	"node-exporter": nodeExporterMain,
	"xray-exporter": exporter.Main,
}

// xray's CLI. Its run command is in xray's package main, which Go can't
// import, so it's rebuilt here.
func xrayMain() {
	if len(os.Args) < 2 || os.Args[1] != "run" {
		xraycmd.RootCommand.Commands = all.Commands
		xraycmd.Execute()
		return
	}
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	file := fs.String("c", "", "config file")
	test := fs.Bool("test", false, "check the config and exit")
	fs.Parse(os.Args[2:])
	f, err := os.Open(*file)
	must(err)
	cfg, err := core.LoadConfig("json", f)
	f.Close()
	must(err)
	inst, err := core.New(cfg)
	must(err)
	if *test {
		fmt.Println("Configuration OK.")
		return
	}
	must(inst.Start())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	inst.Close()
}

// node_exporter's main in short, since it can't be imported either.
// ContinueOnError matches upstream: one bad mount mustn't fail the scrape.
func nodeExporterMain() {
	listen := kingpin.Flag("web.listen-address", "").Default("127.0.0.1:9100").String()
	noDefaults := kingpin.Flag("collector.disable-defaults", "").Bool()
	level := kingpin.Flag("log.level", "").Default("info").Enum("debug", "info", "warn", "error")
	kingpin.Parse()
	if *noDefaults {
		collector.DisableDefaultCollectors()
	}
	var lvl slog.Level
	lvl.UnmarshalText([]byte(*level))
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	nc, err := collector.NewNodeCollector(logger)
	must(err)
	reg := prometheus.NewRegistry()
	reg.MustRegister(nc)
	http.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError}))
	must(http.ListenAndServe(*listen, nil))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
