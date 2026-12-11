// Command trafend-core runs the Trafend core on its own (design §2.3): a
// local DNS server with filtering, the local API on 127.0.0.1 with a random
// token, and optionally a simulated interception layer. It is the
// development mode and, later, the Windows service.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"trafend.local/core/pkg/engine"
)

func main() {
	def, _ := os.UserConfigDir()
	dataDir := flag.String("data", filepath.Join(def, "Trafend-dev"), "data directory")
	dnsAddr := flag.String("dns", "127.0.0.1:5353", "local DNS server address (empty: none)")
	apiAddr := flag.String("api", "127.0.0.1:0", "local API address (loopback only)")
	simulate := flag.Duration("simulate", 0, "simulate app connections at this interval, e.g. 300ms (0: off)")
	offline := flag.Bool("offline", false, "do not download block lists")
	unsignedCatalog := flag.Bool("catalog-unsigned", false, "use DATA/catalog even unsigned (editing the catalog)")
	wdDir := flag.String("windivert", "", "Windows: intercept for real with WinDivert.dll/WinDivert64.sys from this directory (needs administrator)")
	verbose := flag.Bool("v", false, "debug logging")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	opts := engine.Options{DataDir: *dataDir, DNSAddr: *dnsAddr, NoDownload: *offline, Logger: log,
		CatalogUnsigned: *unsignedCatalog}
	if *wdDir != "" {
		icpt, err := engine.WinDivert(*wdDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trafend-core:", err)
			os.Exit(1)
		}
		opts.Interceptor = icpt
	} else if *simulate > 0 {
		opts.Interceptor = engine.Simulator(*simulate)
	}
	e, err := engine.New(opts)
	if err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := e.Start(ctx); err != nil {
		fail(err)
	}
	ep, closeAPI, err := e.ServeDev(ctx, *apiAddr)
	if err != nil {
		e.Stop()
		fail(err)
	}
	log.Info("Trafend core running", "version", engine.Version, "api", ep.URL, "dns", ep.DNS, "data", *dataDir)
	<-ctx.Done()
	log.Info("stopping")
	closeAPI()
	if err := e.Stop(); err != nil {
		log.Error("stop", "err", err)
	}
	os.Remove(filepath.Join(*dataDir, "api.json"))
	_ = time.Second
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "trafend-core:", err)
	os.Exit(1)
}
