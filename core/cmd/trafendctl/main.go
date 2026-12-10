// Command trafendctl calls the local API of a running development-mode
// core: trafendctl [-data dir] <method> [json-params]. "watch <topic>"
// prints pushed events.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"trafend.local/core/pkg/client"
)

func main() {
	def, _ := os.UserConfigDir()
	dataDir := flag.String("data", filepath.Join(def, "Trafend-dev"), "core data directory")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: trafendctl [-data dir] <method> [json params]\n       trafendctl watch <topic>\nmethods: status.get summary.today apps.list log.query diag.export settings.list prompts.list …")
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	ep, err := client.ReadEndpoint(*dataDir)
	if err != nil {
		fail(fmt.Errorf("is the core running? %w", err))
	}
	ctx := context.Background()
	c, err := client.Dial(ctx, ep)
	if err != nil {
		fail(err)
	}
	defer c.Close()
	if flag.Arg(0) == "watch" {
		err := c.Subscribe(ctx, flag.Arg(1), func(ev string, data json.RawMessage) {
			fmt.Printf("%s %s %s\n", time.Now().Format("15:04:05"), ev, data)
		})
		if err != nil {
			fail(err)
		}
		<-c.Done()
		return
	}
	var params any
	if flag.NArg() > 1 {
		if err := json.Unmarshal([]byte(flag.Arg(1)), &params); err != nil {
			fail(fmt.Errorf("params: %w", err))
		}
	}
	var out json.RawMessage
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := c.Call(ctx, flag.Arg(0), params, &out); err != nil {
		fail(err)
	}
	var s string
	if json.Unmarshal(out, &s) == nil {
		fmt.Println(s)
		return
	}
	var v any
	json.Unmarshal(out, &v)
	pretty, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(pretty))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "trafendctl:", err)
	os.Exit(1)
}
