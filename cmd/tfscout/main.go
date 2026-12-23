// Command tfscout compares Terraform state with a real AWS account.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/maheshbhatiya73/tfscout/internal/cli"
)

// version is set by the release build.
var version = ""

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app := &cli.App{
		Version: buildVersion(), In: os.Stdin, Out: os.Stdout, Err: os.Stderr,
		Connect: cli.ConnectAWS,
	}
	return app.Run(ctx, os.Args[1:])
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version // Set by "go install ...@v1.0.0".
	}
	return "dev"
}
