// Package cmd builds mudanza's command tree.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/mudanza/internal/cmd/importcmd"
)

// Root returns the mudanza command.
func Root() *cli.Command {
	return &cli.Command{
		Name:     "mudanza",
		Usage:    "move passwords, one-time codes and passkeys from another password manager into gopass",
		Version:  versioninfo.Short(),
		Commands: []*cli.Command{importcmd.Command()},
	}
}

// Execute runs mudanza with the process arguments and exits non-zero on an
// error.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	err := Root().Run(ctx, os.Args)

	stop()

	if err != nil {
		fmt.Fprintln(os.Stderr, "mudanza:", err)
		os.Exit(1)
	}
}
