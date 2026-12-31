// Copyright 2026 Tassok Imam Wasi

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"

	"github.com/tassok-wasi/pkit/internal/cli"
	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/version"

	"github.com/alecthomas/kong"
)

func main() {
	ctx := context.Background()
	dbPath, err := cli.ResolveDBPathFromArgs(os.Args[1:])
	if err != nil {
		fatal(fmt.Errorf("invalid database path: %w", err))
	}

	// Apply color flags early so even --help respects them.
	applyColorArgs(os.Args[1:])
	ctx = ui.WithPrinter(ctx, ui.New(os.Stdout))
	ctx = cli.WithDBPath(ctx, dbPath)

	// No arguments starts the interactive session mode.
	if len(os.Args) == 1 {
		if err := runSession(ctx, dbPath); err != nil {
			fatal(err)
		}
		return
	}

	app := &cli.CLI{}
	kongCtx := kong.Parse(app,
		kong.Name("pkit"),
		kong.Description("A complete internal PKI lifecycle management toolkit."),
		kong.ConfigureHelp(kong.HelpOptions{NoExpandSubcommands: true}),
		kong.Help(cli.StyledHelp),
		kong.Vars{"version": "pkit " + version.Version},
		kong.BindTo(ctx, (*context.Context)(nil)),
	)
	app.ApplyUI()

	selected := ""
	if sel := kongCtx.Selected(); sel != nil {
		selected = sel.Name
	}
	if selected == "init" || selected == "completion" || selected == "man" {
		if err := kongCtx.Run(); err != nil {
			fatal(err)
		}
		return
	}

	if selected == "" || selected == "shell" {
		if err := runSession(ctx, dbPath); err != nil {
			fatal(err)
		}
		return
	}

	connection, svc, err := openUnlockedService(ctx, dbPath)
	if err != nil {
		fatal(err)
	}
	defer connection.Close()
	defer svc.LockKeystore()

	if err := kongCtx.Run(svc); err != nil {
		fatal(err)
	}
}

func applyColorArgs(args []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--no-color":
			ui.SetColorMode("never")
		case strings.HasPrefix(arg, "--color="):
			ui.SetColorMode(strings.TrimPrefix(arg, "--color="))
		case arg == "--color" && i+1 < len(args):
			ui.SetColorMode(args[i+1])
			i++
		}
	}
}

func fatal(err error) {
	p := ui.New(os.Stderr)
	p.Error("%v", err)
	os.Exit(1)
}

func openUnlockedService(ctx context.Context, dbPath string) (*sql.DB, *service.Service, error) {
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("application not initialized. Please run 'pkit init' first")
	}

	connection, err := store.GetConnection(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("database connection error: %w", err)
	}
	if err := connection.Ping(); err != nil {
		_ = connection.Close()
		return nil, nil, fmt.Errorf("cannot connect to database: %w", err)
	}

	svc := service.New(connection, sqlc.New(connection))
	svc.SetAuditContext(service.AuditSourceCLI, "")

	password, err := auth.ReadPassword("Enter keystore password: ")
	if err != nil {
		_ = connection.Close()
		return nil, nil, fmt.Errorf("password prompt error: %w", err)
	}
	if err := svc.UnlockKeystore(ctx, password); err != nil {
		_ = connection.Close()
		return nil, nil, fmt.Errorf("keystore unlock error: %w", err)
	}
	return connection, svc, nil
}

func runSession(ctx context.Context, dbPath string) error {
	connection, svc, err := openUnlockedService(ctx, dbPath)
	if err != nil {
		return err
	}
	defer connection.Close()
	defer svc.LockKeystore()
	return cli.RunSession(ctx, svc, os.Stdin, os.Stdout)
}
