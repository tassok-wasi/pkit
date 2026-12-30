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

package keystore

import (
	"context"
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type InfoCmd struct{}

func (c *InfoCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	info, err := svc.KeystoreInfo(ctx)
	if err != nil {
		return err
	}
	pairs := []ui.KV{
		{Key: "Database path", Value: info.DBPath},
		{Key: "Schema version", Value: fmt.Sprintf("%d", info.SchemaVersion)},
		{Key: "Goose version", Value: fmt.Sprintf("%d", info.GooseVersion)},
		{Key: "Keystore initialized", Value: fmt.Sprintf("%t", info.KeystoreInitialized)},
		{Key: "Backups", Value: fmt.Sprintf("%d", info.BackupCount)},
		{Key: "Database size", Value: fmt.Sprintf("%d bytes", info.SizeBytes)},
	}
	if !info.ModifiedAt.IsZero() {
		pairs = append(pairs, ui.KV{Key: "Last modified", Value: ui.FormatTime(info.ModifiedAt)})
	}
	p.KVBlock(pairs, "")
	return nil
}

type ChangePasswordCmd struct{}

func (c *ChangePasswordCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	oldPassword, newPassword, err := auth.ReadPasswordChange()
	if err != nil {
		return err
	}
	if err := svc.ChangeKeystorePassword(ctx, oldPassword, newPassword); err != nil {
		return err
	}
	p.Success("Keystore password changed successfully.")
	return nil
}

type BackupCmd struct {
	Path string `name:"path" short:"p" help:"Destination file path for the backup (default: timestamped file next to the database)."`
}

func (c *BackupCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	info, err := svc.BackupNow(ctx, c.Path)
	if err != nil {
		return err
	}
	p.Success("Backup created: %s (%d bytes)", info.Path, info.Size)
	return nil
}

type BackupsCmd struct {
	JSON bool `name:"json" short:"j" help:"Output backups in JSON format."`
}

func (c *BackupsCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	backups, err := svc.ListBackups(ctx)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(backups)
	}
	if len(backups) == 0 {
		p.Hint("No backups found.")
		return nil
	}
	rows := make([][]ui.Cell, 0, len(backups))
	for _, backup := range backups {
		rows = append(rows, []ui.Cell{
			ui.Plain(backup.Name),
			ui.Plain(fmt.Sprintf("%d", backup.Size)),
			ui.Plain(ui.FormatTime(backup.ModifiedAt)),
			ui.Plain(backup.Path),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "Name"},
			{Header: "Size", Align: ui.AlignRight},
			{Header: "Modified At"},
			{Header: "Path"},
		},
		Rows: rows,
	})
	return nil
}

type RestoreCmd struct {
	Path string `arg:"" help:"Path or file name of the backup to restore."`
	Yes  bool   `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *RestoreCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Restore database from %s? The keystore will be locked.", c.Path), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	result, err := svc.RestoreBackup(ctx, c.Path)
	if err != nil {
		return err
	}
	p.Success("Restored database from: %s", result.RestoredFrom)
	p.Info("Previous database saved as safety backup: %s", result.SafetyBackup)
	p.Hint("The keystore is now locked. Unlock it again before using private-key operations.")
	return nil
}

type DeleteBackupCmd struct {
	Paths []string `arg:"" help:"Backup file names or paths to delete."`
	Yes   bool     `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *DeleteBackupCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Delete %d backup file(s)?", len(c.Paths)), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	if err := svc.DeleteBackups(ctx, c.Paths); err != nil {
		return err
	}
	p.Success("Deleted %d backup(s).", len(c.Paths))
	return nil
}

type DeleteAllBackupsCmd struct {
	Yes bool `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *DeleteAllBackupsCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, "Delete all keystore backups?", c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	if err := svc.DeleteAllBackups(ctx); err != nil {
		return err
	}
	p.Success("Deleted all backups.")
	return nil
}

type CheckCmd struct{}

func (c *CheckCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	if err := svc.CheckIntegrity(ctx); err != nil {
		return err
	}
	p.Success("Keystore database integrity check passed.")
	return nil
}
