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
	"os"
	"text/tabwriter"

	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/service"
)

type InfoCmd struct{}

func (c *InfoCmd) Run(ctx context.Context, svc *service.Service) error {
	info, err := svc.KeystoreInfo(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("Database path:      %s\n", info.DBPath)
	fmt.Printf("Schema version:     %d\n", info.SchemaVersion)
	fmt.Printf("Goose version:      %d\n", info.GooseVersion)
	fmt.Printf("Keystore initialized:  %t\n", info.KeystoreInitialized)
	fmt.Printf("Backups:            %d\n", info.BackupCount)
	fmt.Printf("Database size:      %d bytes\n", info.SizeBytes)
	if !info.ModifiedAt.IsZero() {
		fmt.Printf("Last modified:      %s\n", info.ModifiedAt.Format("2006-01-02 15:04:05"))
	}
	return nil
}

type ChangePasswordCmd struct{}

func (c *ChangePasswordCmd) Run(ctx context.Context, svc *service.Service) error {
	oldPassword, newPassword, err := auth.ReadPasswordChange()
	if err != nil {
		return err
	}
	if err := svc.ChangeKeystorePassword(ctx, oldPassword, newPassword); err != nil {
		return err
	}
	fmt.Println("Keystore password changed successfully.")
	return nil
}

type BackupCmd struct {
	Path string `name:"path" short:"p" help:"Destination file path for the backup (default: timestamped file next to the database)."`
}

func (c *BackupCmd) Run(ctx context.Context, svc *service.Service) error {
	info, err := svc.BackupNow(ctx, c.Path)
	if err != nil {
		return err
	}
	fmt.Printf("Backup created: %s (%d bytes)\n", info.Path, info.Size)
	return nil
}

type BackupsCmd struct{}

func (c *BackupsCmd) Run(ctx context.Context, svc *service.Service) error {
	backups, err := svc.ListBackups(ctx)
	if err != nil {
		return err
	}
	if len(backups) == 0 {
		fmt.Println("No backups found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "NAME\tSIZE\tMODIFIED AT\tPATH")
	fmt.Fprintln(w, "----\t----\t-----------\t----")
	for _, backup := range backups {
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n",
			backup.Name,
			backup.Size,
			backup.ModifiedAt.Format("2006-01-02 15:04:05"),
			backup.Path,
		)
	}
	return w.Flush()
}

type RestoreCmd struct {
	Path string `arg:"" help:"Path or file name of the backup to restore."`
}

func (c *RestoreCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.RestoreBackup(ctx, c.Path)
	if err != nil {
		return err
	}
	fmt.Printf("Restored database from: %s\n", result.RestoredFrom)
	fmt.Printf("Previous database saved as safety backup: %s\n", result.SafetyBackup)
	fmt.Println("The keystore is now locked. Unlock it again before using private-key operations.")
	return nil
}

type DeleteBackupCmd struct {
	Paths []string `arg:"" help:"Backup file names or paths to delete."`
}

func (c *DeleteBackupCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.DeleteBackups(ctx, c.Paths); err != nil {
		return err
	}
	fmt.Printf("Deleted %d backup(s).\n", len(c.Paths))
	return nil
}

type DeleteAllBackupsCmd struct{}

func (c *DeleteAllBackupsCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.DeleteAllBackups(ctx); err != nil {
		return err
	}
	fmt.Println("Deleted all backups.")
	return nil
}

type CheckCmd struct{}

func (c *CheckCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.CheckIntegrity(ctx); err != nil {
		return err
	}
	fmt.Println("Keystore database integrity check passed.")
	return nil
}
