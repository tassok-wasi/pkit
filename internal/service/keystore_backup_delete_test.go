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

package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestServiceDeleteBackups(t *testing.T) {
	tmpDir := t.TempDir()
	if err := store.InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	db, err := store.GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	defer db.Close()
	svc := New(db, sqlc.New(db))
	ctx := context.Background()

	createBackups := func(n int) []store.BackupInfo {
		t.Helper()
		created := make([]store.BackupInfo, 0, n)
		for range n {
			backup, err := svc.BackupNow(ctx, store.DefaultBackupPath(dbPath))
			if err != nil {
				t.Fatalf("BackupNow: %v", err)
			}
			created = append(created, backup)
		}
		return created
	}

	if err := svc.DeleteBackups(ctx, nil); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("DeleteBackups empty kind error = %v", err)
	}
	if err := svc.DeleteBackup(ctx, ""); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("DeleteBackup empty kind error = %v", err)
	}
	if err := svc.DeleteBackup(ctx, dbPath); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("DeleteBackup active db kind error = %v", err)
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("active db was touched: %v", err)
	}

	// Delete one by full path and one by bare filename.
	backups := createBackups(3)
	if err := svc.DeleteBackup(ctx, backups[0].Path); err != nil {
		t.Fatalf("DeleteBackup path: %v", err)
	}
	if err := svc.DeleteBackup(ctx, backups[1].Name); err != nil {
		t.Fatalf("DeleteBackup name: %v", err)
	}
	remaining, err := svc.ListBackups(ctx)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(remaining) != 1 || remaining[0].Path != backups[2].Path {
		t.Fatalf("remaining backups = %+v, want only %s", remaining, backups[2].Path)
	}

	// Delete selected group.
	more := createBackups(2)
	selected := []string{remaining[0].Path, more[0].Path}
	if err := svc.DeleteBackups(ctx, selected); err != nil {
		t.Fatalf("DeleteBackups: %v", err)
	}
	remaining, err = svc.ListBackups(ctx)
	if err != nil {
		t.Fatalf("ListBackups after batch: %v", err)
	}
	if len(remaining) != 1 || remaining[0].Path != more[1].Path {
		t.Fatalf("remaining backups after batch = %+v, want only %s", remaining, more[1].Path)
	}

	// Delete all remaining.
	createBackups(2)
	if err := svc.DeleteAllBackups(ctx); err != nil {
		t.Fatalf("DeleteAllBackups: %v", err)
	}
	remaining, err = svc.ListBackups(ctx)
	if err != nil {
		t.Fatalf("ListBackups after delete all: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("remaining backups after delete all = %+v, want none", remaining)
	}
	if err := svc.DeleteAllBackups(ctx); err != nil {
		t.Fatalf("DeleteAllBackups when empty: %v", err)
	}

	events, err := svc.ListAuditEvents(ctx, 100, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	seen := map[string]bool{}
	for _, event := range events {
		seen[event.EventType] = true
	}
	if !seen["KEYSTORE_BACKUP_DELETED"] || !seen["KEYSTORE_BACKUPS_DELETED"] {
		t.Fatalf("missing backup deletion audit events in %+v", seen)
	}
}
