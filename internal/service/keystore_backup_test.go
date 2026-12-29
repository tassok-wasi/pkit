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
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestServiceKeystoreBackupRestore(t *testing.T) {
	tmpDir := t.TempDir()
	if err := store.InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	db, err := store.GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	svc := New(db, sqlc.New(db))
	ctx := context.Background()
	defer db.Close()

	previousDEK, _ := crypto.GetActiveDEK()
	defer func() {
		if len(previousDEK) == crypto.DEKSize {
			_ = crypto.SetActiveDEK(previousDEK)
		} else {
			crypto.ClearActiveDEK()
		}
	}()

	if err := svc.InitializeKeystore(ctx, "backup-password"); err != nil {
		t.Fatalf("InitializeKeystore: %v", err)
	}
	if _, err := svc.SetSetting(ctx, "backup.test", "before"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}

	info, err := svc.KeystoreInfo(ctx)
	if err != nil {
		t.Fatalf("KeystoreInfo: %v", err)
	}
	if info.DBPath != dbPath || info.SchemaVersion != store.SchemaVersion || info.GooseVersion <= 0 || !info.KeystoreInitialized {
		t.Fatalf("unexpected KeystoreInfo: %+v", info)
	}
	if info.BackupCount != 0 {
		t.Fatalf("BackupCount = %d, want 0", info.BackupCount)
	}

	backup, err := svc.BackupNow(ctx, "")
	if err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	if backup.Size <= 0 || filepath.Dir(backup.Path) != tmpDir {
		t.Fatalf("unexpected backup info: %+v", backup)
	}
	backups, err := svc.ListBackups(ctx)
	if err != nil || len(backups) != 1 || backups[0].Path != backup.Path {
		t.Fatalf("ListBackups = %+v, err=%v", backups, err)
	}
	if err := svc.CheckIntegrity(ctx); err != nil {
		t.Fatalf("CheckIntegrity: %v", err)
	}
	eventsBeforeRestore, err := svc.ListAuditEvents(ctx, 50, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents before restore: %v", err)
	}
	seenBeforeRestore := map[string]bool{}
	for _, event := range eventsBeforeRestore {
		seenBeforeRestore[event.EventType] = true
	}
	for _, eventType := range []string{"KEYSTORE_BACKED_UP", "KEYSTORE_INTEGRITY_CHECKED"} {
		if !seenBeforeRestore[eventType] {
			t.Fatalf("missing audit event %s before restore in %+v", eventType, seenBeforeRestore)
		}
	}

	if _, err := svc.SetSetting(ctx, "backup.test", "after"); err != nil {
		t.Fatalf("SetSetting mutate: %v", err)
	}
	activeDEK, err := crypto.GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK: %v", err)
	}

	result, err := svc.RestoreBackup(ctx, filepath.Base(backup.Path))
	if err != nil {
		t.Fatalf("RestoreBackup by base name: %v", err)
	}
	if result.RestoredFrom != backup.Path || result.SafetyBackup == "" {
		t.Fatalf("unexpected RestoreResult: %+v", result)
	}
	if _, err := os.Stat(result.SafetyBackup); err != nil {
		t.Fatalf("safety backup missing: %v", err)
	}
	if _, err := crypto.GetActiveDEK(); err == nil {
		t.Fatal("expected keystore to be locked after restore")
	}

	value, err := svc.GetSetting(ctx, "backup.test")
	if err != nil {
		t.Fatalf("GetSetting after restore: %v", err)
	}
	if value != "before" {
		t.Fatalf("setting after restore = %q, want before", value)
	}
	if err := svc.UnlockKeystore(ctx, "backup-password"); err != nil {
		t.Fatalf("UnlockKeystore after restore: %v", err)
	}
	unlockedDEK, err := crypto.GetActiveDEK()
	if err != nil || string(unlockedDEK) != string(activeDEK) {
		t.Fatalf("DEK after restore/unlock mismatch: err=%v", err)
	}

	events, err := svc.ListAuditEvents(ctx, 50, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	seen := map[string]bool{}
	for _, event := range events {
		seen[event.EventType] = true
	}
	if !seen["KEYSTORE_RESTORED"] {
		t.Fatalf("missing audit event KEYSTORE_RESTORED in %+v", seen)
	}

	// Invalid restore must return a validation error and leave the service usable.
	invalidPath := filepath.Join(tmpDir, fmt.Sprintf("pkit.db.bak-invalid-%d", time.Now().UnixNano()))
	if err := os.WriteFile(invalidPath, []byte("bad backup"), 0o600); err != nil {
		t.Fatalf("write invalid backup: %v", err)
	}
	if _, err := svc.RestoreBackup(ctx, invalidPath); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("RestoreBackup invalid kind error = %v", err)
	}
	if _, err := svc.GetSetting(ctx, "backup.test"); err != nil {
		t.Fatalf("service unusable after rejected restore: %v", err)
	}
}
