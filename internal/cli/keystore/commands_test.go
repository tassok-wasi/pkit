// Copyright 2026 Tassok Imam Wasi
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package keystore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestMain(m *testing.M) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		panic(err)
	}
	if err := crypto.SetActiveDEK(dek); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func newFileService(t *testing.T) (*service.Service, string) {
	t.Helper()
	dir := t.TempDir()
	if err := store.InitializeDB(dir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(dir, "pkit.db")
	db, err := store.GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc := service.New(db, sqlc.New(db))
	ctx := context.Background()
	if err := svc.InitializeKeystore(ctx, "initial-password"); err != nil {
		t.Fatalf("InitializeKeystore: %v", err)
	}
	return svc, dir
}

func testContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(context.Background(), ui.New(&buf)), &buf
}

func TestInfoAndCheckCmd(t *testing.T) {
	svc, _ := newFileService(t)
	ctx, buf := testContext()
	if err := (&InfoCmd{}).Run(ctx, svc); err != nil {
		t.Fatalf("InfoCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Database path")) || !bytes.Contains(buf.Bytes(), []byte("Schema version")) {
		t.Fatalf("info output = %s", buf.String())
	}
	buf.Reset()
	if err := (&CheckCmd{}).Run(ctx, svc); err != nil {
		t.Fatalf("CheckCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("integrity check passed")) {
		t.Fatalf("check output = %s", buf.String())
	}
}

func TestChangePasswordCmd(t *testing.T) {
	svc, _ := newFileService(t)
	ctx, buf := testContext()
	t.Setenv(auth.PasswordEnvVar, "initial-password")
	t.Setenv(auth.NewPasswordEnvVar, "new-password")
	if err := (&ChangePasswordCmd{}).Run(ctx, svc); err != nil {
		t.Fatalf("ChangePasswordCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("password changed")) {
		t.Fatalf("change password output = %s", buf.String())
	}
	if err := svc.UnlockKeystore(ctx, "new-password"); err != nil {
		t.Fatalf("UnlockKeystore with new password: %v", err)
	}
}

func TestBackupCommands(t *testing.T) {
	svc, dir := newFileService(t)
	ctx, buf := testContext()

	custom := filepath.Join(dir, "pkit.db.bak-custom")
	if err := (&BackupCmd{Path: custom}).Run(ctx, svc); err != nil {
		t.Fatalf("BackupCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Backup created")) {
		t.Fatalf("backup output = %s", buf.String())
	}
	if err := (&BackupCmd{Path: filepath.Join(dir, "missing", "backup.db")}).Run(ctx, svc); err == nil {
		t.Fatal("BackupCmd to missing directory error = nil")
	}

	buf.Reset()
	if err := (&BackupsCmd{}).Run(ctx, svc); err != nil {
		t.Fatalf("BackupsCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("pkit.db.bak-custom")) {
		t.Fatalf("backups output = %s", buf.String())
	}
	buf.Reset()
	if err := (&BackupsCmd{JSON: true}).Run(ctx, svc); err != nil {
		t.Fatalf("BackupsCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("pkit.db.bak-custom")) {
		t.Fatalf("backups JSON output = %s", buf.String())
	}

	if err := (&DeleteBackupCmd{Paths: []string{"pkit.db.bak-custom"}}).Run(ctx, svc); err == nil {
		t.Fatal("DeleteBackupCmd without --yes error = nil")
	}
	if err := (&DeleteBackupCmd{Paths: []string{"pkit.db.bak-custom"}, Yes: true}).Run(ctx, svc); err != nil {
		t.Fatalf("DeleteBackupCmd: %v", err)
	}
	if err := (&DeleteBackupCmd{Paths: []string{"pkit.db.bak-custom"}, Yes: true}).Run(ctx, svc); err == nil {
		t.Fatal("deleting missing backup error = nil")
	}

	if _, err := svc.BackupNow(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := (&DeleteAllBackupsCmd{}).Run(ctx, svc); err == nil {
		t.Fatal("DeleteAllBackupsCmd without --yes error = nil")
	}
	if err := (&DeleteAllBackupsCmd{Yes: true}).Run(ctx, svc); err != nil {
		t.Fatalf("DeleteAllBackupsCmd: %v", err)
	}
	backups, err := svc.ListBackups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("remaining backups = %v, want none", backups)
	}
}

func TestRestoreCmd(t *testing.T) {
	svc, _ := newFileService(t)
	ctx, buf := testContext()
	backup, err := svc.BackupNow(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := (&RestoreCmd{Path: backup.Name}).Run(ctx, svc); err == nil {
		t.Fatal("RestoreCmd without --yes error = nil")
	}
	if err := (&RestoreCmd{Path: backup.Name, Yes: true}).Run(ctx, svc); err != nil {
		t.Fatalf("RestoreCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Restored database from")) || !bytes.Contains(buf.Bytes(), []byte("safety backup")) {
		t.Fatalf("restore output = %s", buf.String())
	}
	if err := (&RestoreCmd{Path: "missing-backup.db", Yes: true}).Run(ctx, svc); err == nil {
		t.Fatal("RestoreCmd missing backup error = nil")
	}
}
