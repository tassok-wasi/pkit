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

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/guiconfig"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestGUIServiceSwitchDatabase(t *testing.T) {
	previous, err := crypto.GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK: %v", err)
	}
	defer func() { _ = crypto.SetActiveDEK(previous) }()

	tmp := t.TempDir()
	db1 := filepath.Join(tmp, "one", "pkit.db")
	if err := store.InitializeDBPath(db1); err != nil {
		t.Fatalf("InitializeDBPath: %v", err)
	}
	conn, err := store.GetConnection(db1)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	svc := New(conn, sqlc.New(conn))
	svc.SetAuditContext(AuditSourceGUI, "")
	svc.LockKeystore()

	configPath := filepath.Join(tmp, "config", "pkit", "gui.json")
	gui := NewGUIServiceWithOptions(svc, GUIOptions{
		ConfigPath:    configPath,
		DefaultDBPath: db1,
	})
	t.Cleanup(func() { CloseGUIService(gui) })

	ctx := context.Background()
	info, err := gui.GetDatabaseInfo(ctx)
	if err != nil {
		t.Fatalf("GetDatabaseInfo: %v", err)
	}
	if !dbPathsEqual(info.Path, db1) || !info.IsDefault {
		t.Fatalf("initial DatabaseInfo = %+v, want default %s", info, db1)
	}

	db2 := filepath.Join(tmp, "two", "pkit.db")
	info, err = gui.SwitchDatabase(ctx, db2)
	if err != nil {
		t.Fatalf("SwitchDatabase: %v", err)
	}
	if !dbPathsEqual(info.Path, db2) || info.IsDefault {
		t.Fatalf("switched DatabaseInfo = %+v, want custom %s", info, db2)
	}
	if _, err := os.Stat(db2); err != nil {
		t.Fatalf("switched database file missing: %v", err)
	}
	cfg, err := guiconfig.Load(configPath)
	if err != nil {
		t.Fatalf("guiconfig.Load: %v", err)
	}
	if !dbPathsEqual(cfg.DBPath, db2) {
		t.Fatalf("saved DBPath = %q, want %q", cfg.DBPath, db2)
	}
	initialized, err := gui.IsKeystoreInitialized(ctx)
	if err != nil {
		t.Fatalf("IsKeystoreInitialized: %v", err)
	}
	if initialized {
		t.Fatal("newly created database should not be initialized")
	}

	if err := crypto.SetActiveDEK(previous); err != nil {
		t.Fatalf("SetActiveDEK: %v", err)
	}
	if _, err := gui.SwitchDatabase(ctx, db1); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("SwitchDatabase unlocked error = %v, want conflict", err)
	}
	gui.LockKeystore()

	info, err = gui.UseDefaultDatabase(ctx)
	if err != nil {
		t.Fatalf("UseDefaultDatabase: %v", err)
	}
	if !dbPathsEqual(info.Path, db1) || !info.IsDefault {
		t.Fatalf("reset DatabaseInfo = %+v, want default %s", info, db1)
	}
	cfg, err = guiconfig.Load(configPath)
	if err != nil {
		t.Fatalf("guiconfig.Load after reset: %v", err)
	}
	if cfg.DBPath != "" {
		t.Fatalf("saved DBPath after reset = %q, want empty", cfg.DBPath)
	}

	if _, err := gui.SwitchDatabase(ctx, tmp); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("SwitchDatabase to directory error = %v, want validation", err)
	}
}
