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
	"database/sql"
	"os"
	"path/filepath"
	"strings"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/guiconfig"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

// DatabaseInfo describes the active SQLite database and the GUI default.
type DatabaseInfo struct {
	Path        string `json:"path"`
	DefaultPath string `json:"default_path"`
	IsDefault   bool   `json:"is_default"`
	IsFlatpak   bool   `json:"is_flatpak"`
	FlatpakID   string `json:"flatpak_id,omitempty"`
}

// GetDatabaseInfo returns the active database path and default-selection
// metadata for the GUI database chooser.
func (g *GUIService) GetDatabaseInfo(ctx context.Context) (DatabaseInfo, error) {
	return g.databaseInfo()
}

func (g *GUIService) databaseInfo() (DatabaseInfo, error) {
	path, err := g.service().keystoreDBPath()
	if err != nil {
		return DatabaseInfo{}, err
	}
	defaultPath := g.defaultDBPath
	if defaultPath == "" {
		defaultPath = path
	}
	flatpakID := strings.TrimSpace(os.Getenv("FLATPAK_ID"))
	return DatabaseInfo{
		Path:        path,
		DefaultPath: defaultPath,
		IsDefault:   dbPathsEqual(path, defaultPath),
		IsFlatpak:   flatpakID != "",
		FlatpakID:   flatpakID,
	}, nil
}

// SwitchDatabase opens an existing database or creates a new database at the
// user-selected path, remembers it in the GUI config, and makes it active.
// The keystore must be locked because the active DEK is process-wide.
func (g *GUIService) SwitchDatabase(ctx context.Context, path string) (DatabaseInfo, error) {
	g.switchMu.Lock()
	defer g.switchMu.Unlock()
	return g.switchDatabaseLocked(ctx, path, func(normalized string) guiconfig.Config {
		return guiconfig.Config{DBPath: normalized}
	})
}

// UseDefaultDatabase clears the saved GUI database selection and switches back
// to the default database path for this build/environment.
func (g *GUIService) UseDefaultDatabase(ctx context.Context) (DatabaseInfo, error) {
	g.switchMu.Lock()
	defer g.switchMu.Unlock()
	if strings.TrimSpace(g.defaultDBPath) == "" {
		return DatabaseInfo{}, pkgerr.Validation("default database path is unavailable")
	}
	return g.switchDatabaseLocked(ctx, g.defaultDBPath, func(string) guiconfig.Config {
		return guiconfig.Config{}
	})
}

func (g *GUIService) switchDatabaseLocked(ctx context.Context, path string, cfgFor func(string) guiconfig.Config) (DatabaseInfo, error) {
	if g.service().IsKeystoreUnlocked() {
		return DatabaseInfo{}, pkgerr.Conflict("lock the keystore before switching databases")
	}
	normalized, err := normalizeDatabasePath(path)
	if err != nil {
		return DatabaseInfo{}, err
	}
	if info, err := os.Stat(normalized); err == nil {
		if info.IsDir() {
			return DatabaseInfo{}, pkgerr.Validation("database path is a directory: %s", normalized)
		}
		if !info.Mode().IsRegular() {
			return DatabaseInfo{}, pkgerr.Validation("database path is not a regular file: %s", normalized)
		}
	} else if !os.IsNotExist(err) {
		return DatabaseInfo{}, pkgerr.Wrap(pkgerr.KindValidation, err, "failed to inspect database path %s", normalized)
	}

	currentPath, currentErr := g.service().keystoreDBPath()
	same := currentErr == nil && dbPathsEqual(normalized, currentPath)
	if same {
		if err := g.saveDatabaseConfig(cfgFor(normalized)); err != nil {
			return DatabaseInfo{}, err
		}
		g.touchActivity()
		return g.databaseInfo()
	}

	created := false
	if _, err := os.Stat(normalized); os.IsNotExist(err) {
		if err := store.InitializeDBPath(normalized); err != nil {
			return DatabaseInfo{}, pkgerr.Wrap(pkgerr.KindValidation, err, "failed to create database at %s", normalized)
		}
		created = true
	}
	conn, err := store.GetConnection(normalized)
	if err != nil {
		if created {
			removeDatabaseFiles(normalized)
		}
		return DatabaseInfo{}, pkgerr.Wrap(pkgerr.KindValidation, err, "failed to open database at %s", normalized)
	}
	newSvc := New(conn, sqlc.New(conn))
	newSvc.SetAuditContext(AuditSourceGUI, "")
	if err := g.saveDatabaseConfig(cfgFor(normalized)); err != nil {
		_ = conn.Close()
		if created {
			removeDatabaseFiles(normalized)
		}
		return DatabaseInfo{}, err
	}
	g.trackDB(conn)
	g.svc.Store(newSvc)
	g.touchActivity()
	return g.databaseInfo()
}

func normalizeDatabasePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", pkgerr.Validation("database path cannot be empty")
	}
	resolved, err := util.JoinHomeDir(path)
	if err != nil {
		return "", pkgerr.Wrap(pkgerr.KindValidation, err, "failed to resolve database path")
	}
	if !filepath.IsAbs(resolved) {
		resolved, err = filepath.Abs(resolved)
		if err != nil {
			return "", pkgerr.Wrap(pkgerr.KindValidation, err, "failed to resolve database path")
		}
	}
	return filepath.Clean(resolved), nil
}

func dbPathsEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func removeDatabaseFiles(path string) {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(path + suffix)
	}
}

func (g *GUIService) saveDatabaseConfig(cfg guiconfig.Config) error {
	if g.configPath == "" {
		return pkgerr.Internal(nil, "failed to save database selection: GUI config path is unavailable")
	}
	if err := guiconfig.Save(g.configPath, cfg); err != nil {
		return pkgerr.Internal(err, "failed to save database selection")
	}
	return nil
}

func (g *GUIService) trackDB(conn *sql.DB) {
	g.dbMu.Lock()
	g.dbs = append(g.dbs, conn)
	g.dbMu.Unlock()
}

// CloseGUIService closes every database connection opened by the GUI service,
// including databases retired after a database switch.
func CloseGUIService(g *GUIService) {
	if g == nil {
		return
	}
	g.dbMu.Lock()
	dbs := g.dbs
	g.dbs = nil
	g.dbMu.Unlock()
	for _, db := range dbs {
		_ = db.Close()
	}
}
