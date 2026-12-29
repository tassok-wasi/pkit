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

package store

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestMigratedSchemaMatchesSchemaSnapshot(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB failed: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")

	backups, err := filepath.Glob(dbPath + ".bak-*")
	if err != nil {
		t.Fatalf("glob backups: %v", err)
	}
	if len(backups) != 0 {
		t.Fatalf("unexpected backup files for fresh database: %v", backups)
	}

	conn, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection failed: %v", err)
	}
	defer conn.Close()

	var version int
	if err := conn.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("read user_version: %v", err)
	}
	if version != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", version, SchemaVersion)
	}

	migratedTables := schemaTables(t, conn)
	snapshotTables := schemaTables(t, testDB)
	if !reflect.DeepEqual(migratedTables, snapshotTables) {
		t.Fatalf("table mismatch between migrations and schema.sql:\n migrations: %v\n schema.sql: %v", migratedTables, snapshotTables)
	}

	for _, table := range migratedTables {
		if table == "goose_db_version" {
			continue
		}
		migratedCols := tableColumns(t, conn, table)
		snapshotCols := tableColumns(t, testDB, table)
		if !reflect.DeepEqual(migratedCols, snapshotCols) {
			t.Fatalf("columns for %s differ between migrations and schema.sql:\n migrations: %v\n schema.sql: %v", table, migratedCols, snapshotCols)
		}
		migratedIdx := tableIndexes(t, conn, table)
		snapshotIdx := tableIndexes(t, testDB, table)
		if !reflect.DeepEqual(migratedIdx, snapshotIdx) {
			t.Fatalf("indexes for %s differ between migrations and schema.sql:\n migrations: %v\n schema.sql: %v", table, migratedIdx, snapshotIdx)
		}
	}
}

func TestMigratedAuditEventCheckConstraints(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	conn, err := GetConnection(filepath.Join(tmpDir, "pkit.db"))
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	defer conn.Close()

	for _, stmt := range []string{
		"INSERT INTO audit_events (event_type) VALUES ('NOT_A_REAL_EVENT')",
		"INSERT INTO audit_events (event_type, entity_type) VALUES ('KEY_CREATED', 'not_an_entity')",
		"INSERT INTO audit_events (event_type, source) VALUES ('KEY_CREATED', 'web')",
	} {
		if _, err := conn.Exec(stmt); err == nil {
			t.Fatalf("expected CHECK constraint failure for %q", stmt)
		}
	}
	if _, err := conn.Exec("INSERT INTO audit_events (event_type, entity_type, source) VALUES ('KEY_CREATED', 'key', 'cli')"); err != nil {
		t.Fatalf("valid audit event insert failed: %v", err)
	}
}

func TestDefaultSettingsSeededAndOverridesPreserved(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")

	conn, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	defaults := map[string]string{
		"crl.default_validity_hours":        "168",
		"crl.auto_generate_on_revoke":       "false",
		"certificate.renewal_window_days":   "30",
		"notifications.expiry_warning_days": "7",
	}
	for key, want := range defaults {
		var value string
		if err := conn.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value); err != nil {
			t.Fatalf("read seeded setting %s: %v", key, err)
		}
		if value != want {
			t.Fatalf("seeded setting %s = %q, want %q", key, value, want)
		}
	}

	if _, err := conn.Exec(`UPDATE settings SET value = '24' WHERE key = 'crl.default_validity_hours'`); err != nil {
		t.Fatalf("override setting: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close conn: %v", err)
	}

	// Reopening must not overwrite user overrides.
	conn, err = GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection reopen: %v", err)
	}
	defer conn.Close()
	var value string
	if err := conn.QueryRow(`SELECT value FROM settings WHERE key = 'crl.default_validity_hours'`).Scan(&value); err != nil {
		t.Fatalf("read overridden setting: %v", err)
	}
	if value != "24" {
		t.Fatalf("overridden setting = %q, want 24", value)
	}
}

func TestGetConnectionRejectsNewerSchemaVersion(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "pkit.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	if _, err := rawDB.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatalf("set future version: %v", err)
	}
	rawDB.Close()

	if _, err := GetConnection(dbPath); err == nil {
		t.Fatal("expected error for newer schema version, got nil")
	}
}

func schemaTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table: %v", err)
		}
		if name == "goose_db_version" {
			continue
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate tables: %v", err)
	}
	sort.Strings(tables)
	return tables
}

func tableColumns(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		t.Fatalf("table_info(%s): %v", table, err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info(%s): %v", table, err)
		}
		cols = append(cols, strings.Join([]string{name, ctype, itoa(notNull), dflt.String, itoa(pk)}, "|"))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate table_info(%s): %v", table, err)
	}
	sort.Strings(cols)
	return cols
}

func tableIndexes(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query("PRAGMA index_list(" + table + ")")
	if err != nil {
		t.Fatalf("index_list(%s): %v", table, err)
	}
	defer rows.Close()
	var indexes []string
	for rows.Next() {
		var seq, unique, partial int
		var name, origin string
		if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			t.Fatalf("scan index_list(%s): %v", table, err)
		}
		indexes = append(indexes, strings.Join([]string{name, itoa(unique), origin, itoa(partial)}, "|"))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate index_list(%s): %v", table, err)
	}
	sort.Strings(indexes)
	return indexes
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	if v == 1 {
		return "1"
	}
	return string(rune('0' + v))
}
