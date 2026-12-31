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

package testutil

import (
	"testing"

	_ "modernc.org/sqlite"
)

func TestGetInMemoryDB(t *testing.T) {
	db, err := GetInMemoryDB("testutil_basic")
	if err != nil {
		t.Fatalf("GetInMemoryDB: %v", err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	var fk int
	if err := db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d, want 1", fk)
	}
}

func TestInitializeTestDB(t *testing.T) {
	db, err := InitializeTestDB("testutil_init", `CREATE TABLE items (id TEXT PRIMARY KEY);`)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO items (id) VALUES ('a')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := InitializeTestDB("testutil_bad_schema", `NOT VALID SQL`); err == nil {
		t.Fatal("InitializeTestDB invalid schema error = nil, want error")
	}
}
