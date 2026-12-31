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

package guiconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "gui.json")
	want := Config{DBPath: "/home/alice/custom/pkit.db"}
	if err := Save(path, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o, want 0600", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got != want {
		t.Fatalf("Load = %+v, want %+v", got, want)
	}
}

func TestLoadMissingReturnsEmpty(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.DBPath != "" {
		t.Fatalf("Load missing = %+v, want empty", got)
	}
}

func TestLoadRejectsInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gui.json")
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load invalid JSON error = nil, want error")
	}
}

func TestSaveRejectsEmptyPath(t *testing.T) {
	if err := Save("", Config{DBPath: "/tmp/x"}); err == nil {
		t.Fatal("Save empty path error = nil, want error")
	}
}

func TestSaveOverwritesAndSecuresDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cfg")
	path := filepath.Join(dir, "gui.json")
	if err := Save(path, Config{DBPath: "/first"}); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := Save(path, Config{DBPath: "/second"}); err != nil {
		t.Fatalf("second Save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.DBPath != "/second" {
		t.Fatalf("DBPath = %q, want /second", got.DBPath)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("config dir mode = %o, want 0700", info.Mode().Perm())
	}
}

func TestDefaultPathAndLoadDefault(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	path, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if path != filepath.Join(configDir, "pkit", "gui.json") {
		t.Fatalf("DefaultPath = %q", path)
	}
	cfg, gotPath, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault missing: %v", err)
	}
	if gotPath != path || cfg.DBPath != "" {
		t.Fatalf("LoadDefault missing = %+v, %q", cfg, gotPath)
	}
	if err := Save(path, Config{DBPath: "/custom/pkit.db"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	cfg, _, err = LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if cfg.DBPath != "/custom/pkit.db" {
		t.Fatalf("LoadDefault DBPath = %q", cfg.DBPath)
	}
}
