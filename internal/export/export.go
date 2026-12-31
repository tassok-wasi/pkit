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

// Package export holds UI-independent export artifacts and filesystem helpers.
// The service layer produces Artifact values; CLI or GUI adapters decide the
// destination path and write the bytes.
package export

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/util"
)

// Artifact is a formatted export payload ready to be written by an adapter.
type Artifact struct {
	Filename string      `json:"filename"`
	Content  []byte      `json:"content"`
	Mode     os.FileMode `json:"mode"`
	Format   string      `json:"format"`
	MimeType string      `json:"mime_type"`
}

// WriteFile writes content atomically to path using mode.
func WriteFile(path string, content []byte, mode os.FileMode) error {
	targetDir := filepath.Dir(path)
	if targetDir != "." && targetDir != "" {
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return pkgerr.Internal(err, "failed to create target directory %s", targetDir)
		}
	}
	tmp, err := os.CreateTemp(targetDir, ".pkit-export-*")
	if err != nil {
		return pkgerr.Internal(err, "failed to create temporary export file")
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return pkgerr.Internal(err, "failed to set export file permissions")
	}
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return pkgerr.Internal(err, "failed to write export file")
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return pkgerr.Internal(err, "failed to sync export file")
	}
	if err := tmp.Close(); err != nil {
		return pkgerr.Internal(err, "failed to close export file")
	}
	if err := os.Rename(tmpPath, path); err != nil {
		if runtime.GOOS != "windows" {
			return pkgerr.Internal(err, "failed to write export file %s", path)
		}
		// Windows cannot rename over an existing file.
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return pkgerr.Internal(err, "failed to replace export file %s", path)
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return pkgerr.Internal(err, "failed to write export file %s", path)
		}
	}
	return nil
}

// Write writes an artifact to path.
func Write(path string, artifact Artifact) error {
	return WriteFile(path, artifact.Content, artifact.Mode)
}

// ResolvePath resolves a user-supplied path to a concrete file path using
// defaultFilename when the input is empty, a directory, or has no extension.
func ResolvePath(inputPath, defaultFilename string) (string, error) {
	if inputPath == "" {
		return defaultFilename, nil
	}
	resolvedPath, err := util.JoinHomeDir(inputPath)
	if err != nil {
		return "", pkgerr.Wrap(pkgerr.KindValidation, err, "failed to resolve export path")
	}
	if fi, err := os.Stat(resolvedPath); err == nil {
		if fi.IsDir() {
			return filepath.Join(resolvedPath, defaultFilename), nil
		}
		return resolvedPath, nil
	}
	if strings.HasSuffix(inputPath, "/") || strings.HasSuffix(inputPath, "\\") || filepath.Ext(resolvedPath) == "" {
		return filepath.Join(resolvedPath, defaultFilename), nil
	}
	return resolvedPath, nil
}

// ResolveKeyPaths resolves destination paths for a private/public key pair.
func ResolveKeyPaths(inputPath, privateFilename, publicFilename string) (string, string, error) {
	if inputPath == "" {
		return privateFilename, publicFilename, nil
	}
	resolvedPath, err := util.JoinHomeDir(inputPath)
	if err != nil {
		return "", "", pkgerr.Wrap(pkgerr.KindValidation, err, "failed to resolve output path")
	}
	fi, statErr := os.Stat(resolvedPath)
	isDir := statErr == nil && fi.IsDir()
	if isDir || strings.HasSuffix(inputPath, "/") || strings.HasSuffix(inputPath, "\\") || filepath.Ext(resolvedPath) == "" {
		return filepath.Join(resolvedPath, privateFilename), filepath.Join(resolvedPath, publicFilename), nil
	}
	dir := filepath.Dir(resolvedPath)
	baseName := filepath.Base(resolvedPath)
	if pathExt := filepath.Ext(baseName); pathExt != "" {
		baseName = strings.TrimSuffix(baseName, pathExt)
	}
	privateExt := filepath.Ext(privateFilename)
	publicExt := filepath.Ext(publicFilename)
	return filepath.Join(dir, baseName+"_private_key"+privateExt),
		filepath.Join(dir, baseName+"_public_key"+publicExt), nil
}

// DefaultFilename builds a safe lower-case snake_case export filename.
func DefaultFilename(name, ext string) string {
	safe := util.SanitizeFilename(strings.ToLower(name), "exported_item")
	return safe + ext
}
