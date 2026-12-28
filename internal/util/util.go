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

// Package util holds small, domain-independent string, path, and formatting
// helpers shared across pkit packages.
package util

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// SplitCSV splits a comma-separated string into trimmed, non-empty segments.
func SplitCSV(in string) []string {
	if strings.TrimSpace(in) == "" {
		return nil
	}
	var out []string
	for segment := range strings.SplitSeq(in, ",") {
		if trimmed := strings.TrimSpace(segment); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ToSnakeCase converts a string to lowercase and replaces spaces/special characters with underscores.
func ToSnakeCase(str string) string {
	lower := strings.ToLower(strings.TrimSpace(str))

	// 2. Replace one or more consecutive spaces, hyphens, or special chars with a single underscore
	reg := regexp.MustCompile(`[\s\-_]+`)
	snake := reg.ReplaceAllString(lower, "_")

	return snake
}

// SanitizeFilename safely truncates path operators and filters malicious special characters.
func SanitizeFilename(input string, fallback string) string {
	cleaned := strings.ReplaceAll(input, "..", "")
	cleaned = strings.ReplaceAll(cleaned, "/", "")
	cleaned = strings.ReplaceAll(cleaned, "\\", "")

	reg := regexp.MustCompile(`[^a-zA-Z0-9_\-\. ]+`)
	cleaned = reg.ReplaceAllString(cleaned, "")

	cleaned = strings.TrimSpace(cleaned)

	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return fallback
	}

	if len(cleaned) > 200 {
		cleaned = cleaned[:200]
	}

	return cleaned
}

var durationRegex = regexp.MustCompile(`^(\d+)([hdy])$`)

// ParseTTLToHours parses duration strings like "1000h", "30d", "10y" into total hours.
func ParseTTLToHours(ttlStr string) (int, error) {
	matches := durationRegex.FindStringSubmatch(ttlStr)
	if len(matches) != 3 {
		return 0, fmt.Errorf("invalid duration format %q: must be a number followed by 'h', 'd', or 'y' (e.g., 1000h, 30d, 10y)", ttlStr)
	}

	value, err := strconv.Atoi(matches[1])
	if err != nil {
		return 0, fmt.Errorf("invalid number in duration: %v", err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("duration must be greater than zero")
	}

	unit := matches[2]
	switch unit {
	case "h":
		return value, nil
	case "d":
		return value * 24, nil
	case "y":
		// Approximating a year as 365 days (8760 hours)
		return value * 24 * 365, nil
	default:
		return 0, fmt.Errorf("unsupported time unit: %s", unit)
	}
}

// JoinHomeDir expands a leading "~/" into the user's home directory.
func JoinHomeDir(filePath string) (string, error) {
	if strings.HasPrefix(filePath, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to get home directory: %w", err)
		}
		resolvedPath := filepath.Join(home, filePath[2:])
		return resolvedPath, nil
	}
	return filePath, nil
}

// ResolveDestinationPath resolves a user-supplied output path into a concrete file path.
func ResolveDestinationPath(inputPath, defaultName, defaultExt string) (string, error) {
	defaultFilename := SanitizeFilename(strings.ToLower(defaultName), "exported_item") + defaultExt
	if inputPath == "" {
		return defaultFilename, nil
	}

	resolvedPath, err := JoinHomeDir(inputPath)
	if err != nil {
		return "", err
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

// ReadFile reads a file, expanding a leading "~/" in the path.
func ReadFile(path string) ([]byte, error) {
	fullPath, err := JoinHomeDir(path)
	if err != nil {
		return nil, err
	}

	bytes, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	return bytes, nil
}

// TruncateHex renders the first 16 bytes of a byte slice as hex.
func TruncateHex(b []byte) string {
	if len(b) == 0 {
		return "empty"
	}
	fullHex := hex.EncodeToString(b)
	if len(fullHex) > 32 {
		return fullHex[:32]
	}
	return fullHex
}

// FormatFingerprint formats a byte slice fingerprint into standard double-spaced format (e.g., "AA:BB:CC:...").
func FormatFingerprint(b []byte) string {
	var parts []string
	for _, val := range b {
		parts = append(parts, fmt.Sprintf("%02X", val))
	}
	return strings.Join(parts, ":")
}
