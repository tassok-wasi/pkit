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

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/tassok-wasi/pkit/internal/util"
)

type dbPathKey struct{}

// WithDBPath stores the resolved database path in ctx.
func WithDBPath(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, dbPathKey{}, path)
}

// DBPathFromContext returns the resolved database path stored in ctx, if any.
func DBPathFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(dbPathKey{}).(string)
	return value
}

// DBPathOptions holds the explicit database location flags.
type DBPathOptions struct {
	DB      string
	Home    string
	Profile string
}

// ResolveDBPath resolves the database path from flags, environment, and the
// user's home directory. Precedence: DB > Home/Profile > PKIT_DB > PKIT_HOME >
// default. The default is ~/.pkit/pkit.db for native builds and
// $XDG_DATA_HOME/pkit/pkit.db inside Flatpak.
func ResolveDBPath(opts DBPathOptions, getenv func(string) string, userHome string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	opts.DB = strings.TrimSpace(opts.DB)
	opts.Home = strings.TrimSpace(opts.Home)
	opts.Profile = strings.TrimSpace(opts.Profile)
	if opts.DB != "" {
		return util.JoinHomeDir(opts.DB)
	}
	// Explicit --home/--profile flags take precedence over environment
	// variables, consistent with the flag > env convention.
	if opts.Home == "" && opts.Profile == "" {
		if envDB := strings.TrimSpace(getenv("PKIT_DB")); envDB != "" {
			return util.JoinHomeDir(envDB)
		}
	}
	home := opts.Home
	if home == "" {
		home = strings.TrimSpace(getenv("PKIT_HOME"))
	}
	if home == "" {
		flatpakID := strings.TrimSpace(getenv("FLATPAK_ID"))
		dataHome := ""
		if flatpakID != "" {
			dataHome = strings.TrimSpace(getenv("XDG_DATA_HOME"))
		}
		if flatpakID != "" && dataHome != "" {
			home = filepath.Join(dataHome, "pkit")
		} else {
			if strings.TrimSpace(userHome) == "" {
				var err error
				userHome, err = os.UserHomeDir()
				if err != nil {
					return "", err
				}
			}
			if flatpakID != "" {
				home = filepath.Join(userHome, ".var", "app", flatpakID, "data", "pkit")
			} else {
				home = filepath.Join(userHome, ".pkit")
			}
		}
	}
	resolvedHome, err := util.JoinHomeDir(home)
	if err != nil {
		return "", err
	}
	profile := opts.Profile
	if profile == "" {
		profile = strings.TrimSpace(getenv("PKIT_PROFILE"))
	}
	if profile != "" {
		if strings.ContainsAny(profile, `/\`) || profile == "." || profile == ".." {
			return "", &invalidProfileError{profile: profile}
		}
		resolvedHome = filepath.Join(resolvedHome, "profiles", profile)
	}
	return filepath.Join(resolvedHome, "pkit.db"), nil
}

type invalidProfileError struct{ profile string }

func (e *invalidProfileError) Error() string {
	return "invalid profile name " + e.profile + ": use a simple name without path separators"
}

// ResolveDBPathWithFallback resolves the database path like ResolveDBPath,
// but uses fallback when no explicit flag or environment variable selects a
// location. The GUI uses this to honor its saved database selection while
// still letting CLI flags and PKIT_* environment variables override it.
func ResolveDBPathWithFallback(opts DBPathOptions, getenv func(string) string, userHome, fallback string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	fallback = strings.TrimSpace(fallback)
	if fallback != "" && !hasExplicitDBPath(opts, getenv) {
		resolved, err := util.JoinHomeDir(fallback)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(resolved) {
			resolved, err = filepath.Abs(resolved)
			if err != nil {
				return "", err
			}
		}
		return filepath.Clean(resolved), nil
	}
	return ResolveDBPath(opts, getenv, userHome)
}

func hasExplicitDBPath(opts DBPathOptions, getenv func(string) string) bool {
	if strings.TrimSpace(opts.DB) != "" || strings.TrimSpace(opts.Home) != "" || strings.TrimSpace(opts.Profile) != "" {
		return true
	}
	return strings.TrimSpace(getenv("PKIT_DB")) != "" ||
		strings.TrimSpace(getenv("PKIT_HOME")) != "" ||
		strings.TrimSpace(getenv("PKIT_PROFILE")) != ""
}

// ResolveDBPathFromArgs pre-scans command-line arguments for --db, --home, and
// --profile so the database can be opened before kong dispatches a command.
func ResolveDBPathFromArgs(args []string) (string, error) {
	opts := parseDBPathArgs(args)
	return ResolveDBPath(opts, os.Getenv, "")
}

// ResolveDBPathFromArgsWithFallback pre-scans command-line arguments and uses
// fallback only when no explicit flag or environment variable selects a path.
func ResolveDBPathFromArgsWithFallback(args []string, fallback string) (string, error) {
	opts := parseDBPathArgs(args)
	return ResolveDBPathWithFallback(opts, os.Getenv, "", fallback)
}

func parseDBPathArgs(args []string) DBPathOptions {
	var opts DBPathOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case arg == "--":
			i = len(args)
		case arg == "--db":
			opts.DB = next()
		case strings.HasPrefix(arg, "--db="):
			opts.DB = strings.TrimPrefix(arg, "--db=")
		case arg == "--home":
			opts.Home = next()
		case strings.HasPrefix(arg, "--home="):
			opts.Home = strings.TrimPrefix(arg, "--home=")
		case arg == "--profile":
			opts.Profile = next()
		case strings.HasPrefix(arg, "--profile="):
			opts.Profile = strings.TrimPrefix(arg, "--profile=")
		}
	}
	return opts
}
