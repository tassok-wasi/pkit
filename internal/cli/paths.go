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
// ~/.pkit/pkit.db.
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
		if strings.TrimSpace(userHome) == "" {
			var err error
			userHome, err = os.UserHomeDir()
			if err != nil {
				return "", err
			}
		}
		home = filepath.Join(userHome, ".pkit")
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

// ResolveDBPathFromArgs pre-scans command-line arguments for --db, --home, and
// --profile so the database can be opened before kong dispatches a command.
func ResolveDBPathFromArgs(args []string) (string, error) {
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
	return ResolveDBPath(opts, os.Getenv, "")
}
