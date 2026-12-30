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
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
)

func TestResolveDBPath(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	tests := []struct {
		name    string
		opts    DBPathOptions
		env     map[string]string
		home    string
		want    string
		wantErr bool
	}{
		{
			name: "default home",
			home: "/home/alice",
			want: filepath.Join("/home/alice", ".pkit", "pkit.db"),
		},
		{
			name: "PKIT_HOME",
			env:  map[string]string{"PKIT_HOME": "/srv/pki"},
			home: "/home/alice",
			want: filepath.Join("/srv/pki", "pkit.db"),
		},
		{
			name: "flag home overrides env",
			opts: DBPathOptions{Home: "/opt/pki"},
			env:  map[string]string{"PKIT_HOME": "/srv/pki"},
			home: "/home/alice",
			want: filepath.Join("/opt/pki", "pkit.db"),
		},
		{
			name: "profile under home",
			opts: DBPathOptions{Home: "/opt/pki", Profile: "lab"},
			home: "/home/alice",
			want: filepath.Join("/opt/pki", "profiles", "lab", "pkit.db"),
		},
		{
			name: "explicit db overrides all",
			opts: DBPathOptions{DB: "/tmp/custom.db", Home: "/opt/pki", Profile: "lab"},
			env:  map[string]string{"PKIT_DB": "/tmp/env.db"},
			want: "/tmp/custom.db",
		},
		{
			name: "PKIT_DB env",
			env:  map[string]string{"PKIT_DB": "/tmp/env.db"},
			home: "/home/alice",
			want: "/tmp/env.db",
		},
		{
			name: "flag home overrides PKIT_DB env",
			opts: DBPathOptions{Home: "/opt/pki"},
			env:  map[string]string{"PKIT_DB": "/tmp/env.db"},
			home: "/home/alice",
			want: filepath.Join("/opt/pki", "pkit.db"),
		},
		{
			name: "flag profile overrides PKIT_DB env",
			opts: DBPathOptions{Profile: "lab"},
			env:  map[string]string{"PKIT_DB": "/tmp/env.db"},
			home: "/home/alice",
			want: filepath.Join("/home/alice", ".pkit", "profiles", "lab", "pkit.db"),
		},
		{
			name:    "invalid profile rejected",
			opts:    DBPathOptions{Home: "/opt/pki", Profile: "../escape"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveDBPath(tc.opts, env(tc.env), tc.home)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveDBPath() err = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveDBPath() error = %v", err)
			}
			if got != tc.want {
				t.Fatalf("ResolveDBPath() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCompletionAndManCommands(t *testing.T) {
	var buf bytes.Buffer
	ctx := ui.WithPrinter(context.Background(), ui.New(&buf))
	if err := (&CompletionCmd{Shell: "bash"}).Run(ctx); err != nil {
		t.Fatalf("CompletionCmd bash: %v", err)
	}
	script := buf.String()
	for _, want := range []string{"_pkit_completions", "cert", "doctor", "ceremony", "completion"} {
		if !strings.Contains(script, want) {
			t.Fatalf("bash completion missing %q", want)
		}
	}
	buf.Reset()
	if err := (&CompletionCmd{Shell: "fish"}).Run(ctx); err != nil {
		t.Fatalf("CompletionCmd fish: %v", err)
	}
	if !strings.Contains(buf.String(), "complete -c pkit") {
		t.Fatalf("fish completion missing complete line")
	}
	buf.Reset()
	if err := (&ManCmd{}).Run(ctx); err != nil {
		t.Fatalf("ManCmd: %v", err)
	}
	man := buf.String()
	if !strings.HasPrefix(man, ".TH PKIT 1") || !strings.Contains(man, ".SS cert cross\\-sign") {
		t.Fatalf("man page missing expected sections:\n%s", man[:min(len(man), 400)])
	}
}
