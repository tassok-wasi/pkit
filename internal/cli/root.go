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
	"github.com/alecthomas/kong"
	"github.com/tassok-wasi/pkit/internal/cli/audit"
	"github.com/tassok-wasi/pkit/internal/cli/ceremony"
	"github.com/tassok-wasi/pkit/internal/cli/cert"
	"github.com/tassok-wasi/pkit/internal/cli/crl"
	"github.com/tassok-wasi/pkit/internal/cli/csr"
	"github.com/tassok-wasi/pkit/internal/cli/key"
	"github.com/tassok-wasi/pkit/internal/cli/keystore"
	"github.com/tassok-wasi/pkit/internal/cli/settings"
	"github.com/tassok-wasi/pkit/internal/cli/template"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
)

// CLI is the root command grammar shared by one-shot invocations and the
// interactive session mode.
type CLI struct {
	Version kong.VersionFlag `name:"version" help:"Print version information."`

	Color   string `name:"color" enum:"auto,always,never" default:"auto" help:"Color output mode (auto, always, never)."`
	NoColor bool   `name:"no-color" help:"Disable colored output."`
	DB      string `name:"db" env:"PKIT_DB" help:"Path to the pkit database file (overrides --home and PKIT_HOME)."`
	Home    string `name:"home" env:"PKIT_HOME" help:"Base directory for pkit data (default ~/.pkit; Flatpak uses XDG_DATA_HOME/pkit)."`
	Profile string `name:"profile" env:"PKIT_PROFILE" help:"Named profile stored under <home>/profiles/<name>."`

	Init       InitCmd              `cmd:"" help:"Initialize the application, environment configuration, and database storage."`
	Shell      ShellCmd             `cmd:"" help:"Start an interactive session, unlocking the keystore once."`
	Doctor     DoctorCmd            `cmd:"" help:"Check keystore integrity, audit chain, certificates, keys, and CRLs for issues."`
	Ceremony   ceremony.CeremonyCmd `cmd:"" help:"Run offline CA ceremony steps: request, sign, and accept certificates."`
	Completion CompletionCmd        `cmd:"" help:"Generate shell completion scripts (bash, zsh, fish)."`
	Man        ManCmd               `cmd:"" help:"Generate a roff man page for pkit."`
	Cert       cert.CertCmd         `cmd:"" help:"Manage X.509 certificates (generate, inspect, verify, renew, revoke, rotate, export)."`
	Key        key.KeyCmd           `cmd:"" help:"Manage cryptographic key pairs (list, inspect, verify, export, lifecycle)."`
	CSR        csr.CSRCmd           `cmd:"" help:"Manage Certificate Signing Requests (generate, import, inspect, sign, reject, export)."`
	CRL        crl.CrlCmd           `cmd:"" help:"Manage Certificate Revocation Lists (generate, inspect, verify, export)."`
	Keystore   keystore.KeystoreCmd `cmd:"" help:"Manage keystore encryption, backups, restore, and integrity checks."`
	Settings   settings.SettingsCmd `cmd:"" help:"View and manage typed keystore settings."`
	Template   template.TemplateCmd `cmd:"" help:"Manage reusable certificate templates."`
	Audit      audit.AuditCmd       `cmd:"" help:"Query or prune audit events."`
}

// ApplyUI applies the global color flags to the UI package.
func (c *CLI) ApplyUI() {
	if c.NoColor {
		ui.SetColorMode("never")
		return
	}
	if c.Color != "" {
		ui.SetColorMode(c.Color)
	}
}

// ShellCmd starts interactive session mode. The main entrypoint intercepts it
// after parsing so it can reuse the already-unlocked service.
type ShellCmd struct{}

func (c *ShellCmd) Run() error { return nil }
