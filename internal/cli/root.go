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
	"github.com/tassok-wasi/pkit/internal/cli/audit"
	"github.com/tassok-wasi/pkit/internal/cli/cert"
	"github.com/tassok-wasi/pkit/internal/cli/crl"
	"github.com/tassok-wasi/pkit/internal/cli/csr"
	"github.com/tassok-wasi/pkit/internal/cli/key"
	"github.com/tassok-wasi/pkit/internal/cli/keystore"
	"github.com/tassok-wasi/pkit/internal/cli/settings"
	"github.com/tassok-wasi/pkit/internal/cli/template"
)

// CLI is the root command grammar shared by one-shot invocations and the
// interactive session mode.
type CLI struct {
	Init     InitCmd              `cmd:"" help:"Initialize the application, environment configuration, and database storage."`
	Shell    ShellCmd             `cmd:"" help:"Start an interactive session, unlocking the keystore once."`
	Cert     cert.CertCmd         `cmd:"" help:"Manage X.509 certificates (generate, inspect, verify, renew, revoke, rotate, export)."`
	Key      key.KeyCmd           `cmd:"" help:"Manage cryptographic key pairs (list, inspect, verify, export, lifecycle)."`
	CSR      csr.CSRCmd           `cmd:"" help:"Manage Certificate Signing Requests (generate, import, inspect, sign, reject, export)."`
	CRL      crl.CrlCmd           `cmd:"" help:"Manage Certificate Revocation Lists (generate, inspect, verify, export)."`
	Keystore keystore.KeystoreCmd `cmd:"" help:"Manage keystore encryption, backups, restore, and integrity checks."`
	Settings settings.SettingsCmd `cmd:"" help:"View and manage typed keystore settings."`
	Template template.TemplateCmd `cmd:"" help:"Manage reusable certificate templates."`
	Audit    audit.AuditCmd       `cmd:"" help:"Query or prune audit events."`
}

// ShellCmd starts interactive session mode. The main entrypoint intercepts it
// after parsing so it can reuse the already-unlocked service.
type ShellCmd struct{}

func (c *ShellCmd) Run() error { return nil }
