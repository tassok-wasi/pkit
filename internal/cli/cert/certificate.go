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

package cert

import (
	"github.com/tassok-wasi/pkit/internal/cli/cert/export"
	"github.com/tassok-wasi/pkit/internal/cli/cert/gen"
)

type CertCmd struct {
	Generate      gen.GenerateCmd  `cmd:"" help:"Generate a new Root CA, Intermediate CA, or Leaf certificate."`
	Import        ImportCmd        `cmd:"" help:"Import an existing PEM certificate into the keystore."`
	ImportBundle  ImportBundleCmd  `cmd:"" name:"import-bundle" help:"Import a PEM chain, PKCS#7, or PKCS#12 certificate bundle."`
	ExportTrust   ExportTrustCmd   `cmd:"" name:"export-trust" help:"Export CA certificates as a PEM or PKCS#7 trust bundle."`
	CrossSign     CrossSignCmd     `cmd:"" name:"cross-sign" help:"Issue a cross-signed certificate for an existing certificate under another CA."`
	BulkRevoke    BulkRevokeCmd    `cmd:"" name:"bulk-revoke" help:"Revoke multiple certificates by ID."`
	BulkDelete    BulkDeleteCmd    `cmd:"" name:"bulk-delete" help:"Delete multiple certificates by ID."`
	BulkRenew     BulkRenewCmd     `cmd:"" name:"bulk-renew" help:"Renew multiple certificates by ID."`
	RenewExpiring RenewExpiringCmd `cmd:"" name:"renew-expiring" help:"Renew all certificates inside the renewal window."`
	List          ListCmd          `cmd:"" help:"List certificates stored in the database."`
	Read          ReadCmd          `cmd:"" help:"Display the raw PEM encoded data of a certificate."`
	Inspect       InspectCmd       `cmd:"" help:"Inspect detailed properties, extensions, and metadata of a certificate."`
	Validate      ValidateCmd      `cmd:"" help:"Perform sanity and structural policy checks on a certificate."`
	Verify        VerifyCmd        `cmd:"" help:"Verify the cryptographic signature and chain trust of a certificate."`
	Diff          DiffCmd          `cmd:"" help:"Compare two certificates and highlight structural differences."`
	Revoke        RevokeCmd        `cmd:"" help:"Revoke an active certificate with a specified reason code."`
	Rotate        RotateCmd        `cmd:"" help:"Rotate an existing certificate with a newly generated key pair."`
	Renew         RenewCmd         `cmd:"" help:"Renew an existing certificate, preserving its subject and extensions."`
	Expiring      ExpiringCmd      `cmd:"" name:"expiring" help:"List certificates expiring within a window."`
	Delete        DeleteCmd        `cmd:"" help:"Delete an existing certificate from the database."`
	Export        export.ExportCmd `cmd:"" help:"Export certificates, full chains, CA trust chains, or PKCS#12 bundles."`
}
