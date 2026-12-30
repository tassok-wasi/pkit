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
	"context"
	"fmt"
	"os"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	pkgexport "github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ImportBundleCmd struct {
	Path       string `arg:"" type:"path" help:"Path to a PEM chain, PKCS#7 (.p7b), or PKCS#12 (.p12) bundle."`
	KeyID      string `name:"kid" short:"k" help:"ID of an existing key pair to link to the matching certificate."`
	IssuerID   string `name:"iss" help:"ID of the issuer certificate (auto-detected when omitted)."`
	Passphrase string `name:"passphrase" help:"Passphrase for a PKCS#12 bundle or encrypted private key."`
	ImportKey  bool   `name:"import-key" help:"Also import a private key contained in the bundle."`
	KeyName    string `name:"key-name" help:"Name for an imported private key."`
}

func (c *ImportBundleCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	data, err := os.ReadFile(c.Path)
	if err != nil {
		return fmt.Errorf("read certificate bundle: %w", err)
	}
	result, err := svc.ImportCertificateBundle(ctx, service.ImportBundleRequest{
		Data:             data,
		Passphrase:       c.Passphrase,
		KeyID:            c.KeyID,
		IssuerID:         c.IssuerID,
		ImportPrivateKey: c.ImportKey,
		KeyName:          c.KeyName,
	})
	if err != nil {
		return err
	}
	p.Success("Certificate bundle imported: %d new, %d already present.", result.Imported, result.Skipped)
	if result.ImportedKey {
		p.Success("Private key imported: %s", result.KeyID)
	}
	for _, cert := range result.Certificates {
		p.Info("%s  %s  (%s, serial %s)", cert.ID, cert.CommonName, cert.Type, cert.SerialNumber)
	}
	return nil
}

type ExportTrustCmd struct {
	ID        string `name:"id" help:"Export the trust chain for a specific certificate ID instead of all CAs."`
	RootsOnly bool   `name:"roots-only" help:"Include only self-signed root CA certificates."`
	Format    string `name:"format" short:"f" default:"pem" enum:"pem,pkcs7" help:"Trust bundle format."`
	Path      string `name:"path" short:"p" type:"path" help:"Destination directory or file path for the trust bundle."`
}

func (c *ExportTrustCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	artifact, err := svc.RenderTrustBundle(ctx, service.TrustBundleRequest{
		ID:        c.ID,
		Format:    c.Format,
		RootsOnly: c.RootsOnly,
	})
	if err != nil {
		return err
	}
	outPath, err := pkgexport.ResolvePath(c.Path, artifact.Filename)
	if err != nil {
		return err
	}
	if err := pkgexport.Write(outPath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityCertificateChain, c.ID, artifact.Format)
	p.Success("Trust bundle written to: %s (%s)", outPath, artifact.Format)
	return nil
}
