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

package key

import (
	"context"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ExportCmd struct {
	ID         string `arg:"" help:"ID of the key pair to export."`
	Path       string `name:"path" short:"p" help:"Destination directory or file path for the exported key pair."`
	Format     string `name:"format" short:"f" default:"pem" help:"File format for the exported key pair (e.g., pem, der)."`
	Encrypt    bool   `name:"encrypt" short:"e" help:"Export the private key as a standard passphrase-encrypted PKCS#8 key."`
	Passphrase string `name:"passphrase" help:"Passphrase for --encrypt standard PKCS#8 encryption."`
}

func (ec *ExportCmd) Run(ctx context.Context, svc *service.Service) error {
	privateArtifact, publicArtifact, err := svc.RenderKey(ctx, service.ExportKeyRequest{
		ID:         ec.ID,
		Format:     ec.Format,
		Encrypted:  ec.Encrypt,
		Passphrase: ec.Passphrase,
	})
	if err != nil {
		return err
	}
	privKeyFilePath, pubKeyFilePath, err := export.ResolveKeyPaths(ec.Path, privateArtifact.Filename, publicArtifact.Filename)
	if err != nil {
		return err
	}
	if err := export.Write(privKeyFilePath, privateArtifact); err != nil {
		return err
	}
	if err := export.Write(pubKeyFilePath, publicArtifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityKey, ec.ID, privateArtifact.Format)

	p := ui.FromContext(ctx)
	p.Success("Successfully exported Private Key to: %s", privKeyFilePath)
	p.Success("Successfully exported Public Key to: %s", pubKeyFilePath)
	return nil
}
