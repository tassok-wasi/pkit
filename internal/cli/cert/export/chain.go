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

package export

import (
	"context"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	pkgexport "github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ChainCmd struct {
	ID     string `arg:"" help:"ID of the leaf certificate whose certificate chain to export."`
	Path   string `name:"path" type:"path" help:"Destination directory or file path for the exported chain."`
	Format string `name:"format" short:"f" required:"" enum:"pem,pkcs7" default:"pem" help:"File format for the exported chain."`
	Full   bool   `name:"full" xor:"chain-scope" help:"Export the full chain including the leaf certificate (default)."`
	Trust  bool   `name:"trust" xor:"chain-scope" help:"Export only the CA trust chain, excluding the leaf certificate."`
}

func (cc *ChainCmd) Run(ctx context.Context, svc *service.Service) error {
	artifact, err := svc.RenderCertificateChain(ctx, service.ExportRequest{
		ID:        cc.ID,
		Format:    cc.Format,
		TrustOnly: cc.Trust,
	})
	if err != nil {
		return err
	}
	outPath, err := pkgexport.ResolvePath(cc.Path, artifact.Filename)
	if err != nil {
		return err
	}
	if err := pkgexport.Write(outPath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityCertificateChain, cc.ID, artifact.Format)

	ui.FromContext(ctx).Success("Successfully written %s certificate chain to: %s", cc.Format, outPath)

	return nil
}
