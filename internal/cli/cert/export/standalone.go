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

type StandaloneCmd struct {
	ID     string `arg:"" help:"ID of the certificate to export."`
	Path   string `name:"path" short:"p" help:"Destination directory or file path for the exported certificate."`
	Format string `name:"format" short:"f" required:"" enum:"pem,der" default:"pem" help:"File format for the exported certificate."`
}

func (sc *StandaloneCmd) Run(ctx context.Context, svc *service.Service) error {
	artifact, err := svc.RenderCertificate(ctx, service.ExportRequest{
		ID:     sc.ID,
		Format: sc.Format,
	})
	if err != nil {
		return err
	}
	certFilePath, err := pkgexport.ResolvePath(sc.Path, artifact.Filename)
	if err != nil {
		return err
	}
	if err := pkgexport.Write(certFilePath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityCertificate, sc.ID, artifact.Format)

	ui.FromContext(ctx).Success("Successfully exported Certificate to: %s", certFilePath)
	return nil
}
