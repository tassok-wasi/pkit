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

package crl

import (
	"context"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ExportCmd struct {
	ID     string `arg:"" help:"ID of the CRL to export."`
	Path   string `name:"path" short:"p" help:"Destination directory or file path for the exported CRL."`
	Format string `name:"format" short:"f" default:"pem" help:"File format for the exported CRL (e.g., pem, der)."`
}

func (ec *ExportCmd) Run(ctx context.Context, svc *service.Service) error {
	artifact, err := svc.RenderCRL(ctx, service.ExportRequest{
		ID:     ec.ID,
		Format: ec.Format,
	})
	if err != nil {
		return err
	}
	crlFilePath, err := export.ResolvePath(ec.Path, artifact.Filename)
	if err != nil {
		return err
	}
	if err := export.Write(crlFilePath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityCRL, ec.ID, artifact.Format)

	ui.FromContext(ctx).Success("Successfully exported CRL to: %s", crlFilePath)
	return nil
}
