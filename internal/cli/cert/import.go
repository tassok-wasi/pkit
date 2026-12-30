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
	"github.com/tassok-wasi/pkit/internal/service"
)

type ImportCmd struct {
	Path     string `arg:"" help:"Path to a PEM-encoded certificate file."`
	KeyID    string `name:"kid" short:"k" help:"ID of an existing key pair to link to the certificate."`
	IssuerID string `name:"iss" help:"ID of an existing issuer certificate (auto-detected when omitted)."`
}

func (ic *ImportCmd) Run(ctx context.Context, svc *service.Service) error {
	data, err := os.ReadFile(ic.Path)
	if err != nil {
		return fmt.Errorf("read certificate file: %w", err)
	}
	detail, err := svc.ImportCertificateDetail(ctx, service.ImportCertificateRequest{
		CertificatePEM: string(data),
		KeyID:          ic.KeyID,
		IssuerID:       ic.IssuerID,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Certificate imported: %s (serial %s, type %s)", detail.ID, detail.SerialNumber, detail.Type)
	return nil
}
