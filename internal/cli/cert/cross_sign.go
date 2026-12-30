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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type CrossSignCmd struct {
	ID       string `arg:"" help:"ID of the existing certificate to cross-sign."`
	IssuerID string `name:"iss" required:"" help:"ID of the issuing CA certificate."`
	TTL      string `name:"ttl" help:"Validity duration for the cross-signed certificate (defaults to the original validity)."`
}

func (c *CrossSignCmd) Run(ctx context.Context, svc *service.Service) error {
	detail, err := svc.CrossSignCertificateDetail(ctx, service.CrossSignRequest{
		ID:       c.ID,
		IssuerID: c.IssuerID,
		TTL:      c.TTL,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Cross-signed certificate created: %s (source %s, serial %s, type %s)",
		detail.ID, c.ID, detail.SerialNumber, detail.Type)
	return nil
}
