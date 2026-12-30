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

type RenewCmd struct {
	ID         string `arg:"" help:"ID of the certificate to renew."`
	IssuerID   string `name:"iss" help:"ID of the issuing parent certificate (defaults to the existing issuer)."`
	KeyID      string `name:"kid" help:"ID of the key pair for the renewed certificate; a new key is generated when omitted."`
	KeyType    string `name:"key-type" help:"Algorithm for an automatically generated key pair (defaults to the template or existing key algorithm)."`
	KeepKey    bool   `name:"keep-key" xor:"key-strategy" help:"Reuse the certificate's existing key pair."`
	RotateKey  bool   `name:"rotate-key" xor:"key-strategy" help:"Generate a fresh key pair (default)."`
	TTL        string `name:"ttl" help:"Validity duration for the renewed certificate (defaults to template or existing validity)."`
	TemplateID string `name:"template" help:"Certificate template ID to drive the renewal (defaults to the certificate's template)."`
}

func (c *RenewCmd) Run(ctx context.Context, svc *service.Service) error {
	detail, err := svc.RenewCertificate(ctx, service.RenewCertificateRequest{
		ID:         c.ID,
		IssuerID:   c.IssuerID,
		KeyID:      c.KeyID,
		KeyType:    c.KeyType,
		KeepKey:    c.KeepKey,
		TTL:        c.TTL,
		TemplateID: c.TemplateID,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Certificate renewed: %s (replaces %s, serial %s)", detail.ID, c.ID, detail.SerialNumber)
	return nil
}
