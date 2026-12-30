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
	ID       string `arg:"" help:"ID of the certificate to renew."`
	IssuerID string `name:"iss" help:"ID of the issuing parent certificate (defaults to the existing issuer)."`
	KeyID    string `name:"kid" help:"ID of the key pair for the renewed certificate; a new key is generated when omitted."`
	KeyType  string `name:"key-type" enum:"rsa-2048,rsa-4096,ecdsa-256,ecdsa-384,ecdsa-521,ed25519" default:"ed25519" help:"Algorithm for an automatically generated key pair (ignored when --kid or --keep-key is used)."`
	KeepKey  bool   `name:"keep-key" help:"Reuse the certificate's existing key pair."`
}

func (c *RenewCmd) Run(ctx context.Context, svc *service.Service) error {
	detail, err := svc.RenewCertificate(ctx, service.RenewCertificateRequest{
		ID:       c.ID,
		IssuerID: c.IssuerID,
		KeyID:    c.KeyID,
		KeyType:  c.KeyType,
		KeepKey:  c.KeepKey,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Certificate renewed: %s (replaces %s, serial %s)", detail.ID, c.ID, detail.SerialNumber)
	return nil
}
