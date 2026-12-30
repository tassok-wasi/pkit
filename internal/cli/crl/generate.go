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
	"github.com/tassok-wasi/pkit/internal/service"
)

type GenerateCmd struct {
	IssuerID string `name:"iss" required:"" help:"ID of the issuing certificate to generate the CRL."`
	TTL      string `name:"ttl" help:"Validity duration/time-to-live until next update (default: crl.default_validity_hours setting)."`
}

func (gc *GenerateCmd) Run(ctx context.Context, svc *service.Service) error {
	detail, err := svc.GenerateCRLDetail(ctx, service.GenerateCRLRequest{
		IssuerID: gc.IssuerID,
		TTL:      gc.TTL,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("CRL generated: %s (number %d, entries %d)", detail.ID, detail.CRLNumber, detail.EntryCount)
	return nil
}
