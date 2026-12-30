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

type RenewExpiringCmd struct {
	WithinDays int    `name:"within-days" help:"Renewal window in days (defaults to the certificate.renewal_window_days setting)."`
	KeepKey    bool   `name:"keep-key" xor:"key-strategy" help:"Reuse each certificate's existing key pair."`
	RotateKey  bool   `name:"rotate-key" xor:"key-strategy" help:"Generate a fresh key pair for each certificate (default from setting)."`
	KeyType    string `name:"key-type" help:"Algorithm for newly generated key pairs."`
}

func (c *RenewExpiringCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	result, err := svc.RenewExpiringCertificates(ctx, service.RenewExpiringRequest{WithinDays: c.WithinDays, KeepKey: c.KeepKey, RotateKey: c.RotateKey, KeyType: c.KeyType})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		switch item.Status {
		case service.BulkStatusSucceeded:
			p.Success("Renewed %s (%s) -> %s", item.ID, item.Name, item.NewID)
		case service.BulkStatusSkipped:
			p.Warn("Skipped %s (%s): %s", item.ID, item.Name, item.Message)
		default:
			p.Error("Failed %s (%s): %s", item.ID, item.Name, item.Message)
		}
	}
	if result.Failed > 0 {
		p.Warn("Bulk renewal complete: %d renewed, %d failed, %d skipped.", result.Succeeded, result.Failed, result.Skipped)
	} else {
		p.Success("Bulk renewal complete: %d renewed, %d failed, %d skipped.", result.Succeeded, result.Failed, result.Skipped)
	}
	return nil
}
