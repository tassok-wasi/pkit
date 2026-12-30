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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

func printBulkResult(ctx context.Context, result service.BulkResult) {
	p := ui.FromContext(ctx)
	for _, item := range result.Items {
		switch item.Status {
		case service.BulkStatusSucceeded:
			if item.NewID != "" {
				p.Success("%s %s (%s) -> %s", item.Action, item.ID, item.Name, item.NewID)
			} else {
				p.Success("%s %s (%s)", item.Action, item.ID, item.Name)
			}
		case service.BulkStatusSkipped:
			p.Warn("%s %s (%s) skipped: %s", item.Action, item.ID, item.Name, item.Message)
		default:
			p.Error("%s %s (%s) failed: %s", item.Action, item.ID, item.Name, item.Message)
		}
	}
	if result.Failed > 0 {
		p.Warn("Bulk complete: %d succeeded, %d failed, %d skipped.", result.Succeeded, result.Failed, result.Skipped)
	} else {
		p.Success("Bulk complete: %d succeeded, %d failed, %d skipped.", result.Succeeded, result.Failed, result.Skipped)
	}
}

type BulkRevokeCmd struct {
	IDs            []string `arg:"" help:"IDs of the certificates to revoke."`
	Reason         string   `name:"reason" short:"r" required:"" enum:"unspecified,key-compromise,ca-compromise,affiliation-changed,superseded,cessation-of-operation,certificate-hold,privilege-withdrawn,a-a-compromise" help:"Revocation reason code."`
	InvalidityDate string   `name:"invalidity-date" help:"Invalidity date to embed in CRL entries (YYYY-MM-DD or RFC3339)."`
	Yes            bool     `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *BulkRevokeCmd) Run(ctx context.Context, svc *service.Service) error {
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Revoke %d certificate(s)?", len(c.IDs)), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	invalidity, err := parseOptionalTime(c.InvalidityDate)
	if err != nil {
		return err
	}
	result, err := svc.BulkRevokeCertificates(ctx, service.BulkRequest{IDs: c.IDs, Reason: c.Reason, InvalidityDate: invalidity})
	if err != nil {
		return err
	}
	printBulkResult(ctx, result)
	return nil
}

type BulkDeleteCmd struct {
	IDs []string `arg:"" help:"IDs of the certificates to delete."`
	Yes bool     `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *BulkDeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Delete %d certificate(s)?", len(c.IDs)), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	result, err := svc.BulkDeleteCertificates(ctx, service.BulkRequest{IDs: c.IDs})
	if err != nil {
		return err
	}
	printBulkResult(ctx, result)
	return nil
}

type BulkRenewCmd struct {
	IDs       []string `arg:"" help:"IDs of the certificates to renew."`
	KeepKey   bool     `name:"keep-key" xor:"key-strategy" help:"Reuse each certificate's existing key pair."`
	RotateKey bool     `name:"rotate-key" xor:"key-strategy" help:"Generate a fresh key pair for each certificate (default from setting)."`
	KeyType   string   `name:"key-type" help:"Algorithm for newly generated key pairs."`
}

func (c *BulkRenewCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.BulkRenewCertificates(ctx, service.BulkRequest{IDs: c.IDs, KeepKey: c.KeepKey, RotateKey: c.RotateKey, KeyType: c.KeyType})
	if err != nil {
		return err
	}
	printBulkResult(ctx, result)
	return nil
}
