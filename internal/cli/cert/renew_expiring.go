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

	"github.com/tassok-wasi/pkit/internal/service"
)

type RenewExpiringCmd struct {
	WithinDays int `name:"within-days" help:"Renewal window in days (defaults to the certificate.renewal_window_days setting)."`
}

func (c *RenewExpiringCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.RenewExpiringCertificates(ctx, service.RenewExpiringRequest{WithinDays: c.WithinDays})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		switch item.Status {
		case service.BulkStatusSucceeded:
			fmt.Printf("Renewed %s (%s) -> %s\n", item.ID, item.Name, item.NewID)
		case service.BulkStatusSkipped:
			fmt.Printf("Skipped %s (%s): %s\n", item.ID, item.Name, item.Message)
		default:
			fmt.Printf("Failed %s (%s): %s\n", item.ID, item.Name, item.Message)
		}
	}
	fmt.Printf("Bulk renewal complete: %d renewed, %d failed, %d skipped.\n", result.Succeeded, result.Failed, result.Skipped)
	return nil
}
