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

package csr

import (
	"context"
	"fmt"

	"github.com/tassok-wasi/pkit/internal/service"
)

type BulkRejectCmd struct {
	IDs    []string `arg:"" help:"IDs of the CSRs to reject."`
	Reason string   `name:"reason" short:"r" required:"" help:"Rejection reason."`
}

func (c *BulkRejectCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.BulkRejectCSRs(ctx, service.BulkRequest{IDs: c.IDs, Reason: c.Reason})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		if item.Status == service.BulkStatusSucceeded {
			fmt.Printf("reject %s (%s)\n", item.ID, item.Name)
		} else {
			fmt.Printf("reject %s (%s) failed: %s\n", item.ID, item.Name, item.Message)
		}
	}
	fmt.Printf("Bulk complete: %d succeeded, %d failed.\n", result.Succeeded, result.Failed)
	return nil
}
