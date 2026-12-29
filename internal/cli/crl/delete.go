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
	"fmt"

	"github.com/tassok-wasi/pkit/internal/service"
)

type DeleteCmd struct {
	ID string `arg:"" help:"ID of the CRL to delete."`
}

func (c *DeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.DeleteCRL(ctx, c.ID); err != nil {
		return err
	}
	fmt.Printf("CRL %s deleted.\n", c.ID)
	return nil
}

type BulkDeleteCmd struct {
	IDs []string `arg:"" help:"IDs of the CRLs to delete."`
}

func (c *BulkDeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.BulkDeleteCRLs(ctx, service.BulkRequest{IDs: c.IDs})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		if item.Status == service.BulkStatusSucceeded {
			fmt.Printf("delete %s (%s)\n", item.ID, item.Name)
		} else {
			fmt.Printf("delete %s (%s) failed: %s\n", item.ID, item.Name, item.Message)
		}
	}
	fmt.Printf("Bulk complete: %d succeeded, %d failed.\n", result.Succeeded, result.Failed)
	return nil
}
