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

package key

import (
	"context"
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type BulkDeleteCmd struct {
	IDs []string `arg:"" help:"IDs of the key pairs to delete."`
	Yes bool     `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *BulkDeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Delete %d key pair(s)?", len(c.IDs)), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	result, err := svc.BulkDeleteKeys(ctx, service.BulkRequest{IDs: c.IDs})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		if item.Status == service.BulkStatusSucceeded {
			p.Success("delete %s (%s)", item.ID, item.Name)
		} else {
			p.Error("delete %s (%s) failed: %s", item.ID, item.Name, item.Message)
		}
	}
	if result.Failed > 0 {
		p.Warn("Bulk complete: %d succeeded, %d failed.", result.Succeeded, result.Failed)
	} else {
		p.Success("Bulk complete: %d succeeded, %d failed.", result.Succeeded, result.Failed)
	}
	return nil
}
