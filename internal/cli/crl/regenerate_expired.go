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

type RegenerateExpiredCmd struct{}

func (c *RegenerateExpiredCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	result, err := svc.RegenerateExpiredCRLs(ctx)
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		if item.Status == service.BulkStatusSucceeded {
			p.Success("Regenerated CRL for %s (%s) -> %s", item.ID, item.Name, item.NewID)
		} else {
			p.Error("Failed %s (%s): %s", item.ID, item.Name, item.Message)
		}
	}
	if result.Failed > 0 {
		p.Warn("CRL refresh complete: %d regenerated, %d failed.", result.Succeeded, result.Failed)
	} else {
		p.Success("CRL refresh complete: %d regenerated, %d failed.", result.Succeeded, result.Failed)
	}
	return nil
}
