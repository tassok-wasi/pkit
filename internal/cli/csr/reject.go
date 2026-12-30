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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type RejectCmd struct {
	ID     string `arg:"" help:"ID of the CSR to reject."`
	Reason string `name:"reason" short:"r" required:"" help:"Reason for rejecting the CSR."`
	Yes    bool   `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *RejectCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Reject CSR %s?", c.ID), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	if err := svc.RejectCSR(ctx, c.ID, c.Reason); err != nil {
		return err
	}
	p.Success("CSR %s rejected.", c.ID)
	return nil
}
