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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ExpiredCmd struct {
	JSON bool `name:"json" short:"j" help:"Output expired CRLs in JSON format."`
}

func (c *ExpiredCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	items, err := svc.ListExpiredCRLs(ctx)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(items)
	}
	if len(items) == 0 {
		p.Hint("No expired CRLs found.")
		return nil
	}
	rows := make([][]ui.Cell, 0, len(items))
	for _, item := range items {
		rows = append(rows, []ui.Cell{
			ui.Plain(item.ID),
			ui.Plain(item.Name),
			ui.Plain(fmt.Sprintf("%d", item.CRLNumber)),
			ui.Plain(item.IssuerID),
			ui.Styled(ui.FormatExpiry(item.NextUpdate), ui.ExpiryStyle(item.NextUpdate)),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Name", MaxWidth: 30},
			{Header: "CRL Number", Align: ui.AlignRight},
			{Header: "Issuer ID"},
			{Header: "Next Update"},
		},
		Rows: rows,
	})
	return nil
}
