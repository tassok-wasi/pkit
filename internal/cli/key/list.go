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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ListCmd struct {
	Limit   int    `name:"limit" short:"l" help:"Maximum number of key pairs to display."`
	Offset  int    `name:"offset" short:"o" help:"Number of initial rows to skip for pagination."`
	Status  string `name:"status" short:"s" help:"Filter keys by lifecycle status."`
	SortBy  string `name:"sort-by" help:"Sort field (id, name, algorithm, status, created_at)."`
	SortDir string `name:"sort-dir" help:"Sort direction (asc or desc)."`
	JSON    bool   `name:"json" short:"j" help:"Output keys in JSON format."`
}

func (lc *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	page, err := svc.QueryKeys(ctx, service.ListKeysRequest{
		Limit:   lc.Limit,
		Offset:  lc.Offset,
		Status:  lc.Status,
		SortBy:  lc.SortBy,
		SortDir: lc.SortDir,
	})
	if err != nil {
		return err
	}
	if lc.JSON {
		return p.JSON(page)
	}

	if len(page.Items) == 0 {
		p.Hint("No keys found (total: %d).", page.Total)
		return nil
	}

	rows := make([][]ui.Cell, 0, len(page.Items))
	for _, k := range page.Items {
		rows = append(rows, []ui.Cell{
			ui.Plain(k.ID),
			ui.Plain(k.Name),
			ui.Plain(k.Algorithm),
			ui.Styled(k.Status, ui.StatusStyle(k.Status)),
			ui.Plain(ui.FormatTime(k.CreatedAt)),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Key Name", MaxWidth: 36},
			{Header: "Algorithm"},
			{Header: "Status"},
			{Header: "Created At"},
		},
		Rows: rows,
	})
	p.Pagination(len(page.Items), page.Total, lc.Offset, "key")
	return nil
}
