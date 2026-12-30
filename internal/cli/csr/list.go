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

type ListCmd struct {
	Limit   int    `name:"limit" short:"l" help:"Maximum number of CSRs to display."`
	Offset  int    `name:"offset" short:"o" help:"Number of initial rows to skip for pagination."`
	Status  string `name:"status" short:"s" help:"Filter CSRs by status (e.g., PENDING, REJECTED, SIGNED)."`
	Search  string `name:"search" help:"Search common name or subject fields."`
	SortBy  string `name:"sort-by" help:"Sort field (id, common_name, status, key_algorithm, created_at)."`
	SortDir string `name:"sort-dir" help:"Sort direction (asc or desc)."`
	JSON    bool   `name:"json" short:"j" help:"Output CSRs in JSON format."`
}

func (lc *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	page, err := svc.QueryCSRs(ctx, service.ListCSRsRequest{
		Limit:   lc.Limit,
		Offset:  lc.Offset,
		Status:  lc.Status,
		Search:  lc.Search,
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
		p.Hint("No CSRs found (total: %d).", page.Total)
		return nil
	}

	rows := make([][]ui.Cell, 0, len(page.Items))
	for _, csr := range page.Items {
		certID := csr.CertificateID.String
		if certID == "" {
			certID = "-"
		}
		rows = append(rows, []ui.Cell{
			ui.Plain(csr.ID),
			ui.Plain(csr.CommonName),
			ui.Plain(csr.KeyID),
			ui.Plain(csr.KeyAlgorithm),
			ui.Styled(csr.Status, ui.StatusStyle(csr.Status)),
			ui.Plain(fmt.Sprintf("%t", csr.IsExternal)),
			ui.Plain(certID),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Common Name", MaxWidth: 36},
			{Header: "Key ID"},
			{Header: "Algorithm"},
			{Header: "Status"},
			{Header: "External"},
			{Header: "Certificate ID"},
		},
		Rows: rows,
	})
	p.Pagination(len(page.Items), page.Total, lc.Offset, "CSR")
	return nil
}
