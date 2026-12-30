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
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ListCmd struct {
	Limit         int    `name:"limit" short:"l" help:"Maximum number of CRLs to display."`
	Offset        int    `name:"offset" short:"o" help:"Number of initial rows to skip for pagination."`
	IssuerID      string `name:"iss" help:"Filter CRLs by the issuing certificate's ID."`
	ExpiresBefore string `name:"expires-before" help:"Only CRLs expiring before this time (YYYY-MM-DD or RFC3339)."`
	ExpiresAfter  string `name:"expires-after" help:"Only CRLs expiring after this time (YYYY-MM-DD or RFC3339)."`
	SortBy        string `name:"sort-by" help:"Sort field (id, crl_number, issuer_id, this_update, next_update, created_at)."`
	SortDir       string `name:"sort-dir" help:"Sort direction (asc or desc)."`
	JSON          bool   `name:"json" short:"j" help:"Output CRLs in JSON format."`
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid time %q: use YYYY-MM-DD or RFC3339", value)
}

func (lc *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	expiresBefore, err := parseTime(lc.ExpiresBefore)
	if err != nil {
		return err
	}
	expiresAfter, err := parseTime(lc.ExpiresAfter)
	if err != nil {
		return err
	}
	page, err := svc.QueryCRLs(ctx, service.ListCRLsRequest{
		Limit:         lc.Limit,
		Offset:        lc.Offset,
		IssuerID:      lc.IssuerID,
		ExpiresBefore: expiresBefore,
		ExpiresAfter:  expiresAfter,
		SortBy:        lc.SortBy,
		SortDir:       lc.SortDir,
	})
	if err != nil {
		return err
	}
	if lc.JSON {
		return p.JSON(page)
	}
	if len(page.Items) == 0 {
		p.Hint("No CRLs found (total: %d).", page.Total)
		return nil
	}

	rows := make([][]ui.Cell, 0, len(page.Items))
	for _, item := range page.Items {
		rows = append(rows, []ui.Cell{
			ui.Plain(item.ID),
			ui.Plain(item.Name),
			ui.Plain(fmt.Sprintf("%d", item.CRLNumber)),
			ui.Plain(item.IssuerID),
			ui.Plain(fmt.Sprintf("%d", item.EntryCount)),
			ui.Plain(ui.FormatTime(item.ThisUpdate)),
			ui.Styled(ui.FormatExpiry(item.NextUpdate), ui.ExpiryStyle(item.NextUpdate)),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Name", MaxWidth: 30},
			{Header: "CRL Number", Align: ui.AlignRight},
			{Header: "Issuer ID"},
			{Header: "Entries", Align: ui.AlignRight},
			{Header: "This Update"},
			{Header: "Next Update"},
		},
		Rows: rows,
	})
	p.Pagination(len(page.Items), page.Total, lc.Offset, "CRL")
	return nil
}
