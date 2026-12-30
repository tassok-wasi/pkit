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
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ListCmd struct {
	Limit         int    `name:"limit" short:"l" help:"Maximum number of certificates to display."`
	Offset        int    `name:"offset" short:"o" help:"Number of initial rows to skip for pagination."`
	Status        string `name:"status" short:"s" help:"Filter certificates by status (e.g., ACTIVE, REVOKED, EXPIRED)."`
	Type          string `name:"type" short:"t" help:"Filter certificates by type (e.g., CA, INTERMEDIATE, LEAF)."`
	Search        string `name:"search" help:"Search common name, serial number, or subject fields."`
	IssuerID      string `name:"issuer-id" help:"Filter certificates by issuer ID."`
	Algorithm     string `name:"algorithm" help:"Filter by key algorithm (RSA, ECDSA, Ed25519)."`
	ExpiresBefore string `name:"expires-before" help:"Only certificates expiring before this time (YYYY-MM-DD or RFC3339)."`
	ExpiresAfter  string `name:"expires-after" help:"Only certificates expiring after this time (YYYY-MM-DD or RFC3339)."`
	SortBy        string `name:"sort-by" help:"Sort field (id, common_name, serial_number, type, status, not_after, issuer_id, key_algorithm, created_at)."`
	SortDir       string `name:"sort-dir" help:"Sort direction (asc or desc)."`
	JSON          bool   `name:"json" short:"j" help:"Output certificates in JSON format."`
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
	page, err := svc.QueryCertificates(ctx, service.ListCertificatesRequest{
		Limit:         lc.Limit,
		Offset:        lc.Offset,
		Status:        lc.Status,
		Type:          lc.Type,
		Search:        lc.Search,
		IssuerID:      lc.IssuerID,
		Algorithm:     lc.Algorithm,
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
		p.Hint("No certificates found (total: %d).", page.Total)
		return nil
	}

	rows := make([][]ui.Cell, 0, len(page.Items))
	for _, cert := range page.Items {
		rows = append(rows, []ui.Cell{
			ui.Plain(cert.ID),
			ui.Plain(cert.SerialNumber),
			ui.Plain(cert.CommonName),
			ui.Styled(cert.Type, ui.CertTypeStyle(cert.Type)),
			ui.Styled(cert.Status, ui.StatusStyle(cert.Status)),
			ui.Styled(ui.FormatExpiry(cert.NotAfter), ui.ExpiryStyle(cert.NotAfter)),
			ui.Plain(ui.FormatTime(cert.CreatedAt)),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Serial Number"},
			{Header: "Common Name", MaxWidth: 36},
			{Header: "Type"},
			{Header: "Status"},
			{Header: "Not After"},
			{Header: "Created At"},
		},
		Rows: rows,
	})
	p.Pagination(len(page.Items), page.Total, lc.Offset, "certificate")
	return nil
}
