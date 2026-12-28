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
	"os"
	"text/tabwriter"
	"time"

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
	if len(page.Items) == 0 {
		fmt.Printf("No certificates found matching criteria (total: %d).\n", page.Total)
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "ID\tSERIAL NUMBER\tCOMMON NAME\tTYPE\tSTATUS\tNOT AFTER\tCREATED AT")
	fmt.Fprintln(w, "--\t-------------\t-----------\t----\t------\t---------\t----------")
	for _, cert := range page.Items {
		createdAt := "N/A"
		if !cert.CreatedAt.IsZero() {
			createdAt = cert.CreatedAt.Format("2006-01-02 15:04:05")
		}
		notAfter := "N/A"
		if !cert.NotAfter.IsZero() {
			notAfter = cert.NotAfter.Format("2006-01-02")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			cert.ID, cert.SerialNumber, cert.CommonName, cert.Type,
			cert.Status, notAfter, createdAt)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("\nShowing %d of %d certificate(s).\n", len(page.Items), page.Total)
	return nil
}
