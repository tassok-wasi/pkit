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
	"os"
	"text/tabwriter"

	"github.com/tassok-wasi/pkit/internal/service"
)

type ListCmd struct {
	Limit   int    `name:"limit" short:"l" help:"Maximum number of CSRs to display."`
	Offset  int    `name:"offset" short:"o" help:"Number of initial rows to skip for pagination."`
	Status  string `name:"status" short:"s" help:"Filter CSRs by status (e.g., PENDING, REJECTED, SIGNED)."`
	Search  string `name:"search" help:"Search common name or subject fields."`
	SortBy  string `name:"sort-by" help:"Sort field (id, common_name, status, key_algorithm, created_at)."`
	SortDir string `name:"sort-dir" help:"Sort direction (asc or desc)."`
}

func (lc *ListCmd) Run(ctx context.Context, svc *service.Service) error {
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
	if len(page.Items) == 0 {
		fmt.Printf("No CSRs found (total: %d).\n", page.Total)
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "ID\tCOMMON NAME\tKEY ID\tALGORITHM\tSTATUS\tEXTERNAL\tCERTIFICATE ID")
	fmt.Fprintln(w, "--\t-----------\t------\t---------\t------\t--------\t--------------")
	for _, csr := range page.Items {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%t\t%s\n",
			csr.ID, csr.CommonName, csr.KeyID, csr.KeyAlgorithm,
			csr.Status, csr.IsExternal, csr.CertificateID.String)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("\nShowing %d of %d CSR(s).\n", len(page.Items), page.Total)
	return nil
}
