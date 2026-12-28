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
	"os"
	"text/tabwriter"

	"github.com/tassok-wasi/pkit/internal/service"
)

type ListCmd struct {
	Limit   int    `name:"limit" short:"l" help:"Maximum number of key pairs to display."`
	Offset  int    `name:"offset" short:"o" help:"Number of initial rows to skip for pagination."`
	Status  string `name:"status" short:"s" help:"Filter keys by lifecycle status."`
	SortBy  string `name:"sort-by" help:"Sort field (id, name, algorithm, status, created_at)."`
	SortDir string `name:"sort-dir" help:"Sort direction (asc or desc)."`
}

func (lc *ListCmd) Run(ctx context.Context, svc *service.Service) error {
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

	if len(page.Items) == 0 {
		fmt.Printf("No keys found (total: %d).\n", page.Total)
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "ID\tKEY NAME\tALGORITHM\tSTATUS\tCREATED AT")
	fmt.Fprintln(w, "--\t--------\t---------\t------\t----------")

	for _, k := range page.Items {
		createdAtStr := "N/A"
		if !k.CreatedAt.IsZero() {
			createdAtStr = k.CreatedAt.Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			k.ID, k.Name, k.Algorithm, k.Status, createdAtStr)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("\nShowing %d of %d key(s).\n", len(page.Items), page.Total)
	return nil
}
