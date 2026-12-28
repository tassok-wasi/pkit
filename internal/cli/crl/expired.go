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
	"os"
	"text/tabwriter"

	"github.com/tassok-wasi/pkit/internal/service"
)

type ExpiredCmd struct{}

func (c *ExpiredCmd) Run(ctx context.Context, svc *service.Service) error {
	items, err := svc.ListExpiredCRLs(ctx)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Println("No expired CRLs found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tCRL NUMBER\tISSUER ID\tNEXT UPDATE")
	fmt.Fprintln(w, "--\t----\t----------\t---------\t-----------")
	for _, item := range items {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n",
			item.ID, item.Name, item.CRLNumber, item.IssuerID,
			item.NextUpdate.Format("2006-01-02 15:04:05"))
	}
	return w.Flush()
}
