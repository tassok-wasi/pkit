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
	"github.com/tassok-wasi/pkit/internal/util"
)

type ExpiringCmd struct {
	Within string `name:"within" default:"720h" help:"Expiry window duration (e.g., 24h, 720h, 30d)."`
}

func (c *ExpiringCmd) Run(ctx context.Context, svc *service.Service) error {
	hours, err := util.ParseTTLToHours(c.Within)
	if err != nil {
		return fmt.Errorf("invalid expiry window: %w", err)
	}
	items, err := svc.ListExpiringCertificates(ctx, time.Duration(hours)*time.Hour)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Println("No certificates are expiring within the requested window.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "ID\tCOMMON NAME\tTYPE\tSTATUS\tNOT AFTER")
	fmt.Fprintln(w, "--\t-----------\t----\t------\t---------")
	for _, item := range items {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			item.ID, item.CommonName, item.Type, item.Status,
			item.NotAfter.Format("2006-01-02 15:04:05"))
	}
	return w.Flush()
}
