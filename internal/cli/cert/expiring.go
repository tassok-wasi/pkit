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
	"github.com/tassok-wasi/pkit/internal/util"
)

type ExpiringCmd struct {
	Within string `name:"within" default:"720h" help:"Expiry window duration (e.g., 24h, 720h, 30d)."`
	JSON   bool   `name:"json" short:"j" help:"Output expiring certificates in JSON format."`
}

func (c *ExpiringCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	hours, err := util.ParseTTLToHours(c.Within)
	if err != nil {
		return fmt.Errorf("invalid expiry window: %w", err)
	}
	items, err := svc.ListExpiringCertificates(ctx, time.Duration(hours)*time.Hour)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(items)
	}
	if len(items) == 0 {
		p.Hint("No certificates are expiring within the requested window.")
		return nil
	}
	rows := make([][]ui.Cell, 0, len(items))
	for _, item := range items {
		rows = append(rows, []ui.Cell{
			ui.Plain(item.ID),
			ui.Plain(item.CommonName),
			ui.Styled(item.Type, ui.CertTypeStyle(item.Type)),
			ui.Styled(item.Status, ui.StatusStyle(item.Status)),
			ui.Styled(ui.FormatExpiry(item.NotAfter), ui.ExpiryStyle(item.NotAfter)),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Common Name", MaxWidth: 36},
			{Header: "Type"},
			{Header: "Status"},
			{Header: "Not After"},
		},
		Rows: rows,
	})
	return nil
}
