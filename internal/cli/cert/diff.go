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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type DiffCmd struct {
	ID1  string `arg:"" help:"ID of the first certificate to compare."`
	ID2  string `arg:"" help:"ID of the second certificate to compare."`
	JSON bool   `name:"json" short:"j" help:"Output diff in JSON format."`
}

func (dc *DiffCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	result, err := svc.DiffCertificates(ctx, dc.ID1, dc.ID2)
	if err != nil {
		return err
	}
	if dc.JSON {
		return p.JSON(result)
	}

	p.Title("Comparing Certificate #%s [%s] vs Certificate #%s [%s]",
		dc.ID1, result.Name1,
		dc.ID2, result.Name2)
	p.Println()

	if len(result.Diffs) == 0 {
		p.Success("Certificates are functionally identical across all X.509 parameters.")
		return nil
	}

	rows := make([][]ui.Cell, 0, len(result.Diffs))
	for _, diff := range result.Diffs {
		rows = append(rows, []ui.Cell{
			ui.Styled(diff.Field, ui.Accent),
			ui.Styled(diff.Val1, ui.Warning),
			ui.Styled(diff.Val2, ui.Info),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "Field"},
			{Header: fmt.Sprintf("Cert #%s", dc.ID1)},
			{Header: fmt.Sprintf("Cert #%s", dc.ID2)},
		},
		Rows: rows,
	})
	return nil
}
