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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ImportCmd struct {
	Path string `arg:"" help:"Path to a PEM-encoded CSR file."`
}

func (c *ImportCmd) Run(ctx context.Context, svc *service.Service) error {
	data, err := os.ReadFile(c.Path)
	if err != nil {
		return fmt.Errorf("read CSR file: %w", err)
	}
	detail, err := svc.ImportCSRDetail(ctx, string(data))
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("CSR imported: %s (%s, status %s, external=%t)",
		detail.ID, detail.CommonName, detail.Status, detail.IsExternal)
	return nil
}
