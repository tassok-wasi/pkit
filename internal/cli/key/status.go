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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type StatusCmd struct {
	ID     string `arg:"" help:"ID of the key pair to update."`
	Status string `arg:"" enum:"ACTIVE,COMPROMISED,ARCHIVED,DESTROYED" help:"New lifecycle status."`
}

func (c *StatusCmd) Run(ctx context.Context, svc *service.Service) error {
	detail, err := svc.UpdateKeyStatus(ctx, c.ID, c.Status)
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Key %s status updated to %s.", detail.ID, detail.Status)
	return nil
}
