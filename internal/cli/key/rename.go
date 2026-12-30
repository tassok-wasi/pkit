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
	"strings"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type RenameCmd struct {
	ID   string `arg:"" help:"ID of the key pair to rename."`
	Name string `name:"name" short:"n" required:"" help:"New friendly name for the key pair."`
}

func (rc *RenameCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.RenameKey(ctx, rc.ID, rc.Name); err != nil {
		return err
	}

	ui.FromContext(ctx).Success("Renamed key %s to: %s", rc.ID, strings.TrimSpace(rc.Name))
	return nil
}
