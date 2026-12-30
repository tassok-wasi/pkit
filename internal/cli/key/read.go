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

type ReadCmd struct {
	ID string `arg:"" help:"ID of the key pair to display."`
}

func (rc *ReadCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	key, err := svc.GetKey(ctx, rc.ID)
	if err != nil {
		return err
	}

	privateKeyPem, publicKeyPem, err := svc.ReadKey(ctx, rc.ID)
	if err != nil {
		return err
	}

	p.KVBlock([]ui.KV{
		{Key: "Name", Value: key.Name},
		{Key: "Algorithm", Value: key.Algorithm},
	}, "")
	p.Printf("\n%s\n", privateKeyPem)
	p.Printf("\n%s\n", publicKeyPem)

	return nil
}
