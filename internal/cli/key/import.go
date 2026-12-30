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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ImportCmd struct {
	Path       string `arg:"" help:"Path to a PEM-encoded private key file (unencrypted or passphrase-encrypted PKCS#8)."`
	Name       string `name:"name" required:"" help:"Friendly identifier name for the imported key pair."`
	KeyType    string `name:"type" help:"Override the detected key type (rsa-2048, rsa-4096, ecdsa-256, ecdsa-384, ecdsa-521, ed25519)."`
	Passphrase string `name:"passphrase" help:"Passphrase to decrypt an ENCRYPTED PRIVATE KEY PEM file."`
}

func (ic *ImportCmd) Run(ctx context.Context, svc *service.Service) error {
	data, err := os.ReadFile(ic.Path)
	if err != nil {
		return fmt.Errorf("read private key file: %w", err)
	}
	detail, err := svc.ImportKeyDetail(ctx, service.ImportKeyRequest{
		Name:          ic.Name,
		KeyType:       ic.KeyType,
		PrivateKeyPEM: string(data),
		Passphrase:    ic.Passphrase,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Key imported: %s (%s, %s, status %s)", detail.ID, detail.Name, detail.Algorithm, detail.Status)
	return nil
}
