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
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ReadCmd struct {
	ID string `arg:"" help:"ID of the certificate to display."`
}

func (rc *ReadCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	dbCert, err := svc.GetCertificate(ctx, rc.ID)
	if err != nil {
		return err
	}

	cert, err := crypto.ParseCertificate([]byte(dbCert.CertificatePem))
	if err != nil {
		return err
	}

	p.KVBlock([]ui.KV{
		{Key: "Serial Number", Value: fmt.Sprintf("%s", cert.SerialNumber)},
		{Key: "Common Name", Value: dbCert.CommonName},
		{Key: "Cert Type", Value: dbCert.Type, ValueStyle: ui.CertTypeStyle(dbCert.Type)},
	}, "")
	p.Printf("\n%s\n", dbCert.CertificatePem)

	return nil
}
