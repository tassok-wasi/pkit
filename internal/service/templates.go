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

package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

func (s *Service) loadTemplate(ctx context.Context, id string) (*sqlc.CertificateTemplate, error) {
	if strings.TrimSpace(id) == "" {
		return nil, nil
	}
	tpl, err := s.q.GetCertificateTemplateByID(ctx, id)
	if err != nil {
		return nil, dbError("certificate template", err)
	}
	return &tpl, nil
}

func applyIssueTemplate(req *IssueRequest, tpl *sqlc.CertificateTemplate) {
	if tpl == nil {
		return
	}
	if req.Type == "" {
		req.Type = pki.CertType(tpl.CertType)
	}
	if strings.TrimSpace(req.TTL) == "" {
		req.TTL = fmt.Sprintf("%dh", tpl.ValidityHours)
	}
	if strings.TrimSpace(req.KeyType) == "" {
		req.KeyType = tpl.KeyAlgorithm
	}
	if len(req.KeyUsages) == 0 && strings.TrimSpace(tpl.KeyUsage.String) != "" {
		req.KeyUsages = util.SplitCSV(tpl.KeyUsage.String)
	}
	if len(req.ExtKeyUsages) == 0 && strings.TrimSpace(tpl.ExtendedKeyUsage.String) != "" {
		req.ExtKeyUsages = util.SplitCSV(tpl.ExtendedKeyUsage.String)
	}
	if req.PathLen == nil && tpl.PathLength.Valid {
		v := int(tpl.PathLength.Int64)
		req.PathLen = &v
	}
}

func applySignCSRTemplate(req *SignCSRRequest, tpl *sqlc.CertificateTemplate) {
	if tpl == nil {
		return
	}
	if req.Type == "" {
		req.Type = tpl.CertType
	}
	if strings.TrimSpace(req.TTL) == "" {
		req.TTL = fmt.Sprintf("%dh", tpl.ValidityHours)
	}
	if len(req.KeyUsages) == 0 && strings.TrimSpace(tpl.KeyUsage.String) != "" {
		req.KeyUsages = util.SplitCSV(tpl.KeyUsage.String)
	}
	if len(req.ExtKeyUsages) == 0 && strings.TrimSpace(tpl.ExtendedKeyUsage.String) != "" {
		req.ExtKeyUsages = util.SplitCSV(tpl.ExtendedKeyUsage.String)
	}
	if req.PathLen == nil && tpl.PathLength.Valid {
		v := int(tpl.PathLength.Int64)
		req.PathLen = &v
	}
}
