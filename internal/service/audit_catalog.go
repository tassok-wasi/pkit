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

// AuditEventType is the typed set of audit event names.
type AuditEventType string

// Typed audit entity names.
type AuditEntityType string

// AuditSource identifies which adapter recorded an audit event.
type AuditSource string

const (
	AuditEventKeyCreated  AuditEventType = "KEY_CREATED"
	AuditEventKeyImported AuditEventType = "KEY_IMPORTED"
	AuditEventKeyRenamed  AuditEventType = "KEY_RENAMED"
	AuditEventKeyStatus   AuditEventType = "KEY_STATUS_CHANGED"
	AuditEventKeyDeleted  AuditEventType = "KEY_DELETED"
	AuditEventKeyExported AuditEventType = "KEY_EXPORTED"

	AuditEventCertificateIssued   AuditEventType = "CERTIFICATE_ISSUED"
	AuditEventCertificateImported AuditEventType = "CERTIFICATE_IMPORTED"
	AuditEventCertificateRevoked  AuditEventType = "CERTIFICATE_REVOKED"
	AuditEventCertificateRotated  AuditEventType = "CERTIFICATE_ROTATED"
	AuditEventCertificateDeleted  AuditEventType = "CERTIFICATE_DELETED"
	AuditEventCertificateExported AuditEventType = "CERTIFICATE_EXPORTED"
	AuditEventCertChainExported   AuditEventType = "CERTIFICATE_CHAIN_EXPORTED"
	AuditEventCertBundleExported  AuditEventType = "CERTIFICATE_BUNDLE_EXPORTED"

	AuditEventCSRCreated  AuditEventType = "CSR_CREATED"
	AuditEventCSRImported AuditEventType = "CSR_IMPORTED"
	AuditEventCSRSigned   AuditEventType = "CSR_SIGNED"
	AuditEventCSRRejected AuditEventType = "CSR_REJECTED"
	AuditEventCSRExported AuditEventType = "CSR_EXPORTED"

	AuditEventCRLGenerated     AuditEventType = "CRL_GENERATED"
	AuditEventCRLImported      AuditEventType = "CRL_IMPORTED"
	AuditEventCRLAutoGenFailed AuditEventType = "CRL_AUTO_GENERATE_FAILED"
	AuditEventCRLExported      AuditEventType = "CRL_EXPORTED"
	AuditEventCRLDeleted       AuditEventType = "CRL_DELETED"

	AuditEventTemplateCreated AuditEventType = "TEMPLATE_CREATED"
	AuditEventTemplateUpdated AuditEventType = "TEMPLATE_UPDATED"
	AuditEventTemplateDeleted AuditEventType = "TEMPLATE_DELETED"

	AuditEventSettingUpdated AuditEventType = "SETTING_UPDATED"
	AuditEventSettingDeleted AuditEventType = "SETTING_DELETED"

	AuditEventKeystoreInitialized      AuditEventType = "KEYSTORE_INITIALIZED"
	AuditEventKeystoreUnlocked         AuditEventType = "KEYSTORE_UNLOCKED"
	AuditEventKeystorePasswordChanged  AuditEventType = "KEYSTORE_PASSWORD_CHANGED"
	AuditEventKeystoreBackedUp         AuditEventType = "KEYSTORE_BACKED_UP"
	AuditEventKeystoreBackupDeleted    AuditEventType = "KEYSTORE_BACKUP_DELETED"
	AuditEventKeystoreBackupsDeleted   AuditEventType = "KEYSTORE_BACKUPS_DELETED"
	AuditEventKeystoreIntegrityChecked AuditEventType = "KEYSTORE_INTEGRITY_CHECKED"
	AuditEventKeystoreRestored         AuditEventType = "KEYSTORE_RESTORED"

	AuditEventAuditEventsPruned AuditEventType = "AUDIT_EVENTS_PRUNED"
	AuditEventAuditExported     AuditEventType = "AUDIT_EXPORTED"
)

const (
	AuditEntityKey                 AuditEntityType = "key"
	AuditEntityCertificate         AuditEntityType = "certificate"
	AuditEntityCertificateChain    AuditEntityType = "certificate_chain"
	AuditEntityCertificateBundle   AuditEntityType = "certificate_bundle"
	AuditEntityCSR                 AuditEntityType = "csr"
	AuditEntityCRL                 AuditEntityType = "crl"
	AuditEntityCertificateTemplate AuditEntityType = "certificate_template"
	AuditEntitySetting             AuditEntityType = "setting"
	AuditEntityKeystore            AuditEntityType = "keystore"
	AuditEntityAudit               AuditEntityType = "audit"
)

const (
	AuditSourceCLI    AuditSource = "cli"
	AuditSourceGUI    AuditSource = "gui"
	AuditSourceSystem AuditSource = "system"
)

var auditExportEventTypes = map[AuditEntityType]AuditEventType{
	AuditEntityKey:               AuditEventKeyExported,
	AuditEntityCertificate:       AuditEventCertificateExported,
	AuditEntityCertificateChain:  AuditEventCertChainExported,
	AuditEntityCertificateBundle: AuditEventCertBundleExported,
	AuditEntityCSR:               AuditEventCSRExported,
	AuditEntityCRL:               AuditEventCRLExported,
	AuditEntityAudit:             AuditEventAuditExported,
}

var auditEventTypes = []AuditEventType{
	AuditEventKeyCreated,
	AuditEventKeyImported,
	AuditEventKeyRenamed,
	AuditEventKeyStatus,
	AuditEventKeyDeleted,
	AuditEventKeyExported,
	AuditEventCertificateIssued,
	AuditEventCertificateImported,
	AuditEventCertificateRevoked,
	AuditEventCertificateRotated,
	AuditEventCertificateDeleted,
	AuditEventCertificateExported,
	AuditEventCertChainExported,
	AuditEventCertBundleExported,
	AuditEventCSRCreated,
	AuditEventCSRImported,
	AuditEventCSRSigned,
	AuditEventCSRRejected,
	AuditEventCSRExported,
	AuditEventCRLGenerated,
	AuditEventCRLImported,
	AuditEventCRLAutoGenFailed,
	AuditEventCRLExported,
	AuditEventCRLDeleted,
	AuditEventTemplateCreated,
	AuditEventTemplateUpdated,
	AuditEventTemplateDeleted,
	AuditEventSettingUpdated,
	AuditEventSettingDeleted,
	AuditEventKeystoreInitialized,
	AuditEventKeystoreUnlocked,
	AuditEventKeystorePasswordChanged,
	AuditEventKeystoreBackedUp,
	AuditEventKeystoreBackupDeleted,
	AuditEventKeystoreBackupsDeleted,
	AuditEventKeystoreIntegrityChecked,
	AuditEventKeystoreRestored,
	AuditEventAuditEventsPruned,
	AuditEventAuditExported,
}

var auditEntityTypes = []AuditEntityType{
	AuditEntityKey,
	AuditEntityCertificate,
	AuditEntityCertificateChain,
	AuditEntityCertificateBundle,
	AuditEntityCSR,
	AuditEntityCRL,
	AuditEntityCertificateTemplate,
	AuditEntitySetting,
	AuditEntityKeystore,
	AuditEntityAudit,
}

var auditSources = []AuditSource{
	AuditSourceCLI,
	AuditSourceGUI,
	AuditSourceSystem,
}

// AuditCatalog is the fixed list of audit event types, entity types, and
// sources exposed to adapters such as the GUI for dropdowns.
type AuditCatalog struct {
	EventTypes  []AuditEventType  `json:"event_types"`
	EntityTypes []AuditEntityType `json:"entity_types"`
	Sources     []AuditSource     `json:"sources"`
}

// AuditCatalog returns the fixed audit vocabulary.
func AuditCatalogValues() AuditCatalog {
	return AuditCatalog{
		EventTypes:  append([]AuditEventType(nil), auditEventTypes...),
		EntityTypes: append([]AuditEntityType(nil), auditEntityTypes...),
		Sources:     append([]AuditSource(nil), auditSources...),
	}
}
