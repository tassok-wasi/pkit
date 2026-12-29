-- +goose Up
CREATE TABLE audit_events_new (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'KEY_CREATED', 'KEY_IMPORTED', 'KEY_RENAMED', 'KEY_STATUS_CHANGED', 'KEY_DELETED', 'KEY_EXPORTED',
        'CERTIFICATE_ISSUED', 'CERTIFICATE_IMPORTED', 'CERTIFICATE_REVOKED', 'CERTIFICATE_ROTATED',
        'CERTIFICATE_DELETED', 'CERTIFICATE_EXPORTED', 'CERTIFICATE_CHAIN_EXPORTED', 'CERTIFICATE_BUNDLE_EXPORTED',
        'CSR_CREATED', 'CSR_IMPORTED', 'CSR_SIGNED', 'CSR_REJECTED', 'CSR_EXPORTED',
        'CRL_GENERATED', 'CRL_IMPORTED', 'CRL_AUTO_GENERATE_FAILED', 'CRL_EXPORTED', 'CRL_DELETED',
        'TEMPLATE_CREATED', 'TEMPLATE_UPDATED', 'TEMPLATE_DELETED',
        'SETTING_UPDATED', 'SETTING_DELETED',
        'KEYSTORE_INITIALIZED', 'KEYSTORE_UNLOCKED', 'KEYSTORE_PASSWORD_CHANGED', 'KEYSTORE_BACKED_UP',
        'KEYSTORE_BACKUP_DELETED', 'KEYSTORE_BACKUPS_DELETED', 'KEYSTORE_INTEGRITY_CHECKED', 'KEYSTORE_RESTORED',
        'AUDIT_EVENTS_PRUNED', 'AUDIT_EXPORTED'
    )),
    entity_type TEXT CHECK (entity_type IS NULL OR entity_type IN (
        'key', 'certificate', 'certificate_chain', 'certificate_bundle', 'csr', 'crl',
        'certificate_template', 'setting', 'keystore', 'audit'
    )),
    entity_id TEXT,
    actor TEXT,
    source TEXT CHECK (source IS NULL OR source IN ('cli', 'gui', 'system')),
    details TEXT,
    prev_hash TEXT,
    event_hash TEXT,
    CHECK (details IS NULL OR json_valid(details))
);

INSERT INTO audit_events_new (
    id, occurred_at, event_type, entity_type, entity_id, actor, source, details, prev_hash, event_hash
)
SELECT
    id,
    occurred_at,
    CASE
        WHEN event_type LIKE 'VAULT_%' THEN 'KEYSTORE_' || substr(event_type, 7)
        ELSE event_type
    END,
    CASE
        WHEN entity_type = 'vault' THEN 'keystore'
        ELSE entity_type
    END,
    entity_id,
    actor,
    source,
    details,
    prev_hash,
    event_hash
FROM audit_events;

DROP TABLE audit_events;
ALTER TABLE audit_events_new RENAME TO audit_events;

CREATE INDEX IF NOT EXISTS idx_audit_occurred_at ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_events(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor);
CREATE INDEX IF NOT EXISTS idx_audit_source ON audit_events(source);

-- +goose Down
CREATE TABLE audit_events_old (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    event_type TEXT NOT NULL,
    entity_type TEXT,
    entity_id TEXT,
    actor TEXT,
    source TEXT,
    details TEXT,
    prev_hash TEXT,
    event_hash TEXT,
    CHECK (details IS NULL OR json_valid(details))
);

INSERT INTO audit_events_old (
    id, occurred_at, event_type, entity_type, entity_id, actor, source, details, prev_hash, event_hash
)
SELECT id, occurred_at, event_type, entity_type, entity_id, actor, source, details, prev_hash, event_hash
FROM audit_events;

DROP TABLE audit_events;
ALTER TABLE audit_events_old RENAME TO audit_events;

CREATE INDEX IF NOT EXISTS idx_audit_occurred_at ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_events(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor);
CREATE INDEX IF NOT EXISTS idx_audit_source ON audit_events(source);
