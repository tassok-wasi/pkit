PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS keys (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    name TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    key_type TEXT,
    key_size INTEGER,
    curve TEXT,
    public_key_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'COMPROMISED', 'ARCHIVED', 'DESTROYED')),
    status_changed_at DATETIME,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS certificates (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    serial_number TEXT NOT NULL UNIQUE,
    common_name TEXT NOT NULL,
    type TEXT NOT NULL,
    key_id TEXT,
    template_id TEXT REFERENCES certificate_templates(id) ON DELETE SET NULL,
    issuer_serial_number TEXT,
    issuer_id TEXT,
    organization TEXT,
    organizational_unit TEXT,
    locality TEXT,
    province TEXT,
    country TEXT,
    key_algorithm TEXT,
    key_size INTEGER,
    curve TEXT,
    signature_algorithm TEXT,
    is_ca INTEGER NOT NULL DEFAULT 0,
    path_length INTEGER,
    key_usage TEXT,
    extended_key_usage TEXT,
    renewed_from_id TEXT,
    superseded_by_id TEXT,
    not_before DATETIME NOT NULL,
    not_after DATETIME NOT NULL,
    skid TEXT NOT NULL,
    akid TEXT NOT NULL,
    is_revoked INTEGER DEFAULT 0,
    revocation_reason INTEGER,
    revocation_time DATETIME,
    invalidity_date DATETIME,
    certificate_pem TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (key_id) REFERENCES keys(id) ON DELETE RESTRICT,
    FOREIGN KEY (issuer_serial_number) REFERENCES certificates(serial_number) ON DELETE RESTRICT,
    FOREIGN KEY (issuer_id) REFERENCES certificates(id) ON DELETE RESTRICT,
    FOREIGN KEY (renewed_from_id) REFERENCES certificates(id) ON DELETE SET NULL,
    FOREIGN KEY (superseded_by_id) REFERENCES certificates(id) ON DELETE SET NULL,
    CHECK (type IN ('CA', 'INTERMEDIATE', 'LEAF')),
    CHECK (is_revoked IN (0, 1)),
    CHECK (is_ca IN (0, 1)),
    CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    CHECK ((status = 'REVOKED') = (COALESCE(is_revoked, 0) = 1)),
    CHECK (is_revoked = 0 OR revocation_time IS NOT NULL),
    CHECK (revocation_time IS NULL OR is_revoked = 1),
    CHECK (not_after > not_before),
    CHECK (path_length IS NULL OR path_length >= 0)
);

CREATE TABLE IF NOT EXISTS certificate_sans (
    certificate_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (certificate_id, kind, value),
    FOREIGN KEY (certificate_id) REFERENCES certificates(id) ON DELETE CASCADE,
    CHECK (kind IN ('DNS', 'IP', 'EMAIL', 'URI'))
);

CREATE TABLE IF NOT EXISTS csrs (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    common_name TEXT NOT NULL,
    key_id TEXT,
    organization TEXT,
    organizational_unit TEXT,
    locality TEXT,
    province TEXT,
    country TEXT,
    key_algorithm TEXT,
    public_key_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    csr_pem TEXT NOT NULL,
    certificate_id TEXT,
    reviewed_at DATETIME,
    review_reason TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (key_id) REFERENCES keys(id) ON DELETE RESTRICT,
    FOREIGN KEY (certificate_id) REFERENCES certificates(id) ON DELETE SET NULL,
    CHECK (status IN ('PENDING', 'SIGNED', 'REJECTED')),
    CHECK (status != 'SIGNED' OR certificate_id IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS csr_sans (
    csr_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (csr_id, kind, value),
    FOREIGN KEY (csr_id) REFERENCES csrs(id) ON DELETE CASCADE,
    CHECK (kind IN ('DNS', 'IP', 'EMAIL', 'URI'))
);

CREATE TABLE IF NOT EXISTS crls (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    name TEXT NOT NULL UNIQUE,
    crl_number INTEGER NOT NULL CHECK (crl_number >= 1),
    issuer_id TEXT NOT NULL,
    this_update DATETIME NOT NULL,
    next_update DATETIME NOT NULL,
    crl_pem TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (issuer_id) REFERENCES certificates(id) ON DELETE RESTRICT,
    CHECK (next_update > this_update),
    UNIQUE (issuer_id, crl_number)
);

CREATE TABLE IF NOT EXISTS crl_entries (
    crl_id TEXT NOT NULL,
    certificate_id TEXT,
    serial_number TEXT NOT NULL,
    revocation_reason INTEGER,
    revocation_time DATETIME,
    invalidity_date DATETIME,
    PRIMARY KEY (crl_id, serial_number),
    FOREIGN KEY (crl_id) REFERENCES crls(id) ON DELETE CASCADE,
    FOREIGN KEY (certificate_id) REFERENCES certificates(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS certificate_templates (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(6)))),
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    cert_type TEXT NOT NULL,
    key_algorithm TEXT NOT NULL DEFAULT 'ed25519',
    key_usage TEXT,
    extended_key_usage TEXT,
    validity_hours INTEGER NOT NULL CHECK (validity_hours > 0),
    path_length INTEGER CHECK (path_length IS NULL OR path_length >= 0),
    is_ca INTEGER NOT NULL DEFAULT 0 CHECK (is_ca IN (0, 1)),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    common_name TEXT,
    organization TEXT,
    organizational_unit TEXT,
    locality TEXT,
    province TEXT,
    country TEXT,
    crl_distribution_points TEXT,
    ocsp_urls TEXT,
    ca_issuer_urls TEXT,
    permitted_dns_domains TEXT,
    excluded_dns_domains TEXT,
    permitted_ip_ranges TEXT,
    excluded_ip_ranges TEXT,
    permitted_email_addresses TEXT,
    excluded_email_addresses TEXT,
    permitted_uri_domains TEXT,
    excluded_uri_domains TEXT,
    policy_oids TEXT,
    inhibit_any_policy INTEGER,
    CHECK (cert_type IN ('CA', 'INTERMEDIATE', 'LEAF'))
);

CREATE TABLE IF NOT EXISTS certificate_template_sans (
    template_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (template_id, kind, value),
    FOREIGN KEY (template_id) REFERENCES certificate_templates(id) ON DELETE CASCADE,
    CHECK (kind IN ('DNS', 'IP', 'EMAIL', 'URI'))
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_events (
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

-- Core indexes for standard operation filtering
CREATE INDEX IF NOT EXISTS idx_certs_revoked_issuer ON certificates(is_revoked, issuer_serial_number);
CREATE INDEX IF NOT EXISTS idx_certs_cn ON certificates(common_name);
CREATE INDEX IF NOT EXISTS idx_certs_skid ON certificates(skid);
CREATE INDEX IF NOT EXISTS idx_certs_issuer_serial ON certificates(issuer_serial_number);
CREATE INDEX IF NOT EXISTS idx_certs_issuer_id ON certificates(issuer_id);
CREATE INDEX IF NOT EXISTS idx_certs_key ON certificates(key_id);
CREATE INDEX IF NOT EXISTS idx_certs_template ON certificates(template_id);
CREATE INDEX IF NOT EXISTS idx_certs_not_after ON certificates(not_after);
CREATE INDEX IF NOT EXISTS idx_certs_renewed_from ON certificates(renewed_from_id);
CREATE INDEX IF NOT EXISTS idx_certs_superseded_by ON certificates(superseded_by_id);
CREATE INDEX IF NOT EXISTS idx_keys_status ON keys(status);
CREATE INDEX IF NOT EXISTS idx_certificate_sans_value ON certificate_sans(kind, value);
CREATE INDEX IF NOT EXISTS idx_certificate_template_sans_value ON certificate_template_sans(kind, value);

-- CSR optimization indexes
CREATE INDEX IF NOT EXISTS idx_csrs_status ON csrs(status);
CREATE INDEX IF NOT EXISTS idx_csrs_cn ON csrs(common_name);
CREATE INDEX IF NOT EXISTS idx_csrs_key ON csrs(key_id);
CREATE INDEX IF NOT EXISTS idx_csrs_certificate ON csrs(certificate_id);
CREATE INDEX IF NOT EXISTS idx_csr_sans_value ON csr_sans(kind, value);

CREATE INDEX IF NOT EXISTS idx_crl_entries_certificate ON crl_entries(certificate_id);
CREATE INDEX IF NOT EXISTS idx_audit_occurred_at ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_events(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor);
CREATE INDEX IF NOT EXISTS idx_audit_source ON audit_events(source);

PRAGMA user_version = 9;
