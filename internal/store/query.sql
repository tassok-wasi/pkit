-- name: CreateKeyPair :one
INSERT INTO keys (
    name,
    algorithm,
    private_key_pem,
    public_key_pem
) VALUES (
    sqlc.arg('name'),
    sqlc.arg('algorithm'),
    sqlc.arg('private_key_pem'),
    sqlc.arg('public_key_pem')
)
RETURNING *;

-- name: CreateKeyPairWithMetadata :one
INSERT INTO keys (
    name,
    algorithm,
    private_key_pem,
    public_key_pem,
    key_type,
    key_size,
    curve,
    public_key_fingerprint,
    status,
    status_changed_at
) VALUES (
    sqlc.arg('name'),
    sqlc.arg('algorithm'),
    sqlc.arg('private_key_pem'),
    sqlc.arg('public_key_pem'),
    sqlc.arg('key_type'),
    sqlc.arg('key_size'),
    sqlc.arg('curve'),
    sqlc.arg('public_key_fingerprint'),
    'ACTIVE',
    CURRENT_TIMESTAMP
)
RETURNING *;

-- name: UpdateKeyStatus :one
UPDATE keys
SET status = sqlc.arg('status'),
    status_changed_at = CURRENT_TIMESTAMP
WHERE id = sqlc.arg('id')
RETURNING *;

-- name: CreateCertificate :one
INSERT INTO certificates (
    serial_number,
    common_name,
    type,
    key_id,
    template_id,
    issuer_serial_number,
    issuer_id,
    organization,
    organizational_unit,
    locality,
    province,
    country,
    key_algorithm,
    key_size,
    curve,
    signature_algorithm,
    is_ca,
    path_length,
    key_usage,
    extended_key_usage,
    renewed_from_id,
    superseded_by_id,
    skid,
    akid,
    status,
    is_revoked,
    revocation_reason,
    revocation_time,
    not_before,
    not_after,
    certificate_pem
) VALUES (
    sqlc.arg('serial_number'),
    sqlc.arg('common_name'),
    sqlc.arg('type'),
    sqlc.arg('key_id'),
    sqlc.arg('template_id'),
    sqlc.arg('issuer_serial_number'),
    sqlc.arg('issuer_id'),
    sqlc.arg('organization'),
    sqlc.arg('organizational_unit'),
    sqlc.arg('locality'),
    sqlc.arg('province'),
    sqlc.arg('country'),
    sqlc.arg('key_algorithm'),
    sqlc.arg('key_size'),
    sqlc.arg('curve'),
    sqlc.arg('signature_algorithm'),
    sqlc.arg('is_ca'),
    sqlc.arg('path_length'),
    sqlc.arg('key_usage'),
    sqlc.arg('extended_key_usage'),
    sqlc.arg('renewed_from_id'),
    sqlc.arg('superseded_by_id'),
    sqlc.arg('skid'),
    sqlc.arg('akid'),
    sqlc.arg('status'),
    sqlc.arg('is_revoked'),
    sqlc.arg('revocation_reason'),
    sqlc.arg('revocation_time'),
    sqlc.arg('not_before'),
    sqlc.arg('not_after'),
    sqlc.arg('certificate_pem')
)
RETURNING *;

-- name: ListCertificates :many
SELECT id, serial_number, common_name, type,
    CASE
        WHEN status = 'REVOKED' OR is_revoked = 1 THEN 'REVOKED'
        WHEN not_after < CURRENT_TIMESTAMP THEN 'EXPIRED'
        ELSE 'ACTIVE'
    END AS status,
    not_after, is_revoked, skid, akid, issuer_id, key_id, key_algorithm, created_at
FROM certificates
WHERE
    (CAST(sqlc.narg('status') AS TEXT) IS NULL OR (CASE
        WHEN status = 'REVOKED' OR is_revoked = 1 THEN 'REVOKED'
        WHEN not_after < CURRENT_TIMESTAMP THEN 'EXPIRED'
        ELSE 'ACTIVE'
    END) = CAST(sqlc.narg('status') AS TEXT))
    AND (CAST(sqlc.narg('type') AS TEXT) IS NULL OR type = CAST(sqlc.narg('type') AS TEXT))
    AND (CAST(sqlc.narg('search') AS TEXT) IS NULL
        OR common_name LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%'
        OR serial_number LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%'
        OR EXISTS (
            SELECT 1 FROM certificate_sans s
            WHERE s.certificate_id = certificates.id
              AND s.value LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%'
        ))
ORDER BY rowid ASC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: ListAllCertificates :many
SELECT id, serial_number, common_name, type,
    CASE
        WHEN status = 'REVOKED' OR is_revoked = 1 THEN 'REVOKED'
        WHEN not_after < CURRENT_TIMESTAMP THEN 'EXPIRED'
        ELSE 'ACTIVE'
    END AS status,
    not_after, is_revoked, skid, akid, issuer_id, key_id, key_algorithm, created_at
FROM certificates
WHERE
    (CAST(sqlc.narg('status') AS TEXT) IS NULL OR (CASE
        WHEN status = 'REVOKED' OR is_revoked = 1 THEN 'REVOKED'
        WHEN not_after < CURRENT_TIMESTAMP THEN 'EXPIRED'
        ELSE 'ACTIVE'
    END) = CAST(sqlc.narg('status') AS TEXT))
    AND (CAST(sqlc.narg('type') AS TEXT) IS NULL OR type = CAST(sqlc.narg('type') AS TEXT))
    AND (CAST(sqlc.narg('search') AS TEXT) IS NULL
        OR common_name LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%'
        OR serial_number LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%'
        OR EXISTS (
            SELECT 1 FROM certificate_sans s
            WHERE s.certificate_id = certificates.id
              AND s.value LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%'
        ))
ORDER BY rowid ASC;

-- name: ListKeys :many
SELECT id, name, algorithm, key_type, key_size, curve, public_key_fingerprint, status, status_changed_at, created_at
FROM keys
ORDER BY rowid ASC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: ListAllKeys :many
SELECT id, name, algorithm, key_type, key_size, curve, public_key_fingerprint, status, status_changed_at, created_at
FROM keys
ORDER BY rowid ASC;

-- name: GetKeyByID :one
SELECT * FROM keys WHERE id = sqlc.arg('id');

-- name: GetKeyByName :one
SELECT * FROM keys WHERE name = sqlc.arg('name');

-- name: UpdateKeyName :one
UPDATE keys
SET name = sqlc.arg('name')
WHERE id = sqlc.arg('id')
RETURNING *;

-- name: DeleteKeyByID :exec
DELETE FROM keys
WHERE id = sqlc.arg('id');

-- name: GetCertificateByID :one
SELECT * FROM certificates WHERE id = sqlc.arg('id');

-- name: DeleteCertificateByID :exec
DELETE FROM certificates
WHERE id = sqlc.arg('id');

-- name: CountCertificatesByIssuerSerialNumber :one
SELECT COUNT(*) FROM certificates WHERE issuer_serial_number = sqlc.arg('issuer_serial_number');

-- name: CountCertificatesByIssuerID :one
SELECT COUNT(*) FROM certificates WHERE issuer_id = sqlc.arg('issuer_id');

-- name: CountCRLsByIssuerID :one
SELECT COUNT(*) FROM crls WHERE issuer_id = sqlc.arg('issuer_id');

-- name: GetCertificateBySN :one
SELECT * FROM certificates WHERE serial_number = sqlc.arg('serial_number');

-- name: GetCertificatesBySKID :many
SELECT * FROM certificates WHERE skid = sqlc.arg('skid') ORDER BY rowid ASC;

-- name: CreateCertificateSAN :exec
INSERT INTO certificate_sans (
    certificate_id,
    kind,
    value
) VALUES (
    sqlc.arg('certificate_id'),
    sqlc.arg('kind'),
    sqlc.arg('value')
);

-- name: ListCertificateSANs :many
SELECT certificate_id, kind, value
FROM certificate_sans
WHERE certificate_id = sqlc.arg('certificate_id')
ORDER BY kind ASC, value ASC;

-- name: GetCertificateSerialNumberByID :one
SELECT serial_number FROM certificates WHERE id = sqlc.arg('id');


-- name: UpdateCertificate :one
UPDATE certificates
SET
  common_name = COALESCE(sqlc.narg('common_name'), common_name),
  type = COALESCE(sqlc.narg('type'), type),
  key_id = COALESCE(sqlc.narg('key_id'), key_id),
  issuer_serial_number = COALESCE(sqlc.narg('issuer_serial_number'), issuer_serial_number),
  skid = COALESCE(sqlc.narg('skid'), skid),
  akid = COALESCE(sqlc.narg('akid'), akid),
  status = COALESCE(sqlc.narg('status'), status),
  is_revoked = COALESCE(sqlc.narg('is_revoked'), is_revoked),
  revocation_reason = COALESCE(sqlc.narg('revocation_reason'), revocation_reason),
  revocation_time = COALESCE(sqlc.narg('revocation_time'), revocation_time),
  invalidity_date = COALESCE(sqlc.narg('invalidity_date'), invalidity_date),
  not_before = COALESCE(sqlc.narg('not_before'), not_before),
  not_after = COALESCE(sqlc.narg('not_after'), not_after),
  certificate_pem = COALESCE(sqlc.narg('certificate_pem'), certificate_pem)
WHERE serial_number = sqlc.arg('serial_number')
RETURNING *;

-- name: RevokeCertificate :one
UPDATE certificates
SET
    is_revoked = COALESCE(sqlc.arg('is_revoked'), is_revoked),
    revocation_reason = COALESCE(sqlc.arg('revocation_reason'), revocation_reason),
    revocation_time = COALESCE(sqlc.arg('revocation_time'), revocation_time),
    invalidity_date = COALESCE(sqlc.arg('invalidity_date'), invalidity_date),
    status = COALESCE(sqlc.arg('status'), status)
WHERE serial_number = sqlc.arg('serial_number')
RETURNING *;

-- name: ListAllRevokedCertificates :many
SELECT * FROM certificates
WHERE
    issuer_serial_number = sqlc.arg('issuer_serial_number')
    AND is_revoked = 1
ORDER BY rowid ASC;

-- name: CreateCRL :one
INSERT INTO crls (
    name,
    crl_number,
    issuer_id,
    this_update,
    next_update,
    crl_pem
) VALUES (
    sqlc.arg('name'),
    sqlc.arg('crl_number'),
    sqlc.arg('issuer_id'),
    sqlc.arg('this_update'),
    sqlc.arg('next_update'),
    sqlc.arg('crl_pem')
)
RETURNING *;

-- name: GetLatestCRL :one
SELECT
    name,
    crl_number,
    issuer_id,
    this_update,
    next_update,
    crl_pem
FROM crls
WHERE issuer_id = sqlc.arg('issuer_id')
ORDER BY crl_number DESC
LIMIT 1;

-- name: ListCRLs :many
SELECT * FROM crls
WHERE issuer_id = sqlc.arg('issuer_id')
ORDER BY rowid ASC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: ListAllCRLs :many
SELECT * FROM crls
WHERE issuer_id = sqlc.arg('issuer_id')
ORDER BY rowid ASC;

-- name: ListAllCRLsEveryIssuer :many
SELECT * FROM crls
ORDER BY rowid ASC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: ListEveryCRL :many
SELECT * FROM crls
ORDER BY rowid ASC;


-- name: GetCRLByID :one
SELECT * FROM crls WHERE id = sqlc.arg('id');

-- name: DeleteCRLByID :exec
DELETE FROM crls WHERE id = sqlc.arg('id');

-- name: CreateCSR :one
INSERT INTO csrs (
    common_name,
    key_id,
    organization,
    organizational_unit,
    locality,
    province,
    country,
    key_algorithm,
    public_key_fingerprint,
    status,
    csr_pem,
    certificate_id
) VALUES (
    sqlc.arg('common_name'),
    sqlc.arg('key_id'),
    sqlc.arg('organization'),
    sqlc.arg('organizational_unit'),
    sqlc.arg('locality'),
    sqlc.arg('province'),
    sqlc.arg('country'),
    sqlc.arg('key_algorithm'),
    sqlc.arg('public_key_fingerprint'),
    sqlc.arg('status'),
    sqlc.arg('csr_pem'),
    sqlc.arg('certificate_id')
)
RETURNING *;

-- name: CountCSRsByCertificateID :one
SELECT COUNT(*) FROM csrs WHERE certificate_id = sqlc.arg('certificate_id');

-- name: ListCSRs :many
SELECT id, common_name, key_id, key_algorithm, status, csr_pem, certificate_id, reviewed_at, created_at
FROM csrs
WHERE (CAST(sqlc.narg('status') AS TEXT) IS NULL OR status = CAST(sqlc.narg('status') AS TEXT))
    AND (CAST(sqlc.narg('search') AS TEXT) IS NULL
        OR common_name LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%')
ORDER BY rowid ASC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: ListAllCSRs :many
SELECT id, common_name, key_id, key_algorithm, status, csr_pem, certificate_id, reviewed_at, created_at
FROM csrs
WHERE (CAST(sqlc.narg('status') AS TEXT) IS NULL OR status = CAST(sqlc.narg('status') AS TEXT))
    AND (CAST(sqlc.narg('search') AS TEXT) IS NULL
        OR common_name LIKE '%' || CAST(sqlc.narg('search') AS TEXT) || '%')
ORDER BY rowid ASC;

-- name: UpdateCSRStatus :execrows
UPDATE csrs
SET status = sqlc.arg('status'),
    certificate_id = sqlc.arg('certificate_id'),
    reviewed_at = COALESCE(sqlc.narg('reviewed_at'), reviewed_at)
WHERE id = sqlc.arg('id') AND status = 'PENDING';

-- name: RejectCSR :execrows
UPDATE csrs
SET status = 'REJECTED',
    review_reason = sqlc.arg('review_reason'),
    reviewed_at = sqlc.arg('reviewed_at')
WHERE id = sqlc.arg('id') AND status = 'PENDING';

-- name: CreateCSRSAN :exec
INSERT INTO csr_sans (
    csr_id,
    kind,
    value
) VALUES (
    sqlc.arg('csr_id'),
    sqlc.arg('kind'),
    sqlc.arg('value')
);

-- name: ListCSRSANs :many
SELECT csr_id, kind, value
FROM csr_sans
WHERE csr_id = sqlc.arg('csr_id')
ORDER BY kind ASC, value ASC;

-- name: GetCSRByID :one
SELECT * FROM csrs WHERE id = sqlc.arg('id');

-- name: CreateCRLEntry :exec
INSERT INTO crl_entries (
    crl_id,
    certificate_id,
    serial_number,
    revocation_reason,
    revocation_time,
    invalidity_date
) VALUES (
    sqlc.arg('crl_id'),
    sqlc.arg('certificate_id'),
    sqlc.arg('serial_number'),
    sqlc.arg('revocation_reason'),
    sqlc.arg('revocation_time'),
    sqlc.arg('invalidity_date')
);

-- name: CountCRLEntriesByCRL :many
SELECT crl_id, COUNT(*) AS entry_count
FROM crl_entries
GROUP BY crl_id;

-- name: ListCRLEntries :many
SELECT crl_id, certificate_id, serial_number, revocation_reason, revocation_time, invalidity_date
FROM crl_entries
WHERE crl_id = sqlc.arg('crl_id')
ORDER BY serial_number ASC;

-- name: SetCertificateRenewal :exec
UPDATE certificates
SET renewed_from_id = COALESCE(sqlc.narg('renewed_from_id'), renewed_from_id),
    superseded_by_id = COALESCE(sqlc.narg('superseded_by_id'), superseded_by_id)
WHERE id = sqlc.arg('id');

-- name: CreateCertificateTemplate :one
INSERT INTO certificate_templates (
    name,
    description,
    cert_type,
    key_algorithm,
    key_usage,
    extended_key_usage,
    validity_hours,
    path_length,
    is_ca,
    common_name,
    organization,
    organizational_unit,
    locality,
    province,
    country,
    crl_distribution_points,
    ocsp_urls,
    ca_issuer_urls,
    permitted_dns_domains,
    excluded_dns_domains,
    permitted_ip_ranges,
    excluded_ip_ranges,
    permitted_email_addresses,
    excluded_email_addresses,
    permitted_uri_domains,
    excluded_uri_domains,
    policy_oids,
    inhibit_any_policy
) VALUES (
    sqlc.arg('name'),
    sqlc.arg('description'),
    sqlc.arg('cert_type'),
    sqlc.arg('key_algorithm'),
    sqlc.arg('key_usage'),
    sqlc.arg('extended_key_usage'),
    sqlc.arg('validity_hours'),
    sqlc.arg('path_length'),
    sqlc.arg('is_ca'),
    sqlc.arg('common_name'),
    sqlc.arg('organization'),
    sqlc.arg('organizational_unit'),
    sqlc.arg('locality'),
    sqlc.arg('province'),
    sqlc.arg('country'),
    sqlc.arg('crl_distribution_points'),
    sqlc.arg('ocsp_urls'),
    sqlc.arg('ca_issuer_urls'),
    sqlc.arg('permitted_dns_domains'),
    sqlc.arg('excluded_dns_domains'),
    sqlc.arg('permitted_ip_ranges'),
    sqlc.arg('excluded_ip_ranges'),
    sqlc.arg('permitted_email_addresses'),
    sqlc.arg('excluded_email_addresses'),
    sqlc.arg('permitted_uri_domains'),
    sqlc.arg('excluded_uri_domains'),
    sqlc.arg('policy_oids'),
    sqlc.arg('inhibit_any_policy')
)
RETURNING *;

-- name: UpdateCertificateTemplate :one
UPDATE certificate_templates
SET name = sqlc.arg('name'),
    description = sqlc.arg('description'),
    cert_type = sqlc.arg('cert_type'),
    key_algorithm = sqlc.arg('key_algorithm'),
    key_usage = sqlc.arg('key_usage'),
    extended_key_usage = sqlc.arg('extended_key_usage'),
    validity_hours = sqlc.arg('validity_hours'),
    path_length = sqlc.arg('path_length'),
    is_ca = sqlc.arg('is_ca'),
    common_name = sqlc.arg('common_name'),
    organization = sqlc.arg('organization'),
    organizational_unit = sqlc.arg('organizational_unit'),
    locality = sqlc.arg('locality'),
    province = sqlc.arg('province'),
    country = sqlc.arg('country'),
    crl_distribution_points = sqlc.arg('crl_distribution_points'),
    ocsp_urls = sqlc.arg('ocsp_urls'),
    ca_issuer_urls = sqlc.arg('ca_issuer_urls'),
    permitted_dns_domains = sqlc.arg('permitted_dns_domains'),
    excluded_dns_domains = sqlc.arg('excluded_dns_domains'),
    permitted_ip_ranges = sqlc.arg('permitted_ip_ranges'),
    excluded_ip_ranges = sqlc.arg('excluded_ip_ranges'),
    permitted_email_addresses = sqlc.arg('permitted_email_addresses'),
    excluded_email_addresses = sqlc.arg('excluded_email_addresses'),
    permitted_uri_domains = sqlc.arg('permitted_uri_domains'),
    excluded_uri_domains = sqlc.arg('excluded_uri_domains'),
    policy_oids = sqlc.arg('policy_oids'),
    inhibit_any_policy = sqlc.arg('inhibit_any_policy'),
    updated_at = CURRENT_TIMESTAMP
WHERE id = sqlc.arg('id')
RETURNING *;

-- name: GetCertificateTemplateByID :one
SELECT * FROM certificate_templates WHERE id = sqlc.arg('id');

-- name: ListCertificateTemplates :many
SELECT * FROM certificate_templates ORDER BY rowid ASC;

-- name: DeleteCertificateTemplateByID :exec
DELETE FROM certificate_templates WHERE id = sqlc.arg('id');

-- name: CreateCertificateTemplateSAN :exec
INSERT INTO certificate_template_sans (template_id, kind, value)
VALUES (sqlc.arg('template_id'), sqlc.arg('kind'), sqlc.arg('value'));

-- name: DeleteCertificateTemplateSANs :exec
DELETE FROM certificate_template_sans WHERE template_id = sqlc.arg('template_id');

-- name: ListCertificateTemplateSANs :many
SELECT * FROM certificate_template_sans
WHERE template_id = sqlc.arg('template_id')
ORDER BY rowid ASC;

-- name: UpsertSetting :one
INSERT INTO settings (key, value)
VALUES (sqlc.arg('key'), sqlc.arg('value'))
ON CONFLICT(key) DO UPDATE SET
    value = excluded.value,
    updated_at = CURRENT_TIMESTAMP
RETURNING *;

-- name: GetSetting :one
SELECT * FROM settings WHERE key = sqlc.arg('key');

-- name: ListSettings :many
SELECT * FROM settings ORDER BY key ASC;

-- name: DeleteSetting :exec
DELETE FROM settings WHERE key = sqlc.arg('key');

-- name: CreateAuditEvent :one
INSERT INTO audit_events (
    event_type,
    entity_type,
    entity_id,
    actor,
    source,
    details,
    prev_hash,
    event_hash
) VALUES (
    sqlc.arg('event_type'),
    sqlc.arg('entity_type'),
    sqlc.arg('entity_id'),
    sqlc.arg('actor'),
    sqlc.arg('source'),
    sqlc.arg('details'),
    sqlc.arg('prev_hash'),
    sqlc.arg('event_hash')
)
RETURNING *;

-- name: GetLatestAuditEventHash :one
SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1;

-- name: ListAllAuditEventsAsc :many
SELECT * FROM audit_events ORDER BY rowid ASC;

-- name: ListAuditEvents :many
SELECT * FROM audit_events
ORDER BY occurred_at DESC, rowid DESC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: ListAllAuditEvents :many
SELECT * FROM audit_events ORDER BY occurred_at DESC, rowid DESC;

-- name: ListAuditEventsFiltered :many
SELECT * FROM audit_events
WHERE (CAST(sqlc.narg('event_type') AS TEXT) IS NULL OR event_type = CAST(sqlc.narg('event_type') AS TEXT))
  AND (CAST(sqlc.narg('entity_type') AS TEXT) IS NULL OR entity_type = CAST(sqlc.narg('entity_type') AS TEXT))
  AND (CAST(sqlc.narg('entity_id') AS TEXT) IS NULL OR entity_id = CAST(sqlc.narg('entity_id') AS TEXT))
  AND (CAST(sqlc.narg('actor') AS TEXT) IS NULL OR actor = CAST(sqlc.narg('actor') AS TEXT))
  AND (CAST(sqlc.narg('source') AS TEXT) IS NULL OR source = CAST(sqlc.narg('source') AS TEXT))
  AND (sqlc.narg('from_time') IS NULL OR occurred_at >= sqlc.narg('from_time'))
  AND (sqlc.narg('to_time') IS NULL OR occurred_at <= sqlc.narg('to_time'))
ORDER BY occurred_at DESC, rowid DESC
LIMIT sqlc.arg('limit')
OFFSET sqlc.arg('offset');

-- name: CountAuditEventsFiltered :one
SELECT COUNT(*) FROM audit_events
WHERE (CAST(sqlc.narg('event_type') AS TEXT) IS NULL OR event_type = CAST(sqlc.narg('event_type') AS TEXT))
  AND (CAST(sqlc.narg('entity_type') AS TEXT) IS NULL OR entity_type = CAST(sqlc.narg('entity_type') AS TEXT))
  AND (CAST(sqlc.narg('entity_id') AS TEXT) IS NULL OR entity_id = CAST(sqlc.narg('entity_id') AS TEXT))
  AND (CAST(sqlc.narg('actor') AS TEXT) IS NULL OR actor = CAST(sqlc.narg('actor') AS TEXT))
  AND (CAST(sqlc.narg('source') AS TEXT) IS NULL OR source = CAST(sqlc.narg('source') AS TEXT))
  AND (sqlc.narg('from_time') IS NULL OR occurred_at >= sqlc.narg('from_time'))
  AND (sqlc.narg('to_time') IS NULL OR occurred_at <= sqlc.narg('to_time'));

-- name: DeleteAuditEventsOlderThan :execrows
DELETE FROM audit_events WHERE occurred_at < sqlc.arg('cutoff');

-- name: DeleteAuditEventsKeepLatest :execrows
DELETE FROM audit_events
WHERE id NOT IN (
    SELECT id FROM audit_events
    ORDER BY occurred_at DESC, rowid DESC
    LIMIT sqlc.arg('keep')
);

-- name: ListCertificateRecords :many
SELECT * FROM certificates ORDER BY rowid ASC;
