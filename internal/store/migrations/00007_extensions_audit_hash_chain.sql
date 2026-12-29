-- +goose Up
ALTER TABLE certificate_templates ADD COLUMN crl_distribution_points TEXT;
ALTER TABLE certificate_templates ADD COLUMN ocsp_urls TEXT;
ALTER TABLE certificate_templates ADD COLUMN ca_issuer_urls TEXT;

ALTER TABLE audit_events ADD COLUMN prev_hash TEXT;
ALTER TABLE audit_events ADD COLUMN event_hash TEXT;

-- +goose Down
ALTER TABLE audit_events DROP COLUMN event_hash;
ALTER TABLE audit_events DROP COLUMN prev_hash;
ALTER TABLE certificate_templates DROP COLUMN ca_issuer_urls;
ALTER TABLE certificate_templates DROP COLUMN ocsp_urls;
ALTER TABLE certificate_templates DROP COLUMN crl_distribution_points;
