-- +goose Up
ALTER TABLE certificates ADD COLUMN invalidity_date DATETIME;
ALTER TABLE crl_entries ADD COLUMN invalidity_date DATETIME;

ALTER TABLE certificate_templates ADD COLUMN permitted_dns_domains TEXT;
ALTER TABLE certificate_templates ADD COLUMN excluded_dns_domains TEXT;
ALTER TABLE certificate_templates ADD COLUMN permitted_ip_ranges TEXT;
ALTER TABLE certificate_templates ADD COLUMN excluded_ip_ranges TEXT;
ALTER TABLE certificate_templates ADD COLUMN permitted_email_addresses TEXT;
ALTER TABLE certificate_templates ADD COLUMN excluded_email_addresses TEXT;
ALTER TABLE certificate_templates ADD COLUMN permitted_uri_domains TEXT;
ALTER TABLE certificate_templates ADD COLUMN excluded_uri_domains TEXT;
ALTER TABLE certificate_templates ADD COLUMN policy_oids TEXT;
ALTER TABLE certificate_templates ADD COLUMN inhibit_any_policy INTEGER;

INSERT OR IGNORE INTO settings (key, value) VALUES ('certificate.renewal_key_strategy', 'rotate');

-- +goose Down
DELETE FROM settings WHERE key = 'certificate.renewal_key_strategy' AND value = 'rotate';
ALTER TABLE certificate_templates DROP COLUMN inhibit_any_policy;
ALTER TABLE certificate_templates DROP COLUMN policy_oids;
ALTER TABLE certificate_templates DROP COLUMN excluded_uri_domains;
ALTER TABLE certificate_templates DROP COLUMN permitted_uri_domains;
ALTER TABLE certificate_templates DROP COLUMN excluded_email_addresses;
ALTER TABLE certificate_templates DROP COLUMN permitted_email_addresses;
ALTER TABLE certificate_templates DROP COLUMN excluded_ip_ranges;
ALTER TABLE certificate_templates DROP COLUMN permitted_ip_ranges;
ALTER TABLE certificate_templates DROP COLUMN excluded_dns_domains;
ALTER TABLE certificate_templates DROP COLUMN permitted_dns_domains;
ALTER TABLE crl_entries DROP COLUMN invalidity_date;
ALTER TABLE certificates DROP COLUMN invalidity_date;
