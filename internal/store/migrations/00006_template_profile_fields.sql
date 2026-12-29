-- +goose Up
ALTER TABLE certificate_templates ADD COLUMN common_name TEXT;
ALTER TABLE certificate_templates ADD COLUMN organization TEXT;
ALTER TABLE certificate_templates ADD COLUMN organizational_unit TEXT;
ALTER TABLE certificate_templates ADD COLUMN locality TEXT;
ALTER TABLE certificate_templates ADD COLUMN province TEXT;
ALTER TABLE certificate_templates ADD COLUMN country TEXT;

UPDATE certificate_templates SET is_ca = CASE WHEN cert_type IN ('CA', 'INTERMEDIATE') THEN 1 ELSE 0 END;

CREATE TABLE IF NOT EXISTS certificate_template_sans (
    template_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (template_id, kind, value),
    FOREIGN KEY (template_id) REFERENCES certificate_templates(id) ON DELETE CASCADE,
    CHECK (kind IN ('DNS', 'IP', 'EMAIL', 'URI'))
);

CREATE INDEX IF NOT EXISTS idx_certificate_template_sans_value ON certificate_template_sans(kind, value);

-- +goose Down
DROP INDEX IF EXISTS idx_certificate_template_sans_value;
DROP TABLE IF EXISTS certificate_template_sans;
ALTER TABLE certificate_templates DROP COLUMN country;
ALTER TABLE certificate_templates DROP COLUMN province;
ALTER TABLE certificate_templates DROP COLUMN locality;
ALTER TABLE certificate_templates DROP COLUMN organizational_unit;
ALTER TABLE certificate_templates DROP COLUMN organization;
ALTER TABLE certificate_templates DROP COLUMN common_name;
