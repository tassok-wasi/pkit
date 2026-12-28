-- +goose Up
INSERT OR IGNORE INTO settings (key, value) VALUES
    ('crl.default_validity_hours', '168'),
    ('crl.auto_generate_on_revoke', 'false'),
    ('certificate.renewal_window_days', '30'),
    ('notifications.expiry_warning_days', '7');

-- +goose Down
DELETE FROM settings
WHERE (key = 'crl.default_validity_hours' AND value = '168')
   OR (key = 'crl.auto_generate_on_revoke' AND value = 'false')
   OR (key = 'certificate.renewal_window_days' AND value = '30')
   OR (key = 'notifications.expiry_warning_days' AND value = '7');
