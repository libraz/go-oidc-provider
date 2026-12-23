ALTER TABLE oidc_device_codes
    ADD COLUMN acr TEXT NOT NULL DEFAULT '',
    ADD COLUMN amr JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE oidc_ciba_requests
    ADD COLUMN amr JSONB NOT NULL DEFAULT '[]'::jsonb;
