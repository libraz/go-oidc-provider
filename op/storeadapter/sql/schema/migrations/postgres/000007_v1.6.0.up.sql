ALTER TABLE oidc_device_codes
    ADD COLUMN acr TEXT NOT NULL DEFAULT '',
    ADD COLUMN amr JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE oidc_ciba_requests
    ADD COLUMN amr JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE oidc_clients
    ADD COLUMN userinfo_signed_response_alg TEXT NOT NULL DEFAULT '';
ALTER TABLE oidc_refresh_tokens
    ADD COLUMN issued_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE oidc_opaque_access_tokens
    ADD COLUMN issued_subject TEXT NOT NULL DEFAULT '';
