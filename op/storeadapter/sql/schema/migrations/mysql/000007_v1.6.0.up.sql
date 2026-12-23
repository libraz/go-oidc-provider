ALTER TABLE oidc_device_codes
    ADD COLUMN acr VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN amr JSON NULL,
    MODIFY user_code VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    MODIFY deny_reason TEXT NOT NULL DEFAULT ('');
ALTER TABLE oidc_ciba_requests
    ADD COLUMN amr JSON NULL,
    MODIFY deny_reason TEXT NOT NULL DEFAULT ('');
ALTER TABLE oidc_authorization_codes
    MODIFY nonce TEXT NOT NULL DEFAULT (''),
    MODIFY state TEXT NOT NULL DEFAULT ('');
ALTER TABLE oidc_refresh_tokens
    MODIFY nonce TEXT NOT NULL DEFAULT ('');
ALTER TABLE oidc_opaque_access_tokens
    MODIFY acr VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE oidc_grants
    MODIFY acr VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE oidc_sessions
    MODIFY acr VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE oidc_users
    MODIFY username VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL;
ALTER TABLE oidc_clients
    ADD COLUMN userinfo_signed_response_alg VARCHAR(16) NOT NULL DEFAULT '';
ALTER TABLE oidc_refresh_tokens
    ADD COLUMN issued_subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '';
ALTER TABLE oidc_opaque_access_tokens
    ADD COLUMN issued_subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '';
