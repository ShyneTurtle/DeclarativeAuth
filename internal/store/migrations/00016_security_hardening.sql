-- +goose Up
-- True while the password was last set through an emailed link: until the
-- authenticator app has been used once, a code sent to that same mailbox must
-- not count as a second factor.
ALTER TABLE credentials ADD COLUMN set_by_email BOOLEAN NOT NULL DEFAULT false;

-- When the user actually authenticated, carried from the web session to the
-- code and on to the refresh-token session (sessions.issued_at of a refresh
-- token is when the client redeemed its code).
ALTER TABLE sessions ADD COLUMN auth_time TIMESTAMPTZ;
ALTER TABLE oidc_authorization_codes ADD COLUMN auth_time TIMESTAMPTZ;

-- What was issued from a code, so replaying the code can revoke it.
ALTER TABLE oidc_authorization_codes ADD COLUMN session_id UUID;
ALTER TABLE oidc_authorization_codes ADD COLUMN access_jti TEXT NOT NULL DEFAULT '';

-- The last known declared identity of every username, so that a name removed
-- from the configuration and later given to someone else doesn't bring back
-- the previous owner's password, passkeys or authenticator app.
CREATE TABLE known_accounts (
    username    TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    removed_at  TIMESTAMPTZ
);
CREATE INDEX idx_known_accounts_removed_at ON known_accounts(removed_at);

CREATE INDEX idx_login_audit_occurred_at ON login_audit(occurred_at);

-- +goose Down
DROP INDEX idx_login_audit_occurred_at;
DROP TABLE known_accounts;
ALTER TABLE oidc_authorization_codes DROP COLUMN access_jti, DROP COLUMN session_id, DROP COLUMN auth_time;
ALTER TABLE sessions DROP COLUMN auth_time;
ALTER TABLE credentials DROP COLUMN set_by_email;
