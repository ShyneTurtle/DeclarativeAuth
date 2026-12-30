-- +goose Up
-- RIDs of users whose NT hash is declared in the YAML, who may have no row in
-- credentials. If they get one later, it takes over the RID found here, so that
-- their SID, and with it their access to files, never changes.
CREATE TABLE samba_user_rids (
    username   TEXT PRIMARY KEY,
    samba_rid  BIGINT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- False for a link an administrator created and handed over themselves: unlike
-- an emailed one, it doesn't prove control of the mailbox.
ALTER TABLE password_reset_tokens ADD COLUMN emailed BOOLEAN NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE password_reset_tokens DROP COLUMN emailed;
DROP TABLE samba_user_rids;
