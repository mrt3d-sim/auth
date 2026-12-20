-- The address that a person asked for on the account page. It belongs to a stranger when it is mistyped, and an address is
-- a way to new credentials, so `auth.users.email` stays in force until the person opens the link that went there.
-- One for each account. A row goes away when it is confirmed, withdrawn or replaced, and an expired one with the next
-- request of anybody.
CREATE TABLE auth.pending_emails (
    user_id    uuid PRIMARY KEY REFERENCES auth.users,
    email      text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
    -- SHA-256 of the single-use code. The code itself is in the link and nowhere else.
    code_hash  bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    CONSTRAINT pending_emails_expire_later CHECK (expires_at > created_at)
);
