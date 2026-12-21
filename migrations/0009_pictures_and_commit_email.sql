-- The GitHub noreply address that cms writes as the author of a commit of what this person publishes. Set by the person
-- on the account page; never another kind of address, so no personal one reaches a public repo.
ALTER TABLE auth.users ADD COLUMN commit_email text
    CHECK (commit_email ~ '^([0-9]{1,20}\+)?[a-z0-9]([a-z0-9-]{0,37}[a-z0-9])?@users\.noreply\.github\.com$');

-- A person's picture, re-encoded here: one from Google and one uploaded at most. The Google one is shown while it is
-- there; it goes when the Google account is unlinked. The id is random and in the address, so a new picture is a new
-- address and an old one stops answering.
CREATE TABLE auth.avatars (
    id         text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9_-]{22}$'),
    user_id    uuid NOT NULL REFERENCES auth.users,
    source     text NOT NULL CHECK (source IN ('google', 'upload')),
    image      bytea NOT NULL CHECK (octet_length(image) <= 262144),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, source)
);
