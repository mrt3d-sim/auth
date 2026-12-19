-- Anybody can ask for a link on `/forgot`, so that link stands beside the one an administrator handed over and
-- does not end it. One open link of each kind per account.
DROP INDEX auth.setup_links_open_user;
CREATE UNIQUE INDEX setup_links_open_user ON auth.setup_links (user_id, (created_by IS NULL))
    WHERE used_at IS NULL AND revoked_at IS NULL;
