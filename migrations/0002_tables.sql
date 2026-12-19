-- No account is ever removed with DELETE: the foreign keys below refuse it on purpose.

CREATE TABLE auth.users (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    -- The name a person signs in with, and the `author` text in cms.revisions and cms.releases.
    -- Never changed and never given to a second account, so an old author value stays true.
    login            text NOT NULL UNIQUE CHECK (login ~ '^[a-z0-9._-]{1,64}$'),
    -- Only to deliver links; null for an account made on the command line without one.
    email            text UNIQUE CHECK (
                         email = lower(email)
                         AND length(email) <= 254
                         AND email ~ '^[^@[:space:]]+@[^@[:space:]]+$'
                     ),
    display_name     text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
    -- Argon2id in PHC text form, as in cms.users.hash. Null: the person has not chosen credentials yet.
    credential_hash  text,
    -- The `sub` of the linked Google account. Null: not linked.
    google_sub       text UNIQUE,
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleted')),
    -- Goes up by one, in the same transaction, with every change that must end the life of tokens already
    -- issued: roles, what a role may do, status, credentials, Google link. Tokens carry it as `ver`.
    security_version integer NOT NULL DEFAULT 1 CHECK (security_version > 0),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_sign_in_at  timestamptz,
    -- A deleted account keeps its id and login and nothing personal.
    CONSTRAINT users_deleted_is_empty
        CHECK (status <> 'deleted' OR (email IS NULL AND credential_hash IS NULL AND google_sub IS NULL))
);

-- One row is one thing a person may do. The matrix of the admin is drawn from these rows alone.
CREATE TABLE auth.permissions (
    module   text NOT NULL CHECK (module ~ '^[a-z][a-z_]{1,31}$'),
    action   text NOT NULL CHECK (action ~ '^[a-z][a-z_]{1,31}$'),
    -- `<module>.<action>`: the text every service checks, and the text in the `perms` claim.
    code     text GENERATED ALWAYS AS (module || '.' || action) STORED PRIMARY KEY,
    -- Order in the matrix: modules by their lowest position, actions by position inside the module.
    position smallint NOT NULL UNIQUE
);

CREATE TABLE auth.roles (
    code       text PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]{1,31}$'),
    -- What people see. The admin translates the four roles of the start by their code.
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
    -- A locked role holds every permission, keeps them and cannot be removed. Only `owner` is locked.
    locked     boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE auth.role_permissions (
    role_code       text NOT NULL REFERENCES auth.roles ON DELETE CASCADE,
    permission_code text NOT NULL REFERENCES auth.permissions ON DELETE CASCADE,
    PRIMARY KEY (role_code, permission_code)
);

-- A permission added by a later migration reaches every locked role at once, so nobody has to remember it.
CREATE FUNCTION auth.locked_roles_hold_everything() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO auth.role_permissions (role_code, permission_code)
    SELECT r.code, NEW.code FROM auth.roles r WHERE r.locked
    ON CONFLICT DO NOTHING;
    RETURN NULL;
END;
$$;

CREATE TRIGGER permissions_reach_locked_roles
    AFTER INSERT ON auth.permissions
    FOR EACH ROW EXECUTE FUNCTION auth.locked_roles_hold_everything();

CREATE TABLE auth.user_roles (
    user_id     uuid NOT NULL REFERENCES auth.users,
    -- No cascade: a role that someone holds cannot be removed (`role_in_use`).
    role_code   text NOT NULL REFERENCES auth.roles,
    assigned_at timestamptz NOT NULL DEFAULT now(),
    -- Null: assigned on the command line.
    assigned_by uuid REFERENCES auth.users,
    PRIMARY KEY (user_id, role_code)
);

CREATE INDEX user_roles_role ON auth.user_roles (role_code);

CREATE TABLE auth.invitations (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    -- SHA-256 of the single-use code. The code itself is in the link and nowhere else.
    code_hash        bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    email            text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
    login            text NOT NULL CHECK (login ~ '^[a-z0-9._-]{1,64}$'),
    -- Null: made on the command line.
    invited_by       uuid REFERENCES auth.users,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    accepted_at      timestamptz,
    accepted_user_id uuid REFERENCES auth.users,
    revoked_at       timestamptz,
    CONSTRAINT invitations_expire_later CHECK (expires_at > created_at),
    CONSTRAINT invitations_one_end CHECK (accepted_at IS NULL OR revoked_at IS NULL),
    CONSTRAINT invitations_accepted_by CHECK ((accepted_at IS NULL) = (accepted_user_id IS NULL))
);

-- One open invitation per address and per login; a new one first revokes the old one, in one transaction.
-- An index cannot look at the clock, so an expired invitation counts as open until it is revoked.
CREATE UNIQUE INDEX invitations_open_email ON auth.invitations (email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX invitations_open_login ON auth.invitations (login)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE TABLE auth.invitation_roles (
    invitation_id uuid NOT NULL REFERENCES auth.invitations ON DELETE CASCADE,
    -- Cascade, so that an invitation that ended long ago does not keep a role alive.
    role_code     text NOT NULL REFERENCES auth.roles ON DELETE CASCADE,
    PRIMARY KEY (invitation_id, role_code)
);

-- A link with which a person chooses credentials for an account that exists (decision 226).
CREATE TABLE auth.setup_links (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    -- SHA-256 of the single-use code. The code itself is in the link and nowhere else.
    code_hash  bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    user_id    uuid NOT NULL REFERENCES auth.users,
    -- Null: the person asked for it, or the command line.
    created_by uuid REFERENCES auth.users,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    revoked_at timestamptz,
    CONSTRAINT setup_links_expire_later CHECK (expires_at > created_at),
    CONSTRAINT setup_links_one_end CHECK (used_at IS NULL OR revoked_at IS NULL)
);

CREATE UNIQUE INDEX setup_links_open_user ON auth.setup_links (user_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE auth.sessions (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id       uuid NOT NULL REFERENCES auth.users,
    -- `link`: an invitation or a set-up link.
    method        text NOT NULL CHECK (method IN ('credentials', 'google', 'link')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- Moves at every refresh. 12 h without a refresh ends the session (decision 207).
    last_used_at  timestamptz NOT NULL DEFAULT now(),
    -- Seven days after sign-in, whatever happens (decision 207).
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    revoke_reason text CHECK (
                      revoke_reason IN ('sign_out', 'reuse', 'disabled', 'deleted', 'credentials_changed', 'admin')
                  ),
    -- For the list of a person's sessions. No network address is stored anywhere (decision 234).
    user_agent    text CHECK (length(user_agent) <= 200),
    CONSTRAINT sessions_revoked_with_reason CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);

CREATE INDEX sessions_live_by_user ON auth.sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE auth.refresh_tokens (
    -- SHA-256 of 32 random bytes; the bytes are only in the browser's cookie.
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    session_id uuid NOT NULL REFERENCES auth.sessions ON DELETE CASCADE,
    issued_at  timestamptz NOT NULL DEFAULT now(),
    -- Set when the token is exchanged. Shown again more than 10 s after this, it ends the session
    -- with the reason `reuse`; within 10 s it gets a sibling (two tabs refreshing at once).
    used_at    timestamptz
);

CREATE INDEX refresh_tokens_session ON auth.refresh_tokens (session_id);

-- Data, not logs (ADR 0012). Rows are added and never changed.
CREATE TABLE auth.audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Null: the command line, or a sign-in attempt that named no account.
    actor_id    uuid REFERENCES auth.users,
    -- `<thing>.<what happened>`, for example `user.disabled`, `session.signed_in`, `role.permissions_changed`.
    action      text NOT NULL CHECK (action ~ '^[a-z_]+\.[a-z_]+$'),
    target_type text CHECK (target_type IN ('user', 'role', 'invitation', 'session')),
    target_id   text,
    -- The X-Request-ID of the call, so a row finds its log lines.
    request_id  text CHECK (request_id ~ '^[A-Za-z0-9._-]{1,64}$'),
    -- What changed, for example {"added": ["releases.publish"], "removed": []}. Never credentials, a code,
    -- a token or an e-mail address.
    detail      jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail) = 'object'),
    CONSTRAINT audit_log_target CHECK ((target_type IS NULL) = (target_id IS NULL))
);

CREATE INDEX audit_log_newest ON auth.audit_log (at DESC, id DESC);

CREATE FUNCTION auth.audit_log_never_changes() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'auth.audit_log only takes new rows';
END;
$$;

CREATE TRIGGER audit_log_never_changes
    BEFORE UPDATE OR DELETE ON auth.audit_log
    FOR EACH ROW EXECUTE FUNCTION auth.audit_log_never_changes();

CREATE TRIGGER audit_log_never_emptied
    BEFORE TRUNCATE ON auth.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION auth.audit_log_never_changes();
