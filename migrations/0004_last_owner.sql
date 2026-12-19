-- One active owner who can really sign in always remains. An account that still waits for its set-up link does
-- not count. Here and not in the service, so that no later code path can forget it; the service reads the
-- constraint name `last_owner` from the error.

CREATE FUNCTION auth.keep_an_owner() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    -- Only the loss of an owner who could sign in counts; every other change is free.
    IF TG_TABLE_NAME = 'users' THEN
        IF NOT EXISTS (SELECT FROM auth.user_roles WHERE user_id = NEW.id AND role_code = 'owner') THEN
            RETURN NULL;
        END IF;
    ELSIF NOT EXISTS (
        SELECT FROM auth.users u
         WHERE u.id = OLD.user_id AND u.status = 'active'
           AND (u.credential_hash IS NOT NULL OR u.google_sub IS NOT NULL)
    ) THEN
        RETURN NULL;
    END IF;
    -- Two transactions that each take away another owner wait for each other here; the count after the lock
    -- sees what the first one committed.
    PERFORM FROM auth.roles WHERE code = 'owner' FOR UPDATE;
    IF NOT EXISTS (
        SELECT FROM auth.user_roles r JOIN auth.users u ON u.id = r.user_id
         WHERE r.role_code = 'owner' AND u.status = 'active'
           AND (u.credential_hash IS NOT NULL OR u.google_sub IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'one active owner must remain'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'last_owner';
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER users_keep_an_owner
    AFTER UPDATE OF status, credential_hash, google_sub ON auth.users
    FOR EACH ROW
    WHEN (
        OLD.status = 'active' AND (OLD.credential_hash IS NOT NULL OR OLD.google_sub IS NOT NULL)
        AND NOT (NEW.status = 'active' AND (NEW.credential_hash IS NOT NULL OR NEW.google_sub IS NOT NULL))
    )
    EXECUTE FUNCTION auth.keep_an_owner();

CREATE TRIGGER user_roles_keep_an_owner
    AFTER DELETE ON auth.user_roles
    FOR EACH ROW
    WHEN (OLD.role_code = 'owner')
    EXECUTE FUNCTION auth.keep_an_owner();
