-- `auth token mint` opens a session that ends with its token, so the token works over gRPC and an administrator
-- can end it (decision 236).
ALTER TABLE auth.sessions DROP CONSTRAINT sessions_method_check;
ALTER TABLE auth.sessions ADD CONSTRAINT sessions_method_check
    CHECK (method IN ('credentials', 'google', 'link', 'command_line'));
