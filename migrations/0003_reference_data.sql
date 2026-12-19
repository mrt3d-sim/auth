-- Roles first: `owner` is locked, so a trigger gives it every permission as the rows arrive.
INSERT INTO auth.roles (code, name, locked) VALUES
    ('owner', 'Owner', true),
    ('editor', 'Editor', false),
    ('operator', 'Operator', false),
    ('viewer', 'Viewer', false);

-- Only actions that the data really has: a document is never created or removed, a release and a revision
-- never change.
INSERT INTO auth.permissions (position, module, action) VALUES
    (10, 'content', 'view'),
    (11, 'content', 'update'),
    (20, 'station_facts', 'view'),
    (21, 'station_facts', 'update'),
    (30, 'releases', 'view'),
    (31, 'releases', 'publish'),
    (32, 'releases', 'restore'),
    (40, 'revisions', 'view'),
    (50, 'users', 'view'),
    (51, 'users', 'create'),
    (52, 'users', 'update'),
    (53, 'users', 'delete'),
    (54, 'users', 'assign_roles'),
    (60, 'roles', 'view'),
    (61, 'roles', 'create'),
    (62, 'roles', 'update'),
    (63, 'roles', 'delete'),
    (70, 'invitations', 'view'),
    (71, 'invitations', 'invite'),
    (72, 'invitations', 'revoke'),
    (80, 'audit', 'view'),
    (90, 'sim', 'control');

INSERT INTO auth.role_permissions (role_code, permission_code) VALUES
    ('editor', 'content.view'),
    ('editor', 'content.update'),
    ('editor', 'station_facts.view'),
    ('editor', 'station_facts.update'),
    ('editor', 'releases.view'),
    ('editor', 'revisions.view'),
    ('operator', 'sim.control'),
    ('viewer', 'content.view'),
    ('viewer', 'station_facts.view'),
    ('viewer', 'releases.view'),
    ('viewer', 'revisions.view');
