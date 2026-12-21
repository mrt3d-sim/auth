//! The gRPC interface with the clients that the contract gives: who may call, the rules of ADR 0014, lists and reasons.

mod common;

use std::time::{Duration, Instant};

use auth::{
    App, accounts,
    proto::{
        access_service_client::AccessServiceClient, audit_service_client::AuditServiceClient,
        invitation_service_client::InvitationServiceClient, role_service_client::RoleServiceClient,
        user_service_client::UserServiceClient, *,
    },
};
use axum::Router;
use common::{Browser, RIGHT, TestDb, app, app_with_patience, run, texts, unreachable_pool};
use sqlx::PgPool;
use tonic::{
    Code, Request, Status,
    service::{Interceptor, interceptor::InterceptedService},
};

type Service = InterceptedService<Router, Bearer>;

/// Puts the token and a request id on every call.
#[derive(Clone)]
struct Bearer(String);

impl Interceptor for Bearer {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let metadata = request.metadata_mut();
        if !self.0.is_empty() {
            metadata.insert("authorization", self.0.parse().unwrap());
        }
        metadata.insert("x-request-id", "grpc-test".parse().unwrap());
        Ok(request)
    }
}

/// One person with every client.
struct Caller {
    access: AccessServiceClient<Service>,
    users: UserServiceClient<Service>,
    roles: RoleServiceClient<Service>,
    invitations: InvitationServiceClient<Service>,
    audit: AuditServiceClient<Service>,
    session: String,
}

impl Caller {
    fn with(app: &App, authorization: &str) -> Self {
        let service =
            InterceptedService::new(auth::grpc(app.clone()), Bearer(authorization.into()));
        Self {
            access: AccessServiceClient::new(service.clone()),
            users: UserServiceClient::new(service.clone()),
            roles: RoleServiceClient::new(service.clone()),
            invitations: InvitationServiceClient::new(service.clone()),
            audit: AuditServiceClient::new(service),
            session: String::new(),
        }
    }

    /// With a session of the command line, which costs no hash.
    async fn of(app: &App, login: &str) -> Self {
        let (person, session, ends) = accounts::for_token(&app.pool, login).await.unwrap();
        let token = app.keys.sign(&person, session, ends).unwrap();
        let session = session.to_string();
        Self {
            session,
            ..Self::with(app, &format!("Bearer {token}"))
        }
    }
}

/// An account with a role of its own name that holds exactly these permissions.
async fn person(pool: &PgPool, login: &str, permissions: &[&str]) -> String {
    sqlx::query("INSERT INTO auth.roles (code, name) VALUES ($1, $1)")
        .bind(login)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth.role_permissions (role_code, permission_code) SELECT $1, unnest($2::text[])")
        .bind(login)
        .bind(permissions)
        .execute(pool)
        .await
        .unwrap();
    account(pool, login, login).await
}

/// An account that could sign in, without the cost of a hash. Returns its id.
async fn account(pool: &PgPool, login: &str, role: &str) -> String {
    sqlx::query_scalar(
        "WITH u AS (INSERT INTO auth.users (login, display_name, credential_hash) VALUES ($1, $1, 'x') RETURNING id),
              r AS (INSERT INTO auth.user_roles (user_id, role_code) SELECT id, $2 FROM u)
         SELECT id::text FROM u",
    )
    .bind(login)
    .bind(role)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The tables, and the service over them.
async fn start(test: &str) -> Option<(TestDb, PgPool, App)> {
    let db = TestDb::create(&format!("grpc_{test}")).await?;
    let pool = db.pool().await;
    auth::migrate(&pool).await.unwrap();
    let app = app(&pool, &[]);
    Some((db, pool, app))
}

/// The code and the reason of a refusal, which must be one of the contract.
#[track_caller]
fn refused<T: std::fmt::Debug>(answer: Result<T, Status>) -> (Code, String) {
    let status = answer.unwrap_err();
    let reason = status.metadata().get("x-reason");
    let reason = reason.unwrap_or_else(|| panic!("{status:?}"));
    (status.code(), reason.to_str().unwrap().to_owned())
}

#[track_caller]
fn is(answer: Result<impl std::fmt::Debug, Status>, code: Code, reason: &str) {
    assert_eq!(refused(answer), (code, reason.to_owned()));
}

const DENIED: Code = Code::PermissionDenied;
const FAILED: Code = Code::FailedPrecondition;
const INVALID: Code = Code::InvalidArgument;

fn list(value: &[&str]) -> Vec<String> {
    value.iter().map(|text| text.to_string()).collect()
}

fn user_id(id: &str) -> String {
    id.to_owned()
}

fn new_user(login: &str, roles: &[&str]) -> CreateUserRequest {
    CreateUserRequest {
        login: login.into(),
        display_name: "New Person".into(),
        email: format!("{login}@example.org"),
        role_codes: list(roles),
    }
}

fn set_roles(id: &str, roles: &[&str]) -> SetUserRolesRequest {
    SetUserRolesRequest {
        user_id: id.into(),
        role_codes: list(roles),
    }
}

fn invite(email: &str, login: &str, roles: &[&str]) -> CreateInvitationRequest {
    CreateInvitationRequest {
        email: email.into(),
        login: login.into(),
        role_codes: list(roles),
    }
}

fn matrix(role: &str, add: &[&str], remove: &[&str]) -> UpdateRolePermissionsRequest {
    UpdateRolePermissionsRequest {
        changes: vec![RolePermissionChange {
            role_code: role.into(),
            add_permission_codes: list(add),
            remove_permission_codes: list(remove),
        }],
    }
}

#[tokio::test]
async fn a_call_needs_the_token_of_an_open_session() {
    let Some((db, pool, app)) = start("who").await else {
        return;
    };
    common::add(&pool, "olga", &["owner"]).await.unwrap();
    let mut browser = Browser::new(&auth::router(app.clone()));
    browser.sign_in("olga", RIGHT).await.location();
    let token = browser.cookie("mrt3d_access").to_owned();
    let check = || CheckPermissionRequest {
        permission: "releases.publish".into(),
    };

    let other = common::app(&pool, &[]);
    let (who, session, ends) = accounts::for_token(&pool, "olga").await.unwrap();
    let foreign = other.keys.sign(&who, session, ends).unwrap();
    for authorization in [
        String::new(),
        "Bearer".into(),
        "Bearer x".into(),
        token.clone(),
        format!("Basic {token}"),
        format!("Bearer {foreign}"),
    ] {
        let answer = Caller::with(&app, &authorization)
            .access
            .check_permission(check())
            .await;
        is(answer, Code::Unauthenticated, "unauthenticated");
    }

    let mut olga = Caller::with(&app, &format!("Bearer {token}"));
    let answer = olga.access.check_permission(check()).await.unwrap();
    assert_eq!(answer.metadata().get("x-request-id").unwrap(), "grpc-test");
    assert!(answer.get_ref().allowed);
    assert_eq!(answer.get_ref().security_version, 1);
    // The claims of the token say nothing: the rights of now count.
    run(&pool, "INSERT INTO auth.users (login, display_name, credential_hash) VALUES ('omar', 'Omar', 'x')").await.unwrap();
    run(&pool, "INSERT INTO auth.user_roles (user_id, role_code) SELECT id, 'owner' FROM auth.users WHERE login = 'omar'").await.unwrap();
    run(&pool, "UPDATE auth.user_roles SET role_code = 'viewer' WHERE user_id = (SELECT id FROM auth.users WHERE login = 'olga')").await.unwrap();
    assert!(
        !olga
            .access
            .check_permission(check())
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    let unknown = CheckPermissionRequest {
        permission: "releases.burn".into(),
    };
    is(
        olga.access.check_permission(unknown).await,
        INVALID,
        "unknown_permission",
    );

    browser.post("/v1/session/sign-out", &[]).await.location();
    is(
        olga.access.check_permission(check()).await,
        Code::Unauthenticated,
        "session_ended",
    );
    let mut script = Caller::of(&app, "olga").await;
    script.access.check_permission(check()).await.unwrap();
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'olga'",
    )
    .await
    .unwrap();
    is(
        script.access.check_permission(check()).await,
        Code::Unauthenticated,
        "session_ended",
    );
    db.drop().await;
}

/// Calls by name, each with arguments that get past the permission.
async fn call(caller: &mut Caller, name: &str, target: &str) -> Result<(), Status> {
    let user_id = user_id(target);
    let invitation_id = target.to_owned();
    match name {
        "ListUsers" => caller
            .users
            .list_users(ListUsersRequest::default())
            .await
            .map(drop),
        "GetUser" => caller
            .users
            .get_user(GetUserRequest { user_id })
            .await
            .map(drop),
        "CreateUser" => caller
            .users
            .create_user(new_user("new", &["bare"]))
            .await
            .map(drop),
        "UpdateUser" => {
            let display_name = "Changed".into();
            let email = String::new();
            let request = UpdateUserRequest {
                user_id,
                display_name,
                email,
            };
            caller.users.update_user(request).await.map(drop)
        }
        "SetUserRoles" => caller
            .users
            .set_user_roles(set_roles(target, &["bare"]))
            .await
            .map(drop),
        "CreateSetupLink" => caller
            .users
            .create_setup_link(CreateSetupLinkRequest { user_id })
            .await
            .map(drop),
        "DisableUser" => caller
            .users
            .disable_user(DisableUserRequest { user_id })
            .await
            .map(drop),
        "EnableUser" => caller
            .users
            .enable_user(EnableUserRequest { user_id })
            .await
            .map(drop),
        "DeleteUser" => caller
            .users
            .delete_user(DeleteUserRequest { user_id })
            .await
            .map(drop),
        "ListUserSessions" => caller
            .users
            .list_user_sessions(ListUserSessionsRequest { user_id })
            .await
            .map(drop),
        "RevokeUserSessions" => {
            let session_id = String::new();
            let request = RevokeUserSessionsRequest {
                user_id,
                session_id,
            };
            caller.users.revoke_user_sessions(request).await.map(drop)
        }
        "ListPermissions" => caller
            .roles
            .list_permissions(ListPermissionsRequest {})
            .await
            .map(drop),
        "ListRoles" => caller
            .roles
            .list_roles(ListRolesRequest::default())
            .await
            .map(drop),
        "GetRole" => caller
            .roles
            .get_role(GetRoleRequest {
                role_code: "bare".into(),
            })
            .await
            .map(drop),
        "CreateRole" => {
            let request = CreateRoleRequest {
                code: "made".into(),
                name: "Made".into(),
                permission_codes: vec![],
            };
            caller.roles.create_role(request).await.map(drop)
        }
        "UpdateRole" => {
            let request = UpdateRoleRequest {
                role_code: "bare".into(),
                name: "Barely".into(),
            };
            caller.roles.update_role(request).await.map(drop)
        }
        "DeleteRole" => caller
            .roles
            .delete_role(DeleteRoleRequest {
                role_code: "made".into(),
            })
            .await
            .map(drop),
        "UpdateRolePermissions" => caller
            .roles
            .update_role_permissions(matrix("bare", &[], &[]))
            .await
            .map(drop),
        "ListInvitations" => caller
            .invitations
            .list_invitations(ListInvitationsRequest::default())
            .await
            .map(drop),
        "GetInvitation" => caller
            .invitations
            .get_invitation(GetInvitationRequest { invitation_id })
            .await
            .map(drop),
        "CreateInvitation" => caller
            .invitations
            .create_invitation(invite("i@example.org", "i", &["bare"]))
            .await
            .map(drop),
        "RevokeInvitation" => caller
            .invitations
            .revoke_invitation(RevokeInvitationRequest { invitation_id })
            .await
            .map(drop),
        "ListAuditEvents" => caller
            .audit
            .list_audit_events(ListAuditEventsRequest::default())
            .await
            .map(drop),
        "GetAuditEvent" => caller
            .audit
            .get_audit_event(GetAuditEventRequest { id: 1 })
            .await
            .map(drop),
        name => panic!("{name}"),
    }
}

#[tokio::test]
async fn each_call_needs_its_permission_and_no_other() {
    let Some((db, pool, app)) = start("permissions").await else {
        return;
    };
    run(
        &pool,
        "INSERT INTO auth.roles (code, name) VALUES ('bare', 'Bare')",
    )
    .await
    .unwrap();
    let target = account(&pool, "target", "bare").await;
    let every = texts(&pool, "SELECT code FROM auth.permissions").await;
    // The order matters: a later call uses what an earlier one left.
    let table: &[(&str, &[&str])] = &[
        ("ListUsers", &["users.view"]),
        ("GetUser", &["users.view"]),
        ("CreateUser", &["users.create", "users.assign_roles"]),
        ("UpdateUser", &["users.update"]),
        ("SetUserRoles", &["users.assign_roles"]),
        ("CreateSetupLink", &["users.update"]),
        ("DisableUser", &["users.update"]),
        ("EnableUser", &["users.update"]),
        ("ListUserSessions", &["users.view"]),
        ("RevokeUserSessions", &["users.update"]),
        ("DeleteUser", &["users.delete"]),
        ("ListPermissions", &["roles.view"]),
        ("GetRole", &["roles.view"]),
        ("CreateRole", &["roles.create"]),
        ("UpdateRole", &["roles.update"]),
        ("UpdateRolePermissions", &["roles.update"]),
        ("DeleteRole", &["roles.delete"]),
        ("ListInvitations", &["invitations.view"]),
        ("GetInvitation", &["invitations.view"]),
        ("CreateInvitation", &["invitations.invite"]),
        ("RevokeInvitation", &["invitations.revoke"]),
        ("ListAuditEvents", &["audit.view"]),
        ("GetAuditEvent", &["audit.view"]),
    ];
    let mut names = 0;
    for (name, needed) in table {
        for missing in *needed {
            names += 1;
            let login = format!("not{names}");
            let others: Vec<_> = every
                .iter()
                .map(String::as_str)
                .filter(|p| p != missing)
                .collect();
            person(&pool, &login, &others).await;
            let mut caller = Caller::of(&app, &login).await;
            let answer = call(&mut caller, name, &target).await;
            assert_eq!(
                refused(answer),
                (DENIED, "permission_denied".into()),
                "{name}"
            );
        }
        names += 1;
        let login = format!("only{names}");
        person(&pool, &login, needed).await;
        let mut caller = Caller::of(&app, &login).await;
        let answer = call(&mut caller, name, &target).await;
        match *name {
            // There is no such invitation, which only somebody with the permission hears.
            "GetInvitation" | "RevokeInvitation" => is(answer, Code::NotFound, "not_found"),
            name => answer.unwrap_or_else(|error| panic!("{name}: {error:?}")),
        }
    }
    // Three ways to choose a role in a form.
    for (login, permission, allowed) in [
        ("way1", "roles.view", true),
        ("way2", "users.assign_roles", true),
        ("way3", "invitations.invite", true),
        ("way4", "users.view", false),
    ] {
        person(&pool, login, &[permission]).await;
        let answer = call(&mut Caller::of(&app, login).await, "ListRoles", "").await;
        assert_eq!(answer.is_ok(), allowed, "{permission}");
    }
    // Every call but CheckPermission, which needs none.
    assert_eq!(table.len() + 2, 25);
    db.drop().await;
}

#[tokio::test]
async fn ones_own_account_needs_no_permission() {
    let Some((db, pool, app)) = start("own").await else {
        return;
    };
    let id = person(&pool, "plain", &[]).await;
    let other = person(&pool, "other", &[]).await;
    let mut plain = Caller::of(&app, "plain").await;
    Caller::of(&app, "plain").await;
    for name in ["GetUser", "ListUserSessions", "UpdateUser"] {
        call(&mut plain, name, &id).await.unwrap();
        is(
            call(&mut plain, name, &other).await,
            DENIED,
            "permission_denied",
        );
    }
    let user = plain
        .users
        .get_user(GetUserRequest {
            user_id: user_id(&id),
        })
        .await
        .unwrap();
    let user = user.into_inner().user.unwrap();
    assert_eq!((&*user.display_name, &*user.email), ("Changed", ""));
    // The address decides who gets a link, so it takes proof, on the account page.
    let request = UpdateUserRequest {
        user_id: user_id(&id),
        display_name: "Changed".into(),
        email: "plain@example.org".into(),
    };
    is(
        plain.users.update_user(request).await,
        FAILED,
        "self_forbidden",
    );

    let sessions = ListUserSessionsRequest {
        user_id: user_id(&id),
    };
    let sessions = plain
        .users
        .list_user_sessions(sessions)
        .await
        .unwrap()
        .into_inner()
        .sessions;
    assert_eq!(sessions.len(), 2);
    for session in &sessions {
        assert_eq!(session.current, session.id == plain.session);
        assert_eq!(session.method(), SignInMethod::CommandLine);
        let life = session.expires_at.unwrap().seconds - session.created_at.unwrap().seconds;
        assert_eq!(life, 600);
    }
    let one = |session: &str| RevokeUserSessionsRequest {
        user_id: user_id(&id),
        session_id: session.into(),
    };
    let foreign = texts(&pool, "SELECT gen_random_uuid()::text")
        .await
        .remove(0);
    for unknown in ["x", &foreign] {
        is(
            plain.users.revoke_user_sessions(one(unknown)).await,
            Code::NotFound,
            "not_found",
        );
    }
    let first = sessions.iter().find(|session| !session.current).unwrap();
    let revoked = plain
        .users
        .revoke_user_sessions(one(&first.id))
        .await
        .unwrap();
    assert_eq!(revoked.into_inner().revoked, 1);
    let revoked = plain
        .users
        .revoke_user_sessions(one(&first.id))
        .await
        .unwrap();
    assert_eq!(revoked.into_inner().revoked, 0);
    let revoked = plain.users.revoke_user_sessions(one("")).await.unwrap();
    assert_eq!(revoked.into_inner().revoked, 1);
    is(
        plain.users.revoke_user_sessions(one("")).await,
        Code::Unauthenticated,
        "session_ended",
    );
    db.drop().await;
}

#[tokio::test]
async fn nobody_gives_what_they_do_not_hold() {
    let Some((db, pool, app)) = start("give").await else {
        return;
    };
    let held = [
        "users.view",
        "users.create",
        "users.assign_roles",
        "roles.view",
        "roles.create",
        "roles.update",
        "invitations.invite",
        "sim.control",
    ];
    person(&pool, "lead", &held).await;
    let target = person(&pool, "target", &[]).await;
    let mut lead = Caller::of(&app, "lead").await;

    for role in ["owner", "editor"] {
        for answer in [
            lead.users
                .create_user(new_user("new", &["operator", role]))
                .await
                .map(drop),
            lead.users
                .set_user_roles(set_roles(&target, &[role]))
                .await
                .map(drop),
            lead.invitations
                .create_invitation(invite("a@example.org", "a", &[role]))
                .await
                .map(drop),
        ] {
            is(answer, DENIED, "permission_not_held");
        }
    }
    let role = |code: &str, permissions: &[&str]| CreateRoleRequest {
        code: code.into(),
        name: "Name".into(),
        permission_codes: list(permissions),
    };
    is(
        lead.roles
            .create_role(role("boss", &["releases.publish"]))
            .await,
        DENIED,
        "permission_not_held",
    );
    is(
        lead.roles
            .update_role_permissions(matrix("target", &["sim.control", "releases.publish"], &[]))
            .await,
        DENIED,
        "permission_not_held",
    );
    // What the role has already is not given.
    lead.roles
        .update_role_permissions(matrix("editor", &["content.view", "sim.control"], &[]))
        .await
        .unwrap();
    // Nor does anybody take away what they do not hold: from a role, or with the role.
    is(
        lead.roles
            .update_role_permissions(matrix("editor", &[], &["sim.control", "releases.view"]))
            .await,
        DENIED,
        "permission_not_held",
    );
    run(&pool, "INSERT INTO auth.role_permissions (role_code, permission_code) VALUES ('lead', 'roles.delete')")
        .await
        .unwrap();
    let remove = |code: &str| DeleteRoleRequest {
        role_code: code.into(),
    };
    is(
        lead.roles.delete_role(remove("editor")).await,
        DENIED,
        "permission_not_held",
    );
    let editor = "SELECT permission_code FROM auth.role_permissions
        WHERE role_code = 'editor' AND permission_code IN ('releases.view', 'sim.control') ORDER BY 1";
    assert_eq!(texts(&pool, editor).await, ["releases.view", "sim.control"]);
    // What the role does not have anyway, and what they hold themselves.
    lead.roles
        .update_role_permissions(matrix("editor", &[], &["releases.publish", "sim.control"]))
        .await
        .unwrap();
    assert_eq!(texts(&pool, editor).await, ["releases.view"]);

    for answer in [
        lead.users
            .create_user(new_user("new", &["operator", "boss"]))
            .await
            .map(drop),
        lead.users
            .set_user_roles(set_roles(&target, &["boss"]))
            .await
            .map(drop),
        lead.invitations
            .create_invitation(invite("a@example.org", "a", &["boss"]))
            .await
            .map(drop),
    ] {
        is(answer, INVALID, "unknown_role");
    }
    is(
        lead.roles
            .create_role(role("boss", &["releases.burn"]))
            .await,
        INVALID,
        "unknown_permission",
    );
    is(
        lead.roles
            .update_role_permissions(matrix("boss", &[], &[]))
            .await,
        INVALID,
        "unknown_role",
    );
    for (add, remove) in [(["sim.burn"], [""]), (["sim.control"], ["sim.burn"])] {
        let answer = lead
            .roles
            .update_role_permissions(matrix("target", &add, &remove))
            .await;
        is(answer, INVALID, "unknown_permission");
    }
    for answer in [
        lead.users.create_user(new_user("new", &[])).await.map(drop),
        lead.users
            .set_user_roles(set_roles(&target, &[]))
            .await
            .map(drop),
        lead.invitations
            .create_invitation(invite("a@example.org", "a", &[]))
            .await
            .map(drop),
    ] {
        is(answer, INVALID, "no_role");
    }

    lead.users
        .create_user(new_user("new", &["operator"]))
        .await
        .unwrap();
    lead.users
        .set_user_roles(set_roles(&target, &["operator", "target"]))
        .await
        .unwrap();
    lead.invitations
        .create_invitation(invite("a@example.org", "a", &["operator"]))
        .await
        .unwrap();
    lead.roles
        .create_role(role("helper", &["sim.control"]))
        .await
        .unwrap();
    lead.roles.delete_role(remove("helper")).await.unwrap();
    // Nothing of a refused change stayed.
    let roles =
        "SELECT role_code FROM auth.role_permissions WHERE permission_code = 'releases.publish'";
    assert_eq!(texts(&pool, roles).await, ["owner"]);
    db.drop().await;
}

#[tokio::test]
async fn nobody_manages_an_account_that_holds_more() {
    let Some((db, pool, app)) = start("more").await else {
        return;
    };
    let owner = account(&pool, "olga", "owner").await;
    run(
        &pool,
        "INSERT INTO auth.roles (code, name) VALUES ('bare', 'Bare')",
    )
    .await
    .unwrap();
    person(
        &pool,
        "lead",
        &[
            "users.view",
            "users.update",
            "users.delete",
            "users.assign_roles",
        ],
    )
    .await;
    let mut lead = Caller::of(&app, "lead").await;
    // A new address would be enough to get a link from the page for forgotten credentials.
    for name in [
        "UpdateUser",
        "SetUserRoles",
        "CreateSetupLink",
        "DisableUser",
        "EnableUser",
        "DeleteUser",
        "RevokeUserSessions",
    ] {
        is(
            call(&mut lead, name, &owner).await,
            DENIED,
            "target_holds_more",
        );
    }
    for name in ["GetUser", "ListUserSessions"] {
        call(&mut lead, name, &owner).await.unwrap();
    }
    for name in ["GetUser", "DisableUser"] {
        for id in ["", "x", "00000000-0000-0000-0000-000000000000"] {
            is(call(&mut lead, name, id).await, Code::NotFound, "not_found");
        }
    }
    assert_eq!(
        texts(
            &pool,
            "SELECT security_version::text FROM auth.users WHERE login = 'olga'"
        )
        .await,
        ["1"]
    );
    db.drop().await;
}

#[tokio::test]
async fn nobody_locks_everybody_out() {
    let Some((db, pool, app)) = start("out").await else {
        return;
    };
    let olga = account(&pool, "olga", "owner").await;
    let mut owner = Caller::of(&app, "olga").await;
    for name in ["DisableUser", "DeleteUser", "CreateSetupLink"] {
        is(
            call(&mut owner, name, &olga).await,
            FAILED,
            "self_forbidden",
        );
    }
    let own = |email: &str| UpdateUserRequest {
        user_id: user_id(&olga),
        display_name: "Olga O.".into(),
        email: email.into(),
    };
    is(
        owner.users.update_user(own("olga@example.org")).await,
        FAILED,
        "self_forbidden",
    );
    owner.users.update_user(own("")).await.unwrap();
    // The only owner, by herself and by somebody who holds everything without being one.
    is(
        owner
            .users
            .set_user_roles(set_roles(&olga, &["viewer"]))
            .await,
        FAILED,
        "last_owner",
    );
    let every = texts(&pool, "SELECT code FROM auth.permissions").await;
    let every: Vec<_> = every.iter().map(String::as_str).collect();
    person(&pool, "deputy", &every).await;
    let mut deputy = Caller::of(&app, "deputy").await;
    for name in ["DisableUser", "DeleteUser"] {
        is(call(&mut deputy, name, &olga).await, FAILED, "last_owner");
    }

    for answer in [
        owner
            .roles
            .update_role_permissions(matrix("owner", &[], &["audit.view"]))
            .await
            .map(drop),
        owner
            .roles
            .delete_role(DeleteRoleRequest {
                role_code: "owner".into(),
            })
            .await
            .map(drop),
        owner
            .roles
            .update_role(UpdateRoleRequest {
                role_code: "owner".into(),
                name: "Boss".into(),
            })
            .await
            .map(drop),
    ] {
        is(answer, FAILED, "role_locked");
    }
    assert_eq!(
        texts(&pool, "SELECT status FROM auth.users WHERE login = 'olga'").await,
        ["active"]
    );
    db.drop().await;
}

/// The access token names the roles and has to fit in a cookie.
#[tokio::test]
async fn nobody_gets_more_than_32_roles() {
    let Some((db, pool, app)) = start("many_roles").await else {
        return;
    };
    account(&pool, "olga", "owner").await;
    let target = account(&pool, "target", "viewer").await;
    run(
        &pool,
        "INSERT INTO auth.roles (code, name) SELECT 'r' || i, 'R' FROM generate_series(10, 42) i",
    )
    .await
    .unwrap();
    let codes: Vec<_> = (10..=42).map(|i| format!("r{i}")).collect();
    let many: Vec<_> = codes.iter().map(String::as_str).collect();
    let mut olga = Caller::of(&app, "olga").await;
    for answer in [
        olga.users
            .create_user(new_user("new", &many))
            .await
            .map(drop),
        olga.users
            .set_user_roles(set_roles(&target, &many))
            .await
            .map(drop),
        olga.invitations
            .create_invitation(invite("a@example.org", "a", &many))
            .await
            .map(drop),
    ] {
        is(answer, INVALID, "too_many_roles");
    }
    let command_line = common::add(&pool, "script", &many).await.unwrap_err();
    assert!(command_line.contains("at most 32 roles"), "{command_line}");

    // One named twice counts once.
    let mut most = many[..32].to_vec();
    most.push(many[0]);
    olga.users
        .create_user(new_user("new", &most))
        .await
        .unwrap();
    olga.users
        .set_user_roles(set_roles(&target, &most))
        .await
        .unwrap();
    let made = olga
        .invitations
        .create_invitation(invite("a@example.org", "a", &most))
        .await
        .unwrap()
        .into_inner();
    let page = made.accept_url.strip_prefix(common::ORIGIN).unwrap();
    let mut browser = Browser::new(&auth::router(app));
    assert_eq!(browser.get(page).await.status, 200);
    // An invitation from before the limit: nobody could make it now, so it does not work any more.
    run(
        &pool,
        "INSERT INTO auth.invitation_roles SELECT id, 'r42' FROM auth.invitations",
    )
    .await
    .unwrap();
    assert_eq!(browser.get(page).await.status, 410);
    let fields = [("display_name", "A"), ("password", RIGHT), ("again", RIGHT)];
    assert_eq!(browser.post(page, &fields).await.status, 410);
    assert!(
        texts(&pool, "SELECT login FROM auth.users WHERE login = 'a'")
            .await
            .is_empty()
    );
    db.drop().await;
}

/// Two owners who take away each other, or themselves, at the same moment.
#[tokio::test]
async fn one_of_two_owners_stays() {
    let Some((db, pool, app)) = start("two").await else {
        return;
    };
    for round in 0..8 {
        let (a, b) = (format!("a{round}"), format!("b{round}"));
        let (id_a, id_b) = (
            account(&pool, &a, "owner").await,
            account(&pool, &b, "owner").await,
        );
        let (mut one, mut two) = (Caller::of(&app, &a).await, Caller::of(&app, &b).await);
        let (first, second) = if round % 2 == 0 {
            tokio::join!(
                call(&mut one, "DisableUser", &id_b),
                call(&mut two, "DisableUser", &id_a)
            )
        } else {
            let alone = |answer: Result<_, Status>| {
                answer.map(|_: tonic::Response<SetUserRolesResponse>| ())
            };
            let (first, second) = tokio::join!(
                one.users.set_user_roles(set_roles(&id_a, &["viewer"])),
                two.users.set_user_roles(set_roles(&id_b, &["viewer"]))
            );
            (alone(first), alone(second))
        };
        let refusals: Vec<_> = [first, second]
            .into_iter()
            .filter_map(Result::err)
            .collect();
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        let refusal = refused::<()>(Err(refusals.into_iter().next().unwrap())).1;
        assert_eq!(
            refusal,
            if round % 2 == 0 {
                "session_ended"
            } else {
                "last_owner"
            }
        );
        let owners =
            "SELECT count(*)::text FROM auth.user_roles r JOIN auth.users u ON u.id = r.user_id
            WHERE r.role_code = 'owner' AND u.status = 'active'";
        assert_eq!(texts(&pool, owners).await, ["1"]);
        // The next round begins without an owner.
        run(
            &pool,
            "ALTER TABLE auth.users DISABLE TRIGGER users_keep_an_owner",
        )
        .await
        .unwrap();
        run(&pool, "UPDATE auth.users SET status = 'disabled'")
            .await
            .unwrap();
        run(
            &pool,
            "ALTER TABLE auth.users ENABLE TRIGGER users_keep_an_owner",
        )
        .await
        .unwrap();
    }
    db.drop().await;
}

#[tokio::test]
async fn an_account_from_its_creation_to_its_end() {
    let Some((db, pool, app)) = start("life").await else {
        return;
    };
    account(&pool, "olga", "owner").await;
    let mut olga = Caller::of(&app, "olga").await;
    let mut request = new_user("new.person", &["viewer", "operator", "viewer"]);
    request.login = " New.Person ".into();
    request.email = "New@Example.org".into();
    let made = olga.users.create_user(request).await.unwrap().into_inner();
    let (user, link) = (made.user.unwrap(), made.setup_link.unwrap());
    assert_eq!(
        (&*user.login, &*user.email),
        ("new.person", "new@example.org")
    );
    assert_eq!(user.role_codes, ["operator", "viewer"]);
    assert_eq!(user.permission_codes.len(), 5);
    assert!(user.permission_codes.is_sorted());
    assert!(!user.credentials_set && !user.google_linked && user.last_sign_in_at.is_none());
    assert_eq!(
        (user.status(), user.security_version),
        (UserStatus::Active, 1)
    );
    let code = link
        .url
        .strip_prefix("http://localhost:8083/setup/")
        .unwrap();
    assert_eq!((code.len(), link.email_sent), (64, false));
    let life = link.expires_at.unwrap().seconds - user.created_at.unwrap().seconds;
    assert_eq!(life, 72 * 3600);
    let stored =
        "SELECT (code_hash = sha256(convert_to($$?$$, 'UTF8')))::text FROM auth.setup_links";
    assert_eq!(texts(&pool, &stored.replace('?', code)).await, ["true"]);

    for (login, email, name, code, reason) in [
        ("new.person", "", "N", Code::AlreadyExists, "login_taken"),
        (
            "n",
            "new@example.org",
            "N",
            Code::AlreadyExists,
            "email_taken",
        ),
        ("a b", "", "N", INVALID, "invalid_login"),
        ("n", "nobody", "N", INVALID, "invalid_email"),
        ("n", "", "", INVALID, "invalid_display_name"),
    ] {
        let request = CreateUserRequest {
            login: login.into(),
            display_name: name.into(),
            email: email.into(),
            role_codes: list(&["viewer"]),
        };
        is(olga.users.create_user(request).await, code, reason);
    }

    // A second link ends the first.
    let id = user.id;
    call(&mut olga, "CreateSetupLink", &id).await.unwrap();
    let links = "SELECT (revoked_at IS NOT NULL)::text FROM auth.setup_links ORDER BY id";
    assert_eq!(texts(&pool, links).await, ["true", "false"]);

    let mut person = Caller::of(&app, "new.person").await;
    let disabled = olga
        .users
        .disable_user(DisableUserRequest {
            user_id: user_id(&id),
        })
        .await
        .unwrap();
    let disabled = disabled.into_inner().user.unwrap();
    assert_eq!(
        (disabled.status(), disabled.security_version),
        (UserStatus::Disabled, 2)
    );
    is(
        call(&mut person, "GetUser", &id).await,
        Code::Unauthenticated,
        "session_ended",
    );
    is(
        call(&mut olga, "CreateSetupLink", &id).await,
        FAILED,
        "not_active",
    );
    // A second time changes nothing.
    let again = olga
        .users
        .disable_user(DisableUserRequest {
            user_id: user_id(&id),
        })
        .await
        .unwrap();
    assert_eq!(again.into_inner().user.unwrap().security_version, 2);
    let enabled = olga
        .users
        .enable_user(EnableUserRequest {
            user_id: user_id(&id),
        })
        .await
        .unwrap();
    let enabled = enabled.into_inner().user.unwrap();
    assert_eq!(
        (enabled.status(), enabled.security_version),
        (UserStatus::Active, 3)
    );

    let roles = olga
        .users
        .set_user_roles(set_roles(&id, &["viewer", "editor"]))
        .await
        .unwrap();
    let roles = roles.into_inner().user.unwrap();
    assert_eq!(
        (roles.role_codes, roles.security_version),
        (list(&["editor", "viewer"]), 4)
    );
    let same = olga
        .users
        .set_user_roles(set_roles(&id, &["editor", "viewer"]))
        .await
        .unwrap();
    assert_eq!(same.into_inner().user.unwrap().security_version, 4);
    let update = |name: &str, email: &str| UpdateUserRequest {
        user_id: user_id(&id),
        display_name: name.into(),
        email: email.into(),
    };
    is(
        olga.users.update_user(update("", "")).await,
        INVALID,
        "invalid_display_name",
    );
    is(
        olga.users.update_user(update("N", "x")).await,
        INVALID,
        "invalid_email",
    );
    let updated = olga
        .users
        .update_user(update("Nina", "nina@example.org"))
        .await
        .unwrap();
    assert_eq!(updated.into_inner().user.unwrap().email, "nina@example.org");

    Caller::of(&app, "new.person").await;
    let gone = olga
        .users
        .delete_user(DeleteUserRequest {
            user_id: user_id(&id),
        })
        .await
        .unwrap();
    let gone = gone.into_inner().user.unwrap();
    assert_eq!(
        (gone.status(), gone.security_version),
        (UserStatus::Deleted, 5)
    );
    assert_eq!(
        (&*gone.login, &*gone.display_name, &*gone.email),
        ("new.person", "new.person", "")
    );
    assert!(gone.role_codes.is_empty() && gone.permission_codes.is_empty());
    assert_eq!(texts(&pool, links).await, ["true", "true"]);
    let sessions =
        "SELECT DISTINCT revoke_reason FROM auth.sessions WHERE revoked_at IS NOT NULL ORDER BY 1";
    assert_eq!(texts(&pool, sessions).await, ["deleted", "disabled"]);
    for name in [
        "UpdateUser",
        "SetUserRoles",
        "CreateSetupLink",
        "DisableUser",
        "EnableUser",
    ] {
        if name == "SetUserRoles" {
            is(
                olga.users.set_user_roles(set_roles(&id, &["viewer"])).await,
                FAILED,
                "not_active",
            );
        } else {
            is(call(&mut olga, name, &id).await, FAILED, "not_active");
        }
    }
    // Nobody else ever gets the login.
    is(
        olga.users
            .create_user(new_user("new.person", &["viewer"]))
            .await,
        Code::AlreadyExists,
        "login_taken",
    );

    let audit = olga.audit.list_audit_events(ListAuditEventsRequest {
        ascending: true,
        actor_login: "olga".into(),
        ..Default::default()
    });
    let rows = audit.await.unwrap().into_inner().events;
    let lines: Vec<_> = rows
        .iter()
        .map(|row| format!("{} {}", row.action, row.detail_json))
        .collect();
    assert_eq!(
        lines,
        [
            r#"user.created {"roles":["viewer","operator","viewer"]}"#,
            r#"setup_link.created {"hours":72}"#,
            r#"setup_link.created {"hours":72}"#,
            "user.disabled {}",
            "user.enabled {}",
            r#"user.roles_changed {"added":["editor"],"removed":["operator"]}"#,
            r#"user.updated {"changed":["display_name","email"]}"#,
            "user.deleted {}",
        ]
    );
    for row in &rows {
        assert_eq!(
            (&*row.target_type, &*row.target_id, &*row.target_label),
            ("user", &*id, "new.person")
        );
        assert_eq!(row.request_id, "grpc-test");
    }
    db.drop().await;
}

#[tokio::test]
async fn the_matrix_changes_in_one_go_and_reaches_every_holder() {
    let Some((db, pool, app)) = start("matrix").await else {
        return;
    };
    account(&pool, "olga", "owner").await;
    for (login, role) in [("eva", "editor"), ("vera", "viewer"), ("otto", "operator")] {
        account(&pool, login, role).await;
    }
    run(&pool, "INSERT INTO auth.user_roles (user_id, role_code) SELECT id, 'viewer' FROM auth.users WHERE login = 'eva'").await.unwrap();
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'vera'",
    )
    .await
    .unwrap();
    let mut olga = Caller::of(&app, "olga").await;
    let versions = "SELECT login || ' ' || security_version FROM auth.users ORDER BY login";
    let change =
        |role: &str, add: &[&str], remove: &[&str]| matrix(role, add, remove).changes.remove(0);

    let request = UpdateRolePermissionsRequest {
        changes: vec![
            change(
                "viewer",
                &["audit.view", "content.view"],
                &["revisions.view", "users.view"],
            ),
            change("editor", &["releases.publish"], &[]),
        ],
    };
    let answer = olga
        .roles
        .update_role_permissions(request)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.users_affected, 2);
    let codes: Vec<_> = answer.roles.iter().map(|role| &*role.code).collect();
    assert_eq!(codes, ["viewer", "editor"]);
    assert_eq!(
        answer.roles[0].permission_codes,
        [
            "audit.view",
            "content.view",
            "releases.view",
            "station_facts.view"
        ]
    );
    assert_eq!(
        texts(&pool, versions).await,
        ["eva 2", "olga 1", "otto 1", "vera 2"]
    );
    let rows = "SELECT target_id || ' ' || detail::text FROM auth.audit_log WHERE action = 'role.permissions_changed' ORDER BY id";
    assert_eq!(
        texts(&pool, rows).await,
        [
            r#"viewer {"added": ["audit.view"], "removed": ["revisions.view"]}"#,
            r#"editor {"added": ["releases.publish"], "removed": []}"#,
        ]
    );
    // Nothing to change, nobody affected.
    let answer = olga
        .roles
        .update_role_permissions(matrix("viewer", &["audit.view"], &["sim.control"]))
        .await;
    assert_eq!(answer.unwrap().into_inner().users_affected, 0);
    // One refused line takes the others with it.
    let request = UpdateRolePermissionsRequest {
        changes: vec![
            change("operator", &["audit.view"], &[]),
            change("owner", &[], &[]),
        ],
    };
    is(
        olga.roles.update_role_permissions(request).await,
        FAILED,
        "role_locked",
    );
    is(
        olga.roles
            .update_role_permissions(UpdateRolePermissionsRequest::default())
            .await,
        INVALID,
        "invalid_query",
    );
    assert_eq!(
        texts(&pool, versions).await,
        ["eva 2", "olga 1", "otto 1", "vera 2"]
    );
    db.drop().await;
}

#[tokio::test]
async fn roles_are_made_renamed_and_removed() {
    let Some((db, pool, app)) = start("roles").await else {
        return;
    };
    account(&pool, "olga", "owner").await;
    let mut olga = Caller::of(&app, "olga").await;
    let role = |code: &str, name: &str| CreateRoleRequest {
        code: code.into(),
        name: name.into(),
        permission_codes: list(&["sim.control", "audit.view", "sim.control"]),
    };
    let made = olga
        .roles
        .create_role(role("night_shift2", " Night shift "))
        .await
        .unwrap();
    let made = made.into_inner().role.unwrap();
    assert_eq!(
        (&*made.name, made.locked, made.member_count),
        ("Night shift", false, 0)
    );
    assert_eq!(made.permission_codes, ["audit.view", "sim.control"]);
    for (code, name, status, reason) in [
        ("viewer", "N", Code::AlreadyExists, "code_taken"),
        ("x", "N", INVALID, "invalid_code"),
        ("2x", "N", INVALID, "invalid_code"),
        ("Night", "N", INVALID, "invalid_code"),
        ("new", "N", INVALID, "reserved_code"),
        ("matrix", "N", INVALID, "reserved_code"),
        (&*"x".repeat(33), "N", INVALID, "invalid_code"),
        ("night", " ", INVALID, "invalid_name"),
        ("night", &"x".repeat(61), INVALID, "invalid_name"),
    ] {
        is(
            olga.roles.create_role(role(code, name)).await,
            status,
            reason,
        );
    }
    let rename = |code: &str, name: &str| UpdateRoleRequest {
        role_code: code.into(),
        name: name.into(),
    };
    let renamed = olga
        .roles
        .update_role(rename("night_shift2", "Nights"))
        .await
        .unwrap();
    assert_eq!(renamed.into_inner().role.unwrap().name, "Nights");
    is(
        olga.roles.update_role(rename("night_shift2", "")).await,
        INVALID,
        "invalid_name",
    );
    is(
        olga.roles.update_role(rename("nope", "N")).await,
        Code::NotFound,
        "not_found",
    );

    let remove = |code: &str| DeleteRoleRequest {
        role_code: code.into(),
    };
    account(&pool, "nina", "night_shift2").await;
    is(
        olga.roles.delete_role(remove("night_shift2")).await,
        FAILED,
        "role_in_use",
    );
    run(
        &pool,
        "DELETE FROM auth.user_roles WHERE role_code = 'night_shift2'",
    )
    .await
    .unwrap();
    olga.invitations
        .create_invitation(invite("a@example.org", "a", &["night_shift2"]))
        .await
        .unwrap();
    is(
        olga.roles.delete_role(remove("night_shift2")).await,
        FAILED,
        "role_in_use",
    );
    run(&pool, "UPDATE auth.invitations SET created_at = now() - interval '4 days', expires_at = now() - interval '1 day'").await.unwrap();
    olga.roles
        .delete_role(remove("night_shift2"))
        .await
        .unwrap();
    for answer in [
        olga.roles
            .delete_role(remove("night_shift2"))
            .await
            .map(drop),
        olga.roles
            .get_role(GetRoleRequest {
                role_code: "night_shift2".into(),
            })
            .await
            .map(drop),
    ] {
        is(answer, Code::NotFound, "not_found");
    }
    let rows = "SELECT action || ' ' || detail::text FROM auth.audit_log WHERE target_type = 'role' ORDER BY id";
    assert_eq!(
        texts(&pool, rows).await,
        [
            r#"role.created {"permissions": ["audit.view", "sim.control"]}"#,
            r#"role.renamed {"to": "Nights", "from": "Night shift"}"#,
            "role.deleted {}",
        ]
    );
    db.drop().await;
}

#[tokio::test]
async fn invitations_have_one_open_one_per_address_and_login() {
    let Some((db, pool, app)) = start("invite").await else {
        return;
    };
    account(&pool, "olga", "owner").await;
    run(&pool, "UPDATE auth.users SET email = 'olga@example.org'")
        .await
        .unwrap();
    let mut olga = Caller::of(&app, "olga").await;
    for (email, login, code, reason) in [
        ("", "a", INVALID, "invalid_email"),
        ("a@example.org", "", INVALID, "invalid_login"),
        ("a@example.org", "olga", Code::AlreadyExists, "login_taken"),
        ("Olga@example.org", "a", Code::AlreadyExists, "email_taken"),
    ] {
        is(
            olga.invitations
                .create_invitation(invite(email, login, &["viewer"]))
                .await,
            code,
            reason,
        );
    }
    let mut made = Vec::new();
    for (email, login) in [
        ("A@example.org", "a"),
        ("b@example.org", "a"),
        ("b@example.org", "b"),
        ("c@example.org", "c"),
    ] {
        let answer = olga
            .invitations
            .create_invitation(invite(email, login, &["viewer", "editor"]))
            .await;
        let answer = answer.unwrap().into_inner();
        assert!(
            answer
                .accept_url
                .starts_with("http://localhost:8083/invitations/")
                && !answer.email_sent
        );
        made.push(answer.invitation.unwrap());
    }
    assert_eq!(
        (&*made[0].email, &*made[0].invited_by_login),
        ("a@example.org", "olga")
    );
    assert_eq!(made[0].role_codes, ["editor", "viewer"]);
    assert_eq!(
        made[0].expires_at.unwrap().seconds - made[0].created_at.unwrap().seconds,
        72 * 3600
    );

    run(&pool, "UPDATE auth.invitations SET created_at = now() - interval '4 days', expires_at = now() - interval '1 day' WHERE login = 'c'").await.unwrap();
    // An expired one stays expired when the next one replaces it.
    olga.invitations
        .create_invitation(invite("c@example.org", "c", &["viewer"]))
        .await
        .unwrap();
    let by_email = |status: InvitationStatus, query: &str| ListInvitationsRequest {
        sort: InvitationSort::Email.into(),
        status: status.into(),
        query: query.into(),
        ..Default::default()
    };
    let mut found = async |status, query: &str| -> Vec<String> {
        let answer = olga
            .invitations
            .list_invitations(by_email(status, query))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            answer.page.unwrap().total as usize,
            answer.invitations.len()
        );
        answer
            .invitations
            .iter()
            .map(|i| format!("{} {} {:?}", i.email, i.login, i.status()))
            .collect()
    };
    assert_eq!(
        found(InvitationStatus::Pending, "").await,
        ["b@example.org b Pending", "c@example.org c Pending"]
    );
    assert_eq!(
        found(InvitationStatus::Revoked, "").await,
        ["a@example.org a Revoked", "b@example.org a Revoked"]
    );
    assert_eq!(
        found(InvitationStatus::Expired, "").await,
        ["c@example.org c Expired"]
    );
    assert_eq!(
        found(InvitationStatus::Unspecified, "C@EXAMPLE")
            .await
            .len(),
        2
    );
    assert_eq!(found(InvitationStatus::Accepted, "").await.len(), 0);

    let by_id = |id: &str| RevokeInvitationRequest {
        invitation_id: id.into(),
    };
    for _ in 0..2 {
        let answer = olga
            .invitations
            .revoke_invitation(by_id(&made[2].id))
            .await
            .unwrap();
        assert_eq!(
            answer.into_inner().invitation.unwrap().status(),
            InvitationStatus::Revoked
        );
    }
    is(
        olga.invitations.revoke_invitation(by_id(&made[3].id)).await,
        FAILED,
        "not_active",
    );
    is(
        olga.invitations.revoke_invitation(by_id("x")).await,
        Code::NotFound,
        "not_found",
    );
    let rows = "SELECT action || ' ' || detail::text FROM auth.audit_log WHERE target_type = 'invitation' ORDER BY id";
    let rows = texts(&pool, rows).await;
    assert_eq!(
        rows.iter()
            .filter(|row| row.starts_with("invitation.created"))
            .count(),
        5
    );
    assert_eq!(
        rows.iter()
            .filter(|row| **row == r#"invitation.revoked {"replaced": true}"#)
            .count(),
        2
    );
    assert_eq!(rows.last().unwrap(), "invitation.revoked {}");
    assert!(!rows.concat().contains("example"));
    db.drop().await;
}

#[tokio::test]
async fn lists_have_pages_orders_and_filters() {
    let Some((db, pool, app)) = start("lists").await else {
        return;
    };
    account(&pool, "olga", "owner").await;
    for i in 0..30 {
        account(
            &pool,
            &format!("p{i:02}"),
            if i % 2 == 0 { "viewer" } else { "editor" },
        )
        .await;
    }
    run(&pool, "UPDATE auth.users SET display_name = 'Zoë 100%', email = 'zoe@example.org' WHERE login = 'p00'").await.unwrap();
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'p01'",
    )
    .await
    .unwrap();
    run(
        &pool,
        "UPDATE auth.users SET status = 'deleted', credential_hash = NULL WHERE login = 'p02'",
    )
    .await
    .unwrap();
    run(
        &pool,
        "UPDATE auth.users SET last_sign_in_at = now() WHERE login = 'p03'",
    )
    .await
    .unwrap();
    let mut olga = Caller::of(&app, "olga").await;
    let paged = |page, page_size| ListUsersRequest {
        page: Some(PageRequest { page, page_size }),
        ..Default::default()
    };
    let mut users = async |request: ListUsersRequest| {
        let answer = olga
            .users
            .list_users(request)
            .await
            .map_err(|status| refused::<()>(Err(status)).1)?
            .into_inner();
        let page = answer.page.unwrap();
        let logins: Vec<_> = answer.users.into_iter().map(|user| user.login).collect();
        Ok::<_, String>((logins, (page.page, page.page_size, page.total)))
    };
    let (logins, page) = users(ListUsersRequest::default()).await.unwrap();
    assert_eq!((logins.len(), &*logins[0], page), (25, "olga", (1, 25, 30)));
    let (logins, page) = users(paged(2, 0)).await.unwrap();
    assert_eq!((logins.len(), &*logins[4], page), (5, "p29", (2, 25, 30)));
    let (logins, page) = users(paged(i32::MAX, 100)).await.unwrap();
    assert_eq!((logins.len(), page), (0, (i32::MAX, 100, 30)));
    for (page, size) in [(-1, 0), (1, -1), (1, 101)] {
        assert_eq!(users(paged(page, size)).await.unwrap_err(), "invalid_page");
    }
    let mut first = async |sort: UserSort, descending| {
        let sorted = ListUsersRequest {
            sort: sort.into(),
            descending,
            ..Default::default()
        };
        users(sorted).await.unwrap().0.remove(0)
    };
    assert_eq!(first(UserSort::Login, true).await, "p29");
    assert_eq!(first(UserSort::DisplayName, true).await, "p00");
    assert_eq!(first(UserSort::Status, true).await, "p01");
    assert_eq!(first(UserSort::CreatedAt, false).await, "olga");
    for descending in [false, true] {
        assert_eq!(first(UserSort::LastSignInAt, descending).await, "p03");
    }
    let mut total = async |query: &str, status: i32, role: &str, sort| {
        let filtered = ListUsersRequest {
            query: query.into(),
            status,
            role_code: role.into(),
            sort,
            ..Default::default()
        };
        users(filtered).await.map(|(_, (_, _, total))| total)
    };
    // The text of a pattern has no meaning of its own.
    for (query, status, role, count) in [
        ("ZOË", 0, "", 1),
        ("100%", 0, "", 1),
        ("%", 0, "", 1),
        ("ZOE@", 0, "", 1),
        ("p0", 0, "", 9),
        ("_", 0, "", 0),
        ("", UserStatus::Deleted as i32, "", 1),
        ("", UserStatus::Disabled as i32, "", 1),
        ("", 0, "viewer", 14),
        ("p1", UserStatus::Active as i32, "editor", 5),
    ] {
        assert_eq!(
            total(query, status, role, 0).await,
            Ok(count),
            "{query} {status} {role}"
        );
    }
    assert_eq!(
        total(&"x".repeat(65), 0, "", 0).await.unwrap_err(),
        "invalid_query"
    );
    assert_eq!(total("", 9, "", 0).await.unwrap_err(), "invalid_query");
    assert_eq!(total("", 0, "", 9).await.unwrap_err(), "invalid_query");
    assert_eq!(total("", 0, "boss", 0).await.unwrap_err(), "unknown_role");

    let answer = olga
        .roles
        .list_roles(ListRolesRequest::default())
        .await
        .unwrap()
        .into_inner();
    let codes: Vec<_> = answer
        .roles
        .iter()
        .map(|role| (&*role.code, role.member_count))
        .collect();
    assert_eq!(
        codes,
        [
            ("owner", 1),
            ("editor", 14),
            ("operator", 0),
            ("viewer", 14)
        ]
    );
    for (sort, query, first) in [
        (RoleSort::MemberCount, "", "operator"),
        (RoleSort::Name, "", "editor"),
        (RoleSort::Code, "OPER", "operator"),
    ] {
        let request = ListRolesRequest {
            sort: sort.into(),
            query: query.into(),
            ..Default::default()
        };
        let answer = olga.roles.list_roles(request).await.unwrap().into_inner();
        assert_eq!(answer.roles[0].code, first);
    }
    let answer = olga
        .roles
        .list_permissions(ListPermissionsRequest {})
        .await
        .unwrap();
    let codes: Vec<_> = answer
        .into_inner()
        .permissions
        .into_iter()
        .map(|p| {
            assert_eq!(p.code, format!("{}.{}", p.module, p.action));
            p.code
        })
        .collect();
    assert_eq!(
        codes,
        texts(&pool, "SELECT code FROM auth.permissions ORDER BY position").await
    );

    let mut audit =
        async |request: ListAuditEventsRequest| olga.audit.list_audit_events(request).await;
    audit(ListAuditEventsRequest::default()).await.unwrap();
    let now = prost_types::Timestamp::from(std::time::SystemTime::now());
    let later = prost_types::Timestamp {
        seconds: now.seconds + 60,
        ..now
    };
    for (prefix, actor, since, until, count) in [
        ("token.", "", None, None, 1),
        ("token.minted", "", None, Some(later), 1),
        ("token.", "olga", None, None, 0),
        ("user.", "", None, None, 0),
        ("", "", Some(later), None, 0),
        (
            "",
            "",
            None,
            Some(prost_types::Timestamp {
                seconds: now.seconds - 60,
                ..now
            }),
            0,
        ),
    ] {
        let request = ListAuditEventsRequest {
            action_prefix: prefix.into(),
            actor_login: actor.into(),
            since,
            until,
            ..Default::default()
        };
        let answer = audit(request).await.unwrap().into_inner();
        assert_eq!(answer.page.unwrap().total, count, "{prefix} {actor}");
    }
    let never = prost_types::Timestamp {
        seconds: i64::MAX,
        nanos: 0,
    };
    let request = ListAuditEventsRequest {
        since: Some(never),
        ..Default::default()
    };
    is(audit(request).await, INVALID, "invalid_query");
    is(
        olga.audit
            .get_audit_event(GetAuditEventRequest { id: 999 })
            .await,
        Code::NotFound,
        "not_found",
    );
    db.drop().await;
}

#[tokio::test]
async fn nothing_hangs_without_the_database() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dsn = format!("postgres://auth@{}/auth", silent.local_addr().unwrap());
    for pool in [unreachable_pool(), PgPool::connect_lazy(&dsn).unwrap()] {
        let app = app_with_patience(&pool, &[], 1);
        let person = accounts::Person {
            id: Default::default(),
            login: "olga".into(),
            display_name: "Olga".into(),
            security_version: 1,
            roles: vec![],
            permissions: vec![],
            avatar: None,
        };
        let ends = time::OffsetDateTime::now_utc() + Duration::from_secs(60);
        let token = app.keys.sign(&person, person.id, ends).unwrap();
        let mut caller = Caller::with(&app, &format!("Bearer {token}"));
        let start = Instant::now();
        let error = call(&mut caller, "ListUsers", "").await.unwrap_err();
        assert_eq!(error.code(), Code::Unavailable, "{error:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
