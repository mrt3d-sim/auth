//! The gRPC interface for the admin of `cms` (contract: `proto/`). A call finds out who is acting, hands over to the
//! function of `accounts` or `audit` that has the rules, and translates the answer.

use prost_types::Timestamp;
use sqlx::{Postgres, pool::PoolConnection};
use time::OffsetDateTime;
use tonic::{Code, Request, Response, Status};
use uuid::Uuid;

use crate::{
    App,
    access::{Actor, Change, Reason, Refusal},
    accounts::{
        Slice,
        links::{self, Link},
        roles::{self, Difference},
        users::{self, NewUser},
    },
    audit,
    mail::{IN_A_CALL, Letter},
    proto::{
        access_service_server::AccessService, audit_service_server::AuditService,
        invitation_service_server::InvitationService, role_service_server::RoleService,
        user_service_server::UserService, *,
    },
    server::MAILS,
    session,
};

type Answer<T> = Result<Response<T>, Status>;

impl Reason {
    fn status(self) -> (Code, &'static str) {
        match self {
            Self::Unauthenticated => (Code::Unauthenticated, "unauthenticated"),
            Self::SessionEnded => (Code::Unauthenticated, "session_ended"),
            Self::PermissionDenied => (Code::PermissionDenied, "permission_denied"),
            Self::PermissionNotHeld => (Code::PermissionDenied, "permission_not_held"),
            Self::TargetHoldsMore => (Code::PermissionDenied, "target_holds_more"),
            Self::NotFound => (Code::NotFound, "not_found"),
            Self::LoginTaken => (Code::AlreadyExists, "login_taken"),
            Self::EmailTaken => (Code::AlreadyExists, "email_taken"),
            Self::CodeTaken => (Code::AlreadyExists, "code_taken"),
            Self::LastOwner => (Code::FailedPrecondition, "last_owner"),
            Self::SelfForbidden => (Code::FailedPrecondition, "self_forbidden"),
            Self::RoleLocked => (Code::FailedPrecondition, "role_locked"),
            Self::RoleInUse => (Code::FailedPrecondition, "role_in_use"),
            Self::NotActive => (Code::FailedPrecondition, "not_active"),
            Self::InvalidLogin => (Code::InvalidArgument, "invalid_login"),
            Self::InvalidEmail => (Code::InvalidArgument, "invalid_email"),
            Self::InvalidDisplayName => (Code::InvalidArgument, "invalid_display_name"),
            Self::InvalidCode => (Code::InvalidArgument, "invalid_code"),
            Self::ReservedCode => (Code::InvalidArgument, "reserved_code"),
            Self::InvalidName => (Code::InvalidArgument, "invalid_name"),
            Self::InvalidPage => (Code::InvalidArgument, "invalid_page"),
            Self::InvalidQuery => (Code::InvalidArgument, "invalid_query"),
            Self::UnknownRole => (Code::InvalidArgument, "unknown_role"),
            Self::UnknownPermission => (Code::InvalidArgument, "unknown_permission"),
            Self::NoRole => (Code::InvalidArgument, "no_role"),
            Self::TooManyRoles => (Code::InvalidArgument, "too_many_roles"),
            // No call links a Google account.
            Self::Google(problem) => (Code::FailedPrecondition, problem),
        }
    }
}

impl From<Reason> for Status {
    fn from(reason: Reason) -> Self {
        let (code, name) = reason.status();
        let mut status = Self::new(code, name.replace('_', " "));
        let value = name.parse().expect("the names are ASCII");
        status.metadata_mut().insert("x-reason", value);
        status
    }
}

impl From<Refusal> for Status {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Rule(reason) => reason.into(),
            Refusal::Database(error) => {
                tracing::error!(%error, "the database does not answer");
                Self::unavailable("the database does not answer")
            }
        }
    }
}

/// The session of the token that a call carries.
fn session_of<T>(app: &App, request: &Request<T>) -> Result<Uuid, Reason> {
    let value = request.metadata().get("authorization");
    let value = value.and_then(|value| value.to_str().ok());
    let claims = value
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, bearer)| app.keys.verifier.verify(bearer));
    Ok(claims.ok_or(Reason::Unauthenticated)?.sid)
}

async fn read<T>(
    app: &App,
    request: &Request<T>,
) -> Result<(PoolConnection<Postgres>, Actor), Refusal> {
    let session = session_of(app, request)?;
    let mut db = app.pool.acquire().await?;
    let actor = Actor::of(&mut db, session).await?;
    Ok((db, actor))
}

async fn change<T>(app: &App, request: &Request<T>) -> Result<Change, Refusal> {
    Change::begin(app, session_of(app, request)?).await
}

/// The rows of a page, and the page of the answer, which still lacks the total.
fn slice(page: Option<PageRequest>) -> Result<(Slice, PageInfo), Reason> {
    let PageRequest { page, page_size } = page.unwrap_or_default();
    if page < 0 || !(0..=100).contains(&page_size) {
        return Err(Reason::InvalidPage);
    }
    let page = page.max(1);
    let page_size = if page_size == 0 { 25 } else { page_size };
    let slice = Slice {
        limit: page_size.into(),
        offset: i64::from(page - 1) * i64::from(page_size),
    };
    let info = PageInfo {
        page,
        page_size,
        total: 0,
    };
    Ok((slice, info))
}

fn with_total(info: PageInfo, total: i64) -> Option<PageInfo> {
    let total = number(total);
    Some(PageInfo { total, ..info })
}

fn number(count: impl TryInto<i32>) -> i32 {
    count.try_into().unwrap_or(i32::MAX)
}

/// Text to search for.
fn query(text: String) -> Result<String, Reason> {
    if text.chars().count() > 64 || text.contains('\0') {
        return Err(Reason::InvalidQuery);
    }
    Ok(text.trim().to_owned())
}

/// The value of an enum; a number that the contract does not have is refused.
fn known<T: TryFrom<i32>>(value: i32) -> Result<T, Reason> {
    value.try_into().map_err(|_| Reason::InvalidQuery)
}

/// The same order in both directions; what is missing comes last.
macro_rules! order {
    ($column:literal, $descending:expr) => {
        if $descending {
            concat!($column, " DESC NULLS LAST")
        } else {
            concat!($column, " ASC NULLS LAST")
        }
    };
}

fn timestamp(at: OffsetDateTime) -> Option<Timestamp> {
    Some(Timestamp {
        seconds: at.unix_timestamp(),
        nanos: at.nanosecond() as i32,
    })
}

fn time_of(at: Option<Timestamp>) -> Result<Option<OffsetDateTime>, Reason> {
    let Some(at) = at else { return Ok(None) };
    let nanos = i128::from(at.seconds) * 1_000_000_000 + i128::from(at.nanos);
    let time = OffsetDateTime::from_unix_timestamp_nanos(nanos);
    time.map(Some).map_err(|_| Reason::InvalidQuery)
}

impl From<users::User> for User {
    fn from(user: users::User) -> Self {
        Self {
            id: user.person.id.to_string(),
            login: user.person.login,
            display_name: user.person.display_name,
            email: user.email.unwrap_or_default(),
            status: match &*user.status {
                "active" => UserStatus::Active,
                "disabled" => UserStatus::Disabled,
                _ => UserStatus::Deleted,
            }
            .into(),
            role_codes: user.person.roles,
            permission_codes: user.person.permissions,
            security_version: user.person.security_version,
            credentials_set: user.credentials_set,
            google_linked: user.google_linked,
            commit_email: user.commit_email.unwrap_or_default(),
            created_at: timestamp(user.created_at),
            last_sign_in_at: user.last_sign_in_at.and_then(timestamp),
        }
    }
}

impl From<roles::Role> for Role {
    fn from(role: roles::Role) -> Self {
        Self {
            code: role.code,
            name: role.name,
            locked: role.locked,
            permission_codes: role.permissions,
            member_count: number(role.members),
        }
    }
}

impl From<links::Invitation> for Invitation {
    fn from(invitation: links::Invitation) -> Self {
        Self {
            id: invitation.id.to_string(),
            email: invitation.email,
            login: invitation.login,
            role_codes: invitation.roles,
            status: match &*invitation.status {
                "pending" => InvitationStatus::Pending,
                "accepted" => InvitationStatus::Accepted,
                "expired" => InvitationStatus::Expired,
                _ => InvitationStatus::Revoked,
            }
            .into(),
            invited_by_login: invitation.invited_by.unwrap_or_default(),
            created_at: timestamp(invitation.created_at),
            expires_at: timestamp(invitation.expires_at),
            accepted_at: invitation.accepted_at.and_then(timestamp),
        }
    }
}

impl From<audit::Event> for AuditEvent {
    fn from(event: audit::Event) -> Self {
        Self {
            id: event.id,
            at: timestamp(event.at),
            actor_login: event.actor.unwrap_or_default(),
            action: event.action,
            target_type: event.target_type.unwrap_or_default(),
            target_id: event.target_id.unwrap_or_default(),
            target_label: event.target_label.unwrap_or_default(),
            request_id: event.request_id.unwrap_or_default(),
            detail_json: event.detail.to_string(),
        }
    }
}

/// Whether the mail server took the link. After the commit, so a message never names a link that does not exist, and the
/// last step of a call, because the limit for the database ends here.
async fn mailed(app: &App, to: Option<&str>, letter: &Letter<'_>) -> bool {
    match (&app.config.mailer, to) {
        (Some(mailer), Some(to)) => {
            MAILS.with(|mails| mails.set(true));
            mailer.send(to, letter, IN_A_CALL * app.patience).await
        }
        _ => false,
    }
}

async fn setup_link(app: &App, user: &users::User, link: Link) -> SetupLink {
    let url = app.config.page(&format!("/setup/{}", link.code));
    let letter = Letter {
        kind: "setup",
        login: Some(&user.person.login),
        link: Some((&url, link.expires_at)),
    };
    let email_sent = mailed(app, user.email.as_deref(), &letter).await;
    SetupLink {
        url,
        expires_at: timestamp(link.expires_at),
        email_sent,
    }
}

#[tonic::async_trait]
impl AccessService for App {
    async fn check_permission(
        &self,
        request: Request<CheckPermissionRequest>,
    ) -> Answer<CheckPermissionResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let permission = request.into_inner().permission;
        roles::known_permissions(&mut db, std::slice::from_ref(&permission)).await?;
        Ok(Response::new(CheckPermissionResponse {
            allowed: actor.holds(&permission),
            security_version: actor.person.security_version,
        }))
    }
}

#[tonic::async_trait]
impl UserService for App {
    async fn list_users(&self, request: Request<ListUsersRequest>) -> Answer<ListUsersResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let request = request.into_inner();
        let (slice, page) = slice(request.page)?;
        let descending = request.descending;
        let order = match known(request.sort)? {
            UserSort::Unspecified => "u.login",
            UserSort::Login => order!("u.login", descending),
            UserSort::DisplayName => order!("lower(u.display_name)", descending),
            UserSort::Status => order!("u.status", descending),
            UserSort::CreatedAt => order!("u.created_at", descending),
            UserSort::LastSignInAt => order!("u.last_sign_in_at", descending),
        };
        let filter = users::Filter {
            query: query(request.query)?,
            status: match known(request.status)? {
                UserStatus::Unspecified => None,
                UserStatus::Active => Some("active"),
                UserStatus::Disabled => Some("disabled"),
                UserStatus::Deleted => Some("deleted"),
            },
            role: request.role_code,
        };
        let (users, total) = users::list(&mut db, &actor, filter, order, slice).await?;
        Ok(Response::new(ListUsersResponse {
            users: users.into_iter().map(Into::into).collect(),
            page: with_total(page, total),
        }))
    }

    async fn get_user(&self, request: Request<GetUserRequest>) -> Answer<GetUserResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let user = users::get(&mut db, &actor, &request.get_ref().user_id).await?;
        let user = Some(user.into());
        Ok(Response::new(GetUserResponse { user }))
    }

    async fn create_user(&self, request: Request<CreateUserRequest>) -> Answer<CreateUserResponse> {
        let mut change = change(self, &request).await?;
        let request = request.into_inner();
        let new = NewUser {
            login: request.login,
            display_name: request.display_name,
            email: request.email,
            roles: request.role_codes,
        };
        let (user, link) = users::create(&mut change, new).await?;
        change.commit().await?;
        let setup_link = Some(setup_link(self, &user, link).await);
        let user = Some(user.into());
        Ok(Response::new(CreateUserResponse { user, setup_link }))
    }

    async fn update_user(&self, request: Request<UpdateUserRequest>) -> Answer<UpdateUserResponse> {
        let mut change = change(self, &request).await?;
        let new = request.get_ref();
        let user = users::update(
            &mut change,
            &new.user_id,
            &new.display_name,
            Some(&new.email),
        )
        .await?;
        change.commit().await?;
        let user = Some(user.into());
        Ok(Response::new(UpdateUserResponse { user }))
    }

    async fn set_user_roles(
        &self,
        request: Request<SetUserRolesRequest>,
    ) -> Answer<SetUserRolesResponse> {
        let mut change = change(self, &request).await?;
        let new = request.get_ref();
        let user = users::set_roles(&mut change, &new.user_id, &new.role_codes).await?;
        change.commit().await?;
        let user = Some(user.into());
        Ok(Response::new(SetUserRolesResponse { user }))
    }

    async fn create_setup_link(
        &self,
        request: Request<CreateSetupLinkRequest>,
    ) -> Answer<CreateSetupLinkResponse> {
        let mut change = change(self, &request).await?;
        let (user, link) = users::new_setup_link(&mut change, &request.get_ref().user_id).await?;
        change.commit().await?;
        let setup_link = Some(setup_link(self, &user, link).await);
        Ok(Response::new(CreateSetupLinkResponse { setup_link }))
    }

    async fn disable_user(
        &self,
        request: Request<DisableUserRequest>,
    ) -> Answer<DisableUserResponse> {
        let mut change = change(self, &request).await?;
        let user = users::disable(&mut change, &request.get_ref().user_id).await?;
        change.commit().await?;
        let user = Some(user.into());
        Ok(Response::new(DisableUserResponse { user }))
    }

    async fn enable_user(&self, request: Request<EnableUserRequest>) -> Answer<EnableUserResponse> {
        let mut change = change(self, &request).await?;
        let user = users::enable(&mut change, &request.get_ref().user_id).await?;
        change.commit().await?;
        let user = Some(user.into());
        Ok(Response::new(EnableUserResponse { user }))
    }

    async fn delete_user(&self, request: Request<DeleteUserRequest>) -> Answer<DeleteUserResponse> {
        let mut change = change(self, &request).await?;
        let user = users::delete(&mut change, &request.get_ref().user_id).await?;
        change.commit().await?;
        let user = Some(user.into());
        Ok(Response::new(DeleteUserResponse { user }))
    }

    async fn list_user_sessions(
        &self,
        request: Request<ListUserSessionsRequest>,
    ) -> Answer<ListUserSessionsResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let sessions = users::sessions(&mut db, &actor, &request.get_ref().user_id).await?;
        let sessions = sessions
            .into_iter()
            .map(|session: session::Listed| Session {
                id: session.id.to_string(),
                method: match &*session.method {
                    "google" => SignInMethod::Google,
                    "link" => SignInMethod::Link,
                    "command_line" => SignInMethod::CommandLine,
                    _ => SignInMethod::Credentials,
                }
                .into(),
                created_at: timestamp(session.created_at),
                last_used_at: timestamp(session.last_used_at),
                expires_at: timestamp(session.expires_at),
                user_agent: session.user_agent.unwrap_or_default(),
                current: session.id == actor.session,
            });
        let sessions = sessions.collect();
        Ok(Response::new(ListUserSessionsResponse { sessions }))
    }

    async fn revoke_user_sessions(
        &self,
        request: Request<RevokeUserSessionsRequest>,
    ) -> Answer<RevokeUserSessionsResponse> {
        let mut change = change(self, &request).await?;
        let target = request.get_ref();
        let ended =
            users::revoke_sessions(&mut change, &target.user_id, &target.session_id).await?;
        change.commit().await?;
        let revoked = number(ended);
        Ok(Response::new(RevokeUserSessionsResponse { revoked }))
    }
}

#[tonic::async_trait]
impl RoleService for App {
    async fn list_permissions(
        &self,
        request: Request<ListPermissionsRequest>,
    ) -> Answer<ListPermissionsResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let permissions = roles::permissions(&mut db, &actor).await?.into_iter();
        let permissions = permissions
            .map(|(code, module, action)| Permission {
                code,
                module,
                action,
            })
            .collect();
        Ok(Response::new(ListPermissionsResponse { permissions }))
    }

    async fn list_roles(&self, request: Request<ListRolesRequest>) -> Answer<ListRolesResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let request = request.into_inner();
        let (slice, page) = slice(request.page)?;
        let descending = request.descending;
        let order = match known(request.sort)? {
            RoleSort::Unspecified => "r.locked DESC",
            RoleSort::Code => order!("r.code", descending),
            RoleSort::Name => order!("lower(r.name)", descending),
            RoleSort::MemberCount => order!("members", descending),
        };
        let text = query(request.query)?;
        let (roles, total) = roles::list(&mut db, &actor, &text, order, slice).await?;
        Ok(Response::new(ListRolesResponse {
            roles: roles.into_iter().map(Into::into).collect(),
            page: with_total(page, total),
        }))
    }

    async fn get_role(&self, request: Request<GetRoleRequest>) -> Answer<GetRoleResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let role = roles::get(&mut db, &actor, &request.get_ref().role_code).await?;
        let role = Some(role.into());
        Ok(Response::new(GetRoleResponse { role }))
    }

    async fn create_role(&self, request: Request<CreateRoleRequest>) -> Answer<CreateRoleResponse> {
        let mut change = change(self, &request).await?;
        let new = request.get_ref();
        let role = roles::create(&mut change, &new.code, &new.name, &new.permission_codes).await?;
        change.commit().await?;
        let role = Some(role.into());
        Ok(Response::new(CreateRoleResponse { role }))
    }

    async fn update_role(&self, request: Request<UpdateRoleRequest>) -> Answer<UpdateRoleResponse> {
        let mut change = change(self, &request).await?;
        let new = request.get_ref();
        let role = roles::rename(&mut change, &new.role_code, &new.name).await?;
        change.commit().await?;
        let role = Some(role.into());
        Ok(Response::new(UpdateRoleResponse { role }))
    }

    async fn delete_role(&self, request: Request<DeleteRoleRequest>) -> Answer<DeleteRoleResponse> {
        let mut change = change(self, &request).await?;
        roles::delete(&mut change, &request.get_ref().role_code).await?;
        change.commit().await?;
        Ok(Response::new(DeleteRoleResponse {}))
    }

    async fn update_role_permissions(
        &self,
        request: Request<UpdateRolePermissionsRequest>,
    ) -> Answer<UpdateRolePermissionsResponse> {
        let mut change = change(self, &request).await?;
        let differences = request.into_inner().changes.into_iter();
        let differences: Vec<_> = differences
            .map(|change| Difference {
                role: change.role_code,
                add: change.add_permission_codes,
                remove: change.remove_permission_codes,
            })
            .collect();
        let (roles, users) = roles::update_permissions(&mut change, &differences).await?;
        change.commit().await?;
        Ok(Response::new(UpdateRolePermissionsResponse {
            roles: roles.into_iter().map(Into::into).collect(),
            users_affected: number(users),
        }))
    }
}

#[tonic::async_trait]
impl InvitationService for App {
    async fn list_invitations(
        &self,
        request: Request<ListInvitationsRequest>,
    ) -> Answer<ListInvitationsResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let request = request.into_inner();
        let (slice, page) = slice(request.page)?;
        let descending = request.descending;
        let order = match known(request.sort)? {
            InvitationSort::Unspecified => "i.created_at DESC",
            InvitationSort::CreatedAt => order!("i.created_at", descending),
            InvitationSort::ExpiresAt => order!("i.expires_at", descending),
            InvitationSort::Email => order!("i.email", descending),
            InvitationSort::Status => order!("i.status", descending),
        };
        let status = match known(request.status)? {
            InvitationStatus::Unspecified => None,
            InvitationStatus::Pending => Some("pending"),
            InvitationStatus::Accepted => Some("accepted"),
            InvitationStatus::Expired => Some("expired"),
            InvitationStatus::Revoked => Some("revoked"),
        };
        let text = query(request.query)?;
        let (invitations, total) =
            links::invitations(&mut db, &actor, &text, status, order, slice).await?;
        Ok(Response::new(ListInvitationsResponse {
            invitations: invitations.into_iter().map(Into::into).collect(),
            page: with_total(page, total),
        }))
    }

    async fn get_invitation(
        &self,
        request: Request<GetInvitationRequest>,
    ) -> Answer<GetInvitationResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let found = links::invitation(&mut db, &actor, &request.get_ref().invitation_id).await?;
        let invitation = Some(found.into());
        Ok(Response::new(GetInvitationResponse { invitation }))
    }

    async fn create_invitation(
        &self,
        request: Request<CreateInvitationRequest>,
    ) -> Answer<CreateInvitationResponse> {
        let mut change = change(self, &request).await?;
        let new = request.get_ref();
        let (invitation, link) =
            links::invite(&mut change, &new.email, &new.login, &new.role_codes).await?;
        change.commit().await?;
        let accept_url = self.config.page(&format!("/invitations/{}", link.code));
        let letter = Letter {
            kind: "invitation",
            login: Some(&invitation.login),
            link: Some((&accept_url, link.expires_at)),
        };
        let email_sent = mailed(self, Some(&invitation.email), &letter).await;
        Ok(Response::new(CreateInvitationResponse {
            invitation: Some(invitation.into()),
            accept_url,
            email_sent,
        }))
    }

    async fn revoke_invitation(
        &self,
        request: Request<RevokeInvitationRequest>,
    ) -> Answer<RevokeInvitationResponse> {
        let mut change = change(self, &request).await?;
        let found = links::revoke_invitation(&mut change, &request.get_ref().invitation_id).await?;
        change.commit().await?;
        let invitation = Some(found.into());
        Ok(Response::new(RevokeInvitationResponse { invitation }))
    }
}

#[tonic::async_trait]
impl AuditService for App {
    async fn list_audit_events(
        &self,
        request: Request<ListAuditEventsRequest>,
    ) -> Answer<ListAuditEventsResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let request = request.into_inner();
        let (slice, page) = slice(request.page)?;
        let filter = audit::Filter {
            action: query(request.action_prefix)?,
            actor: query(request.actor_login)?,
            since: time_of(request.since)?,
            until: time_of(request.until)?,
            ascending: request.ascending,
        };
        let (events, total) = audit::list(&mut db, &actor, filter, slice).await?;
        Ok(Response::new(ListAuditEventsResponse {
            events: events.into_iter().map(Into::into).collect(),
            page: with_total(page, total),
        }))
    }

    async fn get_audit_event(
        &self,
        request: Request<GetAuditEventRequest>,
    ) -> Answer<GetAuditEventResponse> {
        let (mut db, actor) = read(self, &request).await?;
        let event = audit::get(&mut db, &actor, request.get_ref().id).await?;
        let event = Some(event.into());
        Ok(Response::new(GetAuditEventResponse { event }))
    }
}
