//! Links that work once: an invitation makes an account, a set-up link gives an existing one new credentials. The
//! database has the SHA-256 of a code, and only the answer that made a link has the code itself.

use serde_json::json;
use sqlx::{AssertSqlSafe, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Slice, normal_email, normal_login};
use crate::{
    access::{Actor, Change, Reason, Refusal},
    audit,
    session::new_code,
};

/// A link that an administrator made.
pub const SETUP_HOURS: i32 = 72;
const INVITATION_HOURS: i32 = 72;

/// Not `Debug`: whoever has the code can use the link.
pub struct Link {
    pub code: String,
    pub expires_at: OffsetDateTime,
}

/// Makes the one open set-up link of an account; an earlier one stops working. `by`: nobody when the person asked.
pub async fn new_setup(
    db: &mut PgConnection,
    user: Uuid,
    by: Option<Uuid>,
    hours: i32,
) -> Result<Link, sqlx::Error> {
    revoke_setup(db, user).await?;
    let (code, hash) = new_code()?;
    let expires_at = sqlx::query_scalar(
        "INSERT INTO auth.setup_links (code_hash, user_id, created_by, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(hours => $4)) RETURNING expires_at",
    )
    .bind(hash)
    .bind(user)
    .bind(by)
    .bind(hours)
    .fetch_one(&mut *db)
    .await?;
    let target = user.to_string();
    let target = Some(("user", target.as_str()));
    let detail = json!({ "hours": hours });
    audit::record(db, by, "setup_link.created", target, detail).await?;
    Ok(Link { code, expires_at })
}

pub async fn revoke_setup(db: &mut PgConnection, user: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth.setup_links SET revoked_at = now()
          WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(db)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    pub login: String,
    /// Sorted.
    pub roles: Vec<String>,
    /// `pending`, `accepted`, `expired` or `revoked`.
    pub status: String,
    /// `None`: made on the command line.
    pub invited_by: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub accepted_at: Option<OffsetDateTime>,
}

/// One that expired stays so, also when a later one for the same address closed it.
const INVITATIONS: &str = r#"SELECT * FROM (
    SELECT i.id, i.email, i.login, i.created_at, i.expires_at, i.accepted_at,
           ARRAY(SELECT r.role_code COLLATE "C" FROM auth.invitation_roles r WHERE r.invitation_id = i.id ORDER BY 1)
               AS roles,
           CASE WHEN i.accepted_at IS NOT NULL THEN 'accepted' WHEN i.revoked_at < i.expires_at THEN 'revoked'
                WHEN i.expires_at <= now() THEN 'expired' ELSE 'pending' END AS status,
           (SELECT u.login FROM auth.users u WHERE u.id = i.invited_by) AS invited_by
      FROM auth.invitations i
) i"#;

async fn find(db: impl PgExecutor<'_>, id: &str) -> Result<Invitation, Refusal> {
    let id = Uuid::try_parse(id).map_err(|_| Reason::NotFound)?;
    let found = sqlx::query_as(AssertSqlSafe(format!("{INVITATIONS} WHERE i.id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(found.ok_or(Reason::NotFound)?)
}

/// `order` is SQL of the caller and never text from outside. `status`: `None` for every one.
pub async fn invitations(
    db: &mut PgConnection,
    actor: &Actor,
    query: &str,
    status: Option<&'static str>,
    order: &'static str,
    slice: Slice,
) -> Result<(Vec<Invitation>, i64), Refusal> {
    actor.needs("invitations.view")?;
    const WHERE: &str =
        "WHERE (position(lower($1) IN i.email) > 0 OR position(lower($1) IN i.login) > 0)
        AND ($2::text IS NULL OR i.status = $2)";
    let total = format!("SELECT count(*) FROM ({INVITATIONS} {WHERE}) all_of_them");
    let total = sqlx::query_scalar(AssertSqlSafe(total))
        .bind(query)
        .bind(status)
        .fetch_one(&mut *db)
        .await?;
    let sql = format!("{INVITATIONS} {WHERE} ORDER BY {order}, i.id DESC LIMIT $3 OFFSET $4");
    let found = sqlx::query_as(AssertSqlSafe(sql))
        .bind(query)
        .bind(status)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(db)
        .await?;
    Ok((found, total))
}

pub async fn invitation(
    db: &mut PgConnection,
    actor: &Actor,
    id: &str,
) -> Result<Invitation, Refusal> {
    actor.needs("invitations.view")?;
    find(db, id).await
}

pub async fn invite(
    change: &mut Change,
    email: &str,
    login: &str,
    roles: &[String],
) -> Result<(Invitation, Link), Refusal> {
    change.actor.needs("invitations.invite")?;
    let email = normal_email(email).ok_or(Reason::InvalidEmail)?;
    let login = normal_login(login).ok_or(Reason::InvalidLogin)?;
    change.actor.gives_roles(&mut change.db, roles).await?;
    let (login_taken, email_taken): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT FROM auth.users WHERE login = $1), EXISTS (SELECT FROM auth.users WHERE email = $2)",
    )
    .bind(&login)
    .bind(&email)
    .fetch_one(&mut *change.db)
    .await?;
    if login_taken {
        return Err(Reason::LoginTaken.into());
    }
    if email_taken {
        return Err(Reason::EmailTaken.into());
    }
    let replaced: Vec<(Uuid, bool)> = sqlx::query_as(
        "UPDATE auth.invitations SET revoked_at = now()
          WHERE (email = $1 OR login = $2) AND accepted_at IS NULL AND revoked_at IS NULL
         RETURNING id, expires_at > now()",
    )
    .bind(&email)
    .bind(&login)
    .fetch_all(&mut *change.db)
    .await?;
    for (id, was_open) in replaced {
        if was_open {
            let id = id.to_string();
            let detail = json!({ "replaced": true });
            change
                .record("invitation.revoked", ("invitation", &id), detail)
                .await?;
        }
    }
    let (code, hash) = new_code()?;
    let (id, expires_at): (Uuid, OffsetDateTime) = sqlx::query_as(
        "INSERT INTO auth.invitations (code_hash, email, login, invited_by, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(hours => $5)) RETURNING id, expires_at",
    )
    .bind(hash)
    .bind(&email)
    .bind(&login)
    .bind(change.actor.person.id)
    .bind(INVITATION_HOURS)
    .fetch_one(&mut *change.db)
    .await?;
    sqlx::query(
        "INSERT INTO auth.invitation_roles (invitation_id, role_code) SELECT DISTINCT $1, unnest($2::text[])",
    )
    .bind(id)
    .bind(roles)
    .execute(&mut *change.db)
    .await?;
    let id = id.to_string();
    let invitation = find(&mut *change.db, &id).await?;
    let detail = json!({ "roles": invitation.roles });
    change
        .record("invitation.created", ("invitation", &id), detail)
        .await?;
    Ok((invitation, Link { code, expires_at }))
}

pub async fn revoke_invitation(change: &mut Change, id: &str) -> Result<Invitation, Refusal> {
    change.actor.needs("invitations.revoke")?;
    let invitation = find(&mut *change.db, id).await?;
    match &*invitation.status {
        "pending" => {}
        "revoked" => return Ok(invitation),
        _ => return Err(Reason::NotActive.into()),
    }
    sqlx::query("UPDATE auth.invitations SET revoked_at = now() WHERE id = $1")
        .bind(invitation.id)
        .execute(&mut *change.db)
        .await?;
    let id = invitation.id.to_string();
    change
        .record("invitation.revoked", ("invitation", &id), json!({}))
        .await?;
    find(&mut *change.db, &id).await
}
