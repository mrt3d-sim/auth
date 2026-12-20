//! Links that work once: an invitation makes an account, a set-up link gives an existing one new credentials. The
//! database has the SHA-256 of a code, and only the answer that made a link has the code itself.

use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{MAX_ROLES, Row, Slice, created, email, insert, linked, normal_email, normal_login};
use crate::{
    App,
    access::{self, Actor, Change, Reason, Refusal},
    audit,
    events::Event,
    google::Identity,
    session::{self, Session, Which, new_code, sha256},
};

/// A link that an administrator made.
pub const SETUP_HOURS: i32 = 72;
const INVITATION_HOURS: i32 = 72;
/// Whoever holds one of these makes set-up links: a new account comes with one, too.
pub const MAKERS: &[&str] = &["users.update", "users.create"];

/// Not `Debug`: whoever has the code can use the link.
pub struct Link {
    pub code: String,
    pub expires_at: OffsetDateTime,
}

/// Makes a set-up link; an earlier one stops working. `by`: nobody when it was asked for on `/forgot`. Anybody can do
/// that for any account, so such a link never ends one of an administrator.
pub async fn new_setup(
    db: &mut PgConnection,
    user: Uuid,
    by: Option<Uuid>,
    hours: i32,
) -> Result<Link, sqlx::Error> {
    revoke_setup(db, user, by.is_none()).await?;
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

/// `only_asked`: only one that nobody in particular made.
pub async fn revoke_setup(
    db: &mut PgConnection,
    user: Uuid,
    only_asked: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth.setup_links SET revoked_at = now()
          WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL AND (created_by IS NULL OR NOT $2)",
    )
    .bind(user)
    .bind(only_asked)
    .execute(db)
    .await?;
    Ok(())
}

/// Ends every open link and invitation that this account made, so that none comes back with it.
pub async fn revoke_made_by(change: &mut Change, maker: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth.setup_links SET revoked_at = now()
          WHERE created_by = $1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(maker)
    .execute(&mut *change.db)
    .await?;
    let ended = sqlx::query_as(
        "UPDATE auth.invitations SET revoked_at = now()
          WHERE invited_by = $1 AND accepted_at IS NULL AND revoked_at IS NULL
         RETURNING id, expires_at > now()",
    )
    .bind(maker)
    .fetch_all(&mut *change.db)
    .await?;
    record_revoked(change, ended, json!({})).await
}

/// A row for each invitation that was still open.
async fn record_revoked(
    change: &mut Change,
    ended: Vec<(Uuid, bool)>,
    detail: Value,
) -> Result<(), sqlx::Error> {
    for (id, _) in ended.into_iter().filter(|(_, was_open)| *was_open) {
        let target = id.to_string();
        let target = ("invitation", target.as_str());
        change
            .record("invitation.revoked", target, detail.clone())
            .await?;
    }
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
    let replaced = sqlx::query_as(
        "UPDATE auth.invitations SET revoked_at = now()
          WHERE (email = $1 OR login = $2) AND accepted_at IS NULL AND revoked_at IS NULL
         RETURNING id, expires_at > now()",
    )
    .bind(&email)
    .bind(&login)
    .fetch_all(&mut *change.db)
    .await?;
    record_revoked(change, replaced, json!({ "replaced": true })).await?;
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

/// What a page shows about a link.
#[derive(sqlx::FromRow)]
pub struct Found {
    pub login: String,
    /// Only of an invitation.
    pub email: Option<String>,
    /// `open`, `used`, `expired` or `revoked`.
    pub state: String,
    /// What the account of a set-up link has to sign in with.
    #[sqlx(default)]
    pub credentials_set: bool,
    #[sqlx(default)]
    pub google_linked: bool,
    maker: Option<Uuid>,
    /// The permissions of the account, or of the offered roles.
    gives: Vec<String>,
}

/// A link whose maker could not make the same one now counts as revoked, and no page says more than that.
async fn while_maker(
    db: &mut PgConnection,
    found: Option<Found>,
    rights: &[&str],
) -> Result<Option<Found>, sqlx::Error> {
    let Some(mut found) = found else {
        return Ok(None);
    };
    if found.state == "open" && !access::could_do(db, found.maker, rights, &found.gives).await? {
        found.state = "revoked".into();
    }
    Ok(Some(found))
}

/// `None`: there was never such a link. One that was asked for on `/forgot` went to the address of the account, so it
/// counts as made by whoever set that.
pub async fn setup_by_code(
    db: &mut PgConnection,
    code: &str,
) -> Result<Option<Found>, sqlx::Error> {
    let found = sqlx::query_as(
        "SELECT u.login, NULL AS email, coalesce(l.created_by, u.email_set_by) AS maker, u.credential_hash IS NOT NULL AS credentials_set,
                u.google_sub IS NOT NULL AS google_linked,
                ARRAY(SELECT p.permission_code FROM auth.user_roles r JOIN auth.role_permissions p USING (role_code)
                       WHERE r.user_id = u.id) AS gives,
                CASE WHEN l.used_at IS NOT NULL THEN 'used' WHEN l.revoked_at < l.expires_at THEN 'revoked'
                     WHEN l.expires_at <= now() THEN 'expired' WHEN u.status <> 'active' THEN 'revoked'
                     ELSE 'open' END AS state
           FROM auth.setup_links l JOIN auth.users u ON u.id = l.user_id WHERE l.code_hash = $1",
    )
    .bind(sha256(code))
    .fetch_optional(&mut *db)
    .await?;
    while_maker(db, found, MAKERS).await
}

pub async fn invitation_by_code(
    db: &mut PgConnection,
    code: &str,
) -> Result<Option<Found>, sqlx::Error> {
    let sql = format!(
        "SELECT i.login, i.email, c.invited_by AS maker,
                ARRAY(SELECT p.permission_code FROM auth.invitation_roles r JOIN auth.role_permissions p USING (role_code)
                       WHERE r.invitation_id = i.id) AS gives,
                CASE i.status WHEN 'accepted' THEN 'used' WHEN 'pending' THEN
                    CASE WHEN cardinality(i.roles) > {MAX_ROLES} THEN 'revoked' ELSE 'open' END
                    ELSE i.status END AS state
           FROM ({INVITATIONS}) i JOIN auth.invitations c ON c.id = i.id WHERE c.code_hash = $1"
    );
    let found = sqlx::query_as(AssertSqlSafe(sql))
        .bind(sha256(code))
        .fetch_optional(&mut *db)
        .await?;
    while_maker(db, found, &["invitations.invite"]).await
}

/// What a person chose on the page of a link to sign in with from now on.
#[derive(Clone, Copy)]
pub enum Way<'a> {
    /// The hash.
    Credentials(&'a str),
    Google(&'a Identity),
}

impl Way<'_> {
    /// How the first session was opened.
    fn method(&self) -> &'static str {
        match self {
            Self::Credentials(_) => "link",
            Self::Google(_) => "google",
        }
    }
}

/// Uses a set-up link up: what was chosen is the only way in from now on, because the link may be there to shut somebody
/// out. No older session stays, and a first new one opens. `None`: it was not open any more.
pub async fn set_up(
    app: &App,
    code: &str,
    way: Way<'_>,
    user_agent: Option<&str>,
) -> Result<Option<Session>, Refusal> {
    let mut tx = access::begin(&app.pool).await?;
    let found = setup_by_code(&mut tx, code).await?;
    if found.is_none_or(|found| found.state != "open") {
        return Ok(None);
    }
    let user: Option<Uuid> = sqlx::query_scalar(
        "UPDATE auth.setup_links l SET used_at = now() FROM auth.users u
          WHERE l.code_hash = $1 AND l.used_at IS NULL AND l.revoked_at IS NULL AND l.expires_at > now()
            AND u.id = l.user_id AND u.status = 'active' RETURNING u.id",
    )
    .bind(sha256(code))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user) = user else { return Ok(None) };
    let (hash, google_sub) = match way {
        Way::Credentials(hash) => (Some(hash), None),
        Way::Google(identity) => (None, Some(&identity.sub)),
    };
    let (had_credentials, had_google, version): (bool, bool, i32) = sqlx::query_as(
        "UPDATE auth.users SET credential_hash = $2, google_sub = $3, security_version = security_version + 1,
                updated_at = now()
          WHERE id = $1 RETURNING old.credential_hash IS NOT NULL, old.google_sub IS NOT NULL,
                new.security_version",
    )
    .bind(user)
    .bind(hash)
    .bind(google_sub)
    .fetch_one(&mut *tx)
    .await?;
    session::revoke(&mut tx, user, Which::All, "credentials_changed").await?;
    revoke_setup(&mut tx, user, false).await?;
    email::forget(&mut tx, user).await?;
    if google_sub.is_some() {
        linked::record(&mut tx, user, true).await?;
    }
    if hash.is_some() || had_credentials {
        let detail = match hash {
            Some(_) => json!({}),
            None => json!({ "removed": true }),
        };
        let target = user.to_string();
        let target = Some(("user", target.as_str()));
        audit::record(
            &mut tx,
            Some(user),
            "user.credentials_changed",
            target,
            detail,
        )
        .await?;
    }
    if google_sub.is_none() && had_google {
        linked::record(&mut tx, user, false).await?;
    }
    let session = session::open(&mut tx, user, None, way.method(), user_agent).await?;
    tx.commit().await?;
    let event = Event::new("user.credentials_changed", user, version);
    app.events.send(&[event]);
    Ok(session)
}

/// Uses an invitation up: the account, its roles and a first session. `display_name`: empty for the username. `None`: it
/// was not open any more.
pub async fn accept(
    pool: &PgPool,
    code: &str,
    display_name: &str,
    way: Way<'_>,
    user_agent: Option<&str>,
) -> Result<Option<Session>, Refusal> {
    let mut tx = access::begin(pool).await?;
    let found = invitation_by_code(&mut tx, code).await?;
    if found.is_none_or(|found| found.state != "open") {
        return Ok(None);
    }
    let invitation: Option<(Uuid, String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, email, login, invited_by FROM auth.invitations WHERE code_hash = $1",
    )
    .bind(sha256(code))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, email, login, invited_by)) = invitation else {
        return Ok(None);
    };
    let display_name = match display_name {
        "" => login.clone(),
        name => super::normal_name(name).ok_or(Reason::InvalidDisplayName)?,
    };
    let (hash, google_sub) = match way {
        Way::Credentials(hash) => (Some(hash), None),
        // Otherwise whoever sees the link could put any Google account behind it.
        Way::Google(identity) if identity.email.as_ref() != Some(&email) => {
            return Err(Reason::Google("google_email").into());
        }
        Way::Google(identity) => (None, Some(&*identity.sub)),
    };
    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT role_code FROM auth.invitation_roles WHERE invitation_id = $1 ORDER BY 1",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let row = Row {
        login: &login,
        display_name: &display_name,
        email: Some(&email),
        // Whoever invites sees the link and may have named an address of their own. Google has verified it.
        email_set_by: invited_by.filter(|_| google_sub.is_none()),
        hash,
        google_sub,
        roles: &roles,
    };
    let user = insert(&mut tx, row, invited_by).await?;
    // The account exists first, because the invitation refers to it. Without a row here, it goes again.
    let used = sqlx::query(
        "UPDATE auth.invitations SET accepted_at = now(), accepted_user_id = $2
          WHERE id = $1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .bind(user)
    .execute(&mut *tx)
    .await?;
    if used.rows_affected() == 0 {
        return Ok(None);
    }
    let detail = json!({ "roles": roles, "invitation": id });
    created(&mut tx, Some(user), user, detail).await?;
    if google_sub.is_some() {
        linked::record(&mut tx, user, true).await?;
    }
    let target = id.to_string();
    let target = Some(("invitation", target.as_str()));
    audit::record(
        &mut tx,
        Some(user),
        "invitation.accepted",
        target,
        json!({}),
    )
    .await?;
    let session = session::open(&mut tx, user, None, way.method(), user_agent).await?;
    tx.commit().await?;
    Ok(session)
}

/// For somebody who forgot their credentials: the address of an active account with this login or address.
pub async fn address_of(
    db: impl PgExecutor<'_>,
    name: &str,
) -> Result<Option<(Uuid, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, login, email FROM auth.users
          WHERE (login = $1 OR email = $1) AND status = 'active' AND email IS NOT NULL",
    )
    .bind(name)
    .fetch_optional(db)
    .await
}

/// A link that the person asked for, valid for one hour. `None`: the account has another address by now, is not active,
/// or somebody set the address who could not make this link.
pub async fn forgotten(
    pool: &PgPool,
    user: Uuid,
    email: &str,
) -> Result<Option<Link>, sqlx::Error> {
    let mut tx = access::begin(pool).await?;
    if address_of(&mut *tx, email)
        .await?
        .is_none_or(|(id, ..)| id != user)
    {
        return Ok(None);
    }
    let link = new_setup(&mut tx, user, None, 1).await?;
    let found = setup_by_code(&mut tx, &link.code).await?;
    if found.is_none_or(|found| found.state != "open") {
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(link))
}
