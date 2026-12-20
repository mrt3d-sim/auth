//! Sessions and their refresh tokens: each token works once, and the session ends when two browsers use its tokens.

use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    App, access,
    accounts::{Person, person},
    audit,
    events::Event,
};

/// 12 hours without a refresh, or 7 days in any case. `s` is `auth.sessions`.
macro_rules! alive {
    () => {
        "(s.revoked_at IS NULL AND s.last_used_at > now() - interval '12 hours' AND s.expires_at > now())"
    };
}

pub struct Session {
    pub id: Uuid,
    pub expires_at: OffsetDateTime,
    /// Only here and in the cookie; the database has its hash.
    pub refresh: String,
    pub person: Person,
}

/// Signs a person in who gave the password that `hash` belongs to. `None`: the account changed since it was read.
pub async fn start(
    pool: &PgPool,
    user_id: Uuid,
    hash: &str,
    user_agent: Option<&str>,
) -> Result<Option<Session>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let session = open(&mut tx, user_id, Some(hash), "credentials", user_agent).await?;
    tx.commit().await?;
    Ok(session)
}

/// Opens a session for an active account. With `hash`, only while that is still its stored hash.
pub async fn open(
    db: &mut PgConnection,
    user_id: Uuid,
    hash: Option<&str>,
    method: &str,
    user_agent: Option<&str>,
) -> Result<Option<Session>, sqlx::Error> {
    // After its last day a session has no use any more, not even to notice a copied token.
    sqlx::query(
        "DELETE FROM auth.sessions WHERE id IN
         (SELECT id FROM auth.sessions WHERE expires_at < now() FOR UPDATE SKIP LOCKED)",
    )
    .execute(&mut *db)
    .await?;
    // Waits for a change of the account that is under way, so no session of the old credentials survives it. In its own
    // statement: the next one then sees all of that change, and not the new version with the old permissions.
    sqlx::query("SELECT FROM auth.users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *db)
        .await?;
    let person: Option<Person> = sqlx::query_as(concat!(
        "UPDATE auth.users u SET last_sign_in_at = now()
          WHERE u.id = $1 AND u.status = 'active' AND ($2 IS NULL OR u.credential_hash = $2) RETURNING ",
        person!()
    ))
    .bind(user_id)
    .bind(hash)
    .fetch_optional(&mut *db)
    .await?;
    let Some(person) = person else {
        return Ok(None);
    };
    let (id, expires_at) = insert(db, user_id, method, "7 days", user_agent).await?;
    let refresh = issue(db, id).await?;
    let target = id.to_string();
    let target = Some(("session", target.as_str()));
    let detail = json!({ "method": method });
    audit::record(db, Some(user_id), "session.signed_in", target, detail).await?;
    Ok(Some(Session {
        id,
        expires_at,
        refresh,
        person,
    }))
}

/// The bare row: its id and when it ends at the latest.
pub async fn insert(
    db: &mut PgConnection,
    user_id: Uuid,
    method: &str,
    life: &str,
    user_agent: Option<&str>,
) -> Result<(Uuid, OffsetDateTime), sqlx::Error> {
    let user_agent: Option<String> = user_agent.map(|text| text.chars().take(200).collect());
    sqlx::query_as(
        "INSERT INTO auth.sessions (user_id, method, expires_at, user_agent)
         VALUES ($1, $2, now() + $3::text::interval, $4) RETURNING id, expires_at",
    )
    .bind(user_id)
    .bind(method)
    .bind(life)
    .bind(user_agent)
    .fetch_one(db)
    .await
}

/// 32 random bytes as text, and the hash of that text, which is all that the database ever gets.
pub fn new_code() -> Result<(String, Vec<u8>), sqlx::Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| sqlx::Error::Io(error.into()))?;
    let code = hex(&bytes);
    let hash = sha256(&code);
    Ok((code, hash))
}

async fn issue(db: &mut PgConnection, session: Uuid) -> Result<String, sqlx::Error> {
    let (token, hash) = new_code()?;
    sqlx::query("INSERT INTO auth.refresh_tokens (token_hash, session_id) VALUES ($1, $2)")
        .bind(hash)
        .bind(session)
        .execute(db)
        .await?;
    Ok(token)
}

pub enum Refreshed {
    Yes(Box<Session>),
    /// There is no session, or there is none any more.
    Ended,
    Limited,
}

/// Exchanges a refresh token for the next one.
pub async fn refresh(app: &App, token: &str) -> Result<Refreshed, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Found {
        id: Uuid,
        user_id: Uuid,
        expires_at: OffsetDateTime,
        alive: bool,
        /// The token came back late, or the session went on without it: another browser has the newer one.
        copied: bool,
    }

    let hash = sha256(token);
    let mut tx = app.pool.begin().await?;
    // The lock makes two tabs wait for each other, and for a sign-out. Tabs that refresh at once get a token each, and the
    // browser keeps the one that arrives last, which can be the older one. So a token counts as newer only after 5 s.
    let found: Option<Found> = sqlx::query_as(concat!(
        "SELECT s.id, s.user_id, s.expires_at, ",
        alive!(),
        " AS alive, coalesce(t.used_at < now() - interval '10 seconds', false) OR EXISTS (
                SELECT FROM auth.refresh_tokens o
                 WHERE o.session_id = s.id AND o.issued_at < now() - interval '10 seconds'
                   AND o.issued_at > t.issued_at + interval '5 seconds') AS copied
           FROM auth.refresh_tokens t JOIN auth.sessions s ON s.id = t.session_id
          WHERE t.token_hash = $1 FOR UPDATE OF t, s"
    ))
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    let id = found.as_ref().map(|found| found.id.to_string());
    if !app.limiter.take_refresh(id.as_deref()) {
        return Ok(Refreshed::Limited);
    }
    let Some(found) = found.filter(|found| found.alive) else {
        return Ok(Refreshed::Ended);
    };
    if found.copied {
        tx.rollback().await?;
        end_copied(app, found.user_id, found.id).await?;
        return Ok(Refreshed::Ended);
    }
    let person: Option<Person> = sqlx::query_as(concat!(
        "SELECT ",
        person!(),
        " FROM auth.users u WHERE u.id = $1 AND u.status = 'active'"
    ))
    .bind(found.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(person) = person else {
        return Ok(Refreshed::Ended);
    };
    sqlx::query(
        "UPDATE auth.refresh_tokens SET used_at = coalesce(used_at, now()) WHERE token_hash = $1",
    )
    .bind(&hash)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE auth.sessions SET last_used_at = now() WHERE id = $1")
        .bind(found.id)
        .execute(&mut *tx)
        .await?;
    let refresh = issue(&mut tx, found.id).await?;
    tx.commit().await?;
    Ok(Refreshed::Yes(Box::new(Session {
        id: found.id,
        expires_at: found.expires_at,
        refresh,
        person,
    })))
}

/// Ends a session that somebody has a copy of. In a transaction of its own, because a change of an account locks it
/// before its sessions.
async fn end_copied(app: &App, user_id: Uuid, session: Uuid) -> Result<(), sqlx::Error> {
    let mut tx = access::begin(&app.pool).await?;
    let which = Which::One(session);
    let Some((_, event)) = end_from_outside(&mut tx, user_id, which, "reuse").await? else {
        return Ok(());
    };
    // Who sent it is not known: the person, or somebody with a copy.
    let target = session.to_string();
    let target = Some(("session", target.as_str()));
    let detail = json!({ "user_id": user_id });
    audit::record(&mut tx, None, "session.reused", target, detail).await?;
    tx.commit().await?;
    app.events.send(&[event]);
    tracing::warn!(user = %user_id, "a refresh token came back, so its session ended");
    Ok(())
}

/// The person of a session that has not ended.
pub async fn person_of(
    db: impl PgExecutor<'_>,
    session: Uuid,
) -> Result<Option<Person>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        person!(),
        " FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id
          WHERE s.id = $1 AND u.status = 'active' AND ",
        alive!()
    ))
    .bind(session)
    .fetch_optional(db)
    .await
}

/// Whether the session was opened with Google a moment ago, so that Google has just said who sits there. Takes the
/// place of the old credentials for an account that has none.
pub async fn fresh_from_google(
    db: impl PgExecutor<'_>,
    session: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM auth.sessions
          WHERE id = $1 AND method = 'google' AND created_at > now() - interval '15 minutes')",
    )
    .bind(session)
    .fetch_one(db)
    .await
}

/// A line in the list of a person's sessions.
#[derive(sqlx::FromRow)]
pub struct Listed {
    pub id: Uuid,
    pub method: String,
    pub created_at: OffsetDateTime,
    pub last_used_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub user_agent: Option<String>,
}

/// The sessions of an account that have not ended, last used first.
pub async fn list(db: impl PgExecutor<'_>, user_id: Uuid) -> Result<Vec<Listed>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT s.id, s.method, s.created_at, s.last_used_at, s.expires_at, s.user_agent
           FROM auth.sessions s WHERE s.user_id = $1 AND ",
        alive!(),
        " ORDER BY s.last_used_at DESC, s.id"
    ))
    .bind(user_id)
    .fetch_all(db)
    .await
}

/// Which sessions of an account end.
#[derive(Clone, Copy)]
pub enum Which {
    All,
    One(Uuid),
    AllBut(Uuid),
}

/// Returns how many ended. `reason` is one of those the table knows.
pub async fn revoke(
    db: &mut PgConnection,
    user_id: Uuid,
    which: Which,
    reason: &str,
) -> Result<u64, sqlx::Error> {
    let (one, but) = match which {
        Which::All => (None, None),
        Which::One(id) => (Some(id), None),
        Which::AllBut(id) => (None, Some(id)),
    };
    let done = sqlx::query(concat!(
        "UPDATE auth.sessions s SET revoked_at = now(), revoke_reason = $2
          WHERE s.user_id = $1 AND ($3 IS NULL OR s.id = $3) AND ($4 IS NULL OR s.id <> $4) AND ",
        alive!()
    ))
    .bind(user_id)
    .bind(reason)
    .bind(one)
    .bind(but)
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}

/// Ends sessions because somebody else may hold their tokens: how many, and what the other services have to know. `None`:
/// there was none to end. Sessions that stay get a token of the new version with their next refresh. Within
/// `access::begin`.
pub async fn end_from_outside(
    db: &mut PgConnection,
    user_id: Uuid,
    which: Which,
    reason: &str,
) -> Result<Option<(u64, Event)>, sqlx::Error> {
    sqlx::query("SELECT FROM auth.users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *db)
        .await?;
    let ended = revoke(db, user_id, which, reason).await?;
    if ended == 0 {
        return Ok(None);
    }
    let version = sqlx::query_scalar(
        "UPDATE auth.users SET security_version = security_version + 1, updated_at = now()
          WHERE id = $1 RETURNING security_version",
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    let event = Event::new("user.sessions_ended", user_id, version);
    Ok(Some((ended, event)))
}

/// Ends the session of either token. Nothing happens when it has ended already.
pub async fn end(
    pool: &PgPool,
    session: Option<Uuid>,
    refresh: Option<&str>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    // The audit row needs the account. First, because a change of the account locks it before its sessions.
    sqlx::query(
        "SELECT FROM auth.users WHERE id IN (SELECT user_id FROM auth.sessions
          WHERE id = $1 OR id = (SELECT session_id FROM auth.refresh_tokens WHERE token_hash = $2))
         ORDER BY id FOR KEY SHARE",
    )
    .bind(session)
    .bind(refresh.map(sha256))
    .execute(&mut *tx)
    .await?;
    let ended: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE auth.sessions SET revoked_at = now(), revoke_reason = 'sign_out'
          WHERE revoked_at IS NULL AND (id = $1
             OR id = (SELECT session_id FROM auth.refresh_tokens WHERE token_hash = $2))
         RETURNING id, user_id",
    )
    .bind(session)
    .bind(refresh.map(sha256))
    .fetch_all(&mut *tx)
    .await?;
    for (id, user_id) in ended {
        let target = id.to_string();
        let target = Some(("session", target.as_str()));
        audit::record(
            &mut tx,
            Some(user_id),
            "session.signed_out",
            target,
            json!({}),
        )
        .await?;
    }
    tx.commit().await
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha256(text: &str) -> Vec<u8> {
    Sha256::digest(text).to_vec()
}
