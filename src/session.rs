//! Sessions and their refresh tokens: each token works once, and one that comes back late ends the session.

use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    accounts::{Person, person},
    audit,
    limit::Limiter,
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
    // After its last day a session has no use any more, not even to notice a copied token.
    sqlx::query(
        "DELETE FROM auth.sessions WHERE id IN
         (SELECT id FROM auth.sessions WHERE expires_at < now() FOR UPDATE SKIP LOCKED)",
    )
    .execute(pool)
    .await?;
    let mut tx = pool.begin().await?;
    // Waits for a change of the account that is under way, so no session of the old credentials survives it.
    let person: Option<Person> = sqlx::query_as(concat!(
        "UPDATE auth.users u SET last_sign_in_at = now()
          WHERE u.id = $1 AND u.credential_hash = $2 AND u.status = 'active' RETURNING ",
        person!()
    ))
    .bind(user_id)
    .bind(hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(person) = person else {
        return Ok(None);
    };
    let user_agent: Option<String> = user_agent.map(|text| text.chars().take(200).collect());
    let (id, expires_at): (Uuid, OffsetDateTime) = sqlx::query_as(
        "INSERT INTO auth.sessions (user_id, method, expires_at, user_agent)
         VALUES ($1, 'credentials', now() + interval '7 days', $2) RETURNING id, expires_at",
    )
    .bind(user_id)
    .bind(user_agent)
    .fetch_one(&mut *tx)
    .await?;
    let refresh = issue(&mut tx, id).await?;
    let target = id.to_string();
    let target = Some(("session", target.as_str()));
    let detail = json!({ "method": "credentials" });
    audit::record(&mut tx, Some(user_id), "session.signed_in", target, detail).await?;
    tx.commit().await?;
    Ok(Some(Session {
        id,
        expires_at,
        refresh,
        person,
    }))
}

async fn issue(db: &mut PgConnection, session: Uuid) -> Result<String, sqlx::Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| sqlx::Error::Io(error.into()))?;
    let token = hex(&bytes);
    sqlx::query("INSERT INTO auth.refresh_tokens (token_hash, session_id) VALUES ($1, $2)")
        .bind(sha256(&token))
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
pub async fn refresh(
    pool: &PgPool,
    limiter: &Limiter,
    token: &str,
) -> Result<Refreshed, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Found {
        id: Uuid,
        user_id: Uuid,
        expires_at: OffsetDateTime,
        alive: bool,
        reused: bool,
    }

    let hash = sha256(token);
    let mut tx = pool.begin().await?;
    // The lock makes two tabs wait for each other, and for a sign-out.
    let found: Option<Found> = sqlx::query_as(concat!(
        "SELECT s.id, s.user_id, s.expires_at, ",
        alive!(),
        " AS alive, coalesce(t.used_at < now() - interval '10 seconds', false) AS reused
           FROM auth.refresh_tokens t JOIN auth.sessions s ON s.id = t.session_id
          WHERE t.token_hash = $1 FOR UPDATE OF t, s"
    ))
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    let id = found.as_ref().map(|found| found.id.to_string());
    if !limiter.take_refresh(id.as_deref()) {
        return Ok(Refreshed::Limited);
    }
    let Some(found) = found.filter(|found| found.alive) else {
        return Ok(Refreshed::Ended);
    };
    if found.reused {
        sqlx::query(
            "UPDATE auth.sessions SET revoked_at = now(), revoke_reason = 'reuse' WHERE id = $1",
        )
        .bind(found.id)
        .execute(&mut *tx)
        .await?;
        // Who sent it is not known: the person, or somebody with a copy.
        let target = id.as_deref().map(|id| ("session", id));
        let detail = json!({ "user_id": found.user_id });
        audit::record(&mut tx, None, "session.reused", target, detail).await?;
        tx.commit().await?;
        tracing::warn!(user = %found.user_id, "a refresh token came back, so its session ended");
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

/// The person of a session that has not ended.
pub async fn person_of(pool: &PgPool, session: Uuid) -> Result<Option<Person>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        person!(),
        " FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id
          WHERE s.id = $1 AND u.status = 'active' AND ",
        alive!()
    ))
    .bind(session)
    .fetch_optional(pool)
    .await
}

/// Ends the session of either token. Nothing happens when it has ended already.
pub async fn end(
    pool: &PgPool,
    session: Option<Uuid>,
    refresh: Option<&str>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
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
