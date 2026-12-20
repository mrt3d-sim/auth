//! The address that a person gives for themselves. A new one waits for the link that goes there: a mistyped one belongs
//! to a stranger, and an address is a way to new credentials. One of an administrator counts at once (`users.rs`).

use serde_json::json;
use sqlx::{PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    links::{self, Link},
    users::optional_email,
};
use crate::{
    access::{self, Change, Reason, Refusal},
    session::{new_code, sha256},
};

#[derive(sqlx::FromRow)]
pub struct Waiting {
    pub email: String,
    pub expires_at: OffsetDateTime,
}

/// What waits for this account. `code`: only with this link.
pub async fn waiting(
    db: impl PgExecutor<'_>,
    user: Uuid,
    code: Option<&str>,
) -> Result<Option<Waiting>, sqlx::Error> {
    sqlx::query_as(
        "SELECT email, expires_at FROM auth.pending_emails
          WHERE user_id = $1 AND ($2::bytea IS NULL OR code_hash = $2) AND expires_at > now()",
    )
    .bind(user)
    .bind(code.map(sha256))
    .fetch_optional(db)
    .await
}

pub async fn forget(db: &mut PgConnection, user: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM auth.pending_emails WHERE user_id = $1")
        .bind(user)
        .execute(db)
        .await?;
    Ok(())
}

/// Empty for none. That, or the address of now again, counts at once; the same one says that it is right, whoever set it.
/// Another one comes back, for `wait_for`. The proof that the account is theirs is for the caller.
pub async fn set_own(change: &mut Change, email: &str) -> Result<Option<String>, Refusal> {
    let email = optional_email(email)?;
    let old: Option<String> = sqlx::query_scalar("SELECT email FROM auth.users WHERE id = $1")
        .bind(change.actor.person.id)
        .fetch_one(&mut *change.db)
        .await?;
    if email.is_some() && email != old {
        return Ok(email);
    }
    save(change, email.as_deref()).await?;
    if let (None, Some(old)) = (email, old) {
        change.tell("address", old);
    }
    Ok(None)
}

/// The link for a new address, valid for one hour; an earlier one stops working. The old address hears of it, because
/// somebody else may have asked.
pub async fn wait_for(change: &mut Change, email: &str) -> Result<Link, Refusal> {
    let id = change.actor.person.id;
    let (taken, old): (bool, Option<String>) = sqlx::query_as(
        "SELECT EXISTS (SELECT FROM auth.users WHERE email = $2), email FROM auth.users WHERE id = $1",
    )
    .bind(id)
    .bind(email)
    .fetch_one(&mut *change.db)
    .await?;
    if taken {
        return Err(Reason::EmailTaken.into());
    }
    sqlx::query("DELETE FROM auth.pending_emails WHERE user_id = $1 OR expires_at <= now()")
        .bind(id)
        .execute(&mut *change.db)
        .await?;
    let (code, hash) = new_code()?;
    let expires_at = sqlx::query_scalar(
        "INSERT INTO auth.pending_emails (user_id, email, code_hash, expires_at)
         VALUES ($1, $2, $3, now() + interval '1 hour') RETURNING expires_at",
    )
    .bind(id)
    .bind(email)
    .bind(hash)
    .fetch_one(&mut *change.db)
    .await?;
    if let Some(old) = old {
        change.tell("asked", old);
    }
    Ok(Link { code, expires_at })
}

/// The message with this link did not go out. A newer request keeps its own.
pub async fn not_sent(pool: &PgPool, link: &Link) -> Result<(), sqlx::Error> {
    let mut tx = access::begin(pool).await?;
    sqlx::query("DELETE FROM auth.pending_emails WHERE code_hash = $1")
        .bind(sha256(&link.code))
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// `NotFound`: no address of this account waits for this link.
pub async fn confirm(change: &mut Change, code: &str) -> Result<(), Refusal> {
    let id = change.actor.person.id;
    let found = waiting(&mut *change.db, id, Some(code)).await?;
    let found = found.ok_or(Reason::NotFound)?;
    save(change, Some(&found.email)).await
}

async fn save(change: &mut Change, email: Option<&str>) -> Result<(), Refusal> {
    let id = change.actor.person.id;
    sqlx::query(
        "UPDATE auth.users SET email = $2, email_set_by = NULL, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(email)
    .execute(&mut *change.db)
    .await?;
    forget(&mut change.db, id).await?;
    // One may be on its way to the old address.
    links::revoke_setup(&mut change.db, id, false).await?;
    let target = id.to_string();
    let detail = json!({ "changed": ["email"] });
    Ok(change
        .record("user.updated", ("user", &target), detail)
        .await?)
}
