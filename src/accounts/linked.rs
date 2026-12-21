//! The Google account of a person: one `sub` per account, and one account per `sub`.

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    App,
    access::{Change, Reason, Refusal},
    audit, avatars,
    events::Event,
    google::Proof,
    session::{self, Session, Which},
};

/// Opens a session for the active account with this Google account. `None`: there is none.
pub async fn sign_in(
    pool: &PgPool,
    sub: &str,
    user_agent: Option<&str>,
) -> Result<Option<Session>, Refusal> {
    let mut tx = pool.begin().await?;
    // The lock makes it wait for an unlinking that is under way, and the other way round.
    let user: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM auth.users WHERE google_sub = $1 AND status = 'active' FOR UPDATE",
    )
    .bind(sub)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user) = user else { return Ok(None) };
    let session = session::open(&mut tx, user, None, "google", user_agent).await?;
    tx.commit().await?;
    Ok(session)
}

/// `None` takes the link away. Refused when the Google account belongs to somebody else here.
async fn set(change: &mut Change, sub: Option<&str>) -> Result<(), sqlx::Error> {
    let user = change.actor.person.id;
    let version = sqlx::query_scalar(
        "UPDATE auth.users
            SET google_sub = $2, security_version = security_version + 1, updated_at = now()
          WHERE id = $1 RETURNING security_version",
    )
    .bind(user)
    .bind(sub)
    .fetch_one(&mut *change.db)
    .await?;
    change.announce(Event::new("user.credentials_changed", user, version));
    record(&mut change.db, user, sub.is_some()).await
}

pub(super) async fn record(
    db: &mut PgConnection,
    user: Uuid,
    linked: bool,
) -> Result<(), sqlx::Error> {
    let action = match linked {
        true => "user.google_linked",
        false => "user.google_unlinked",
    };
    let target = user.to_string();
    let target = Some(("user", target.as_str()));
    audit::record(db, Some(user), action, target, json!({})).await
}

/// Whether the account of a session has own credentials, and a Google account.
async fn ways(change: &mut Change) -> Result<(bool, bool), sqlx::Error> {
    sqlx::query_as(
        "SELECT credential_hash IS NOT NULL, google_sub IS NOT NULL FROM auth.users WHERE id = $1",
    )
    .bind(change.actor.person.id)
    .fetch_one(&mut *change.db)
    .await
}

/// New credentials end the session of a proof, so one that still works is about the credentials of now.
pub async fn link(app: &App, proof: Proof, sub: &str) -> Result<(), Refusal> {
    let mut change = Change::begin(app, proof.session).await?;
    let user = change.actor.person.id;
    if user != proof.user {
        return Err(Reason::SessionEnded.into());
    }
    // One at a time: the old one has to be unlinked first, which ends the sessions it opened.
    if let (_, true) = ways(&mut change).await? {
        return Err(Reason::Google("google_second").into());
    }
    set(&mut change, Some(sub)).await?;
    change.commit().await
}

/// Refused when it is the last way in. Ends every other session, because Google may have opened it.
pub async fn unlink(app: &App, session: Uuid) -> Result<(), Refusal> {
    let mut change = Change::begin(app, session).await?;
    let user = change.actor.person.id;
    match ways(&mut change).await? {
        (_, false) => return Ok(()),
        (false, true) => return Err(Reason::Google("google_last").into()),
        (true, true) => {}
    }
    set(&mut change, None).await?;
    // The uploaded picture, if any, is shown again.
    avatars::remove(&mut change.db, user, "google").await?;
    let others = Which::AllBut(session);
    session::revoke(&mut change.db, user, others, "credentials_changed").await?;
    change.commit().await
}
