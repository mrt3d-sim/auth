//! The audit log: one row for every sign-in and every change to accounts. Data, not logs; the request id joins them.

use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::log::current_request_id;

/// `actor`: none for the command line, or for a sign-in attempt that named no account. `target`: its type and id.
/// Never put credentials, a code, a token or an e-mail address into `detail`.
pub async fn record(
    db: &mut PgConnection,
    actor: Option<Uuid>,
    action: &str,
    target: Option<(&str, &str)>,
    detail: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth.audit_log (actor_id, action, target_type, target_id, request_id, detail)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(actor)
    .bind(action)
    .bind(target.map(|(kind, _)| kind))
    .bind(target.map(|(_, id)| id))
    .bind(current_request_id())
    .bind(detail)
    .execute(db)
    .await?;
    Ok(())
}
