//! The audit log: one row for every sign-in and every change to accounts. Data, not logs; the request id joins them.

use serde_json::Value;
use sqlx::{AssertSqlSafe, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    access::{Actor, Reason, Refusal},
    accounts::Slice,
    log::current_request_id,
};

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

#[derive(sqlx::FromRow)]
pub struct Event {
    pub id: i64,
    pub at: OffsetDateTime,
    pub actor: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    /// The login or the role code of the target; a session has no name.
    pub target_label: Option<String>,
    pub request_id: Option<String>,
    pub detail: Value,
}

const EVENTS: &str = "SELECT a.id, a.at, u.login AS actor, a.action, a.target_type, a.target_id, a.request_id, a.detail,
        CASE a.target_type WHEN 'role' THEN a.target_id
             WHEN 'user' THEN (SELECT t.login FROM auth.users t WHERE t.id = a.target_id::uuid)
             WHEN 'invitation' THEN (SELECT i.login FROM auth.invitations i WHERE i.id = a.target_id::uuid)
        END AS target_label
   FROM auth.audit_log a LEFT JOIN auth.users u ON u.id = a.actor_id";

pub struct Filter {
    /// The start of an action; empty: every one.
    pub action: String,
    /// Empty: anyone.
    pub actor: String,
    pub since: Option<OffsetDateTime>,
    /// Not included.
    pub until: Option<OffsetDateTime>,
    pub ascending: bool,
}

pub async fn list(
    db: &mut PgConnection,
    actor: &Actor,
    filter: Filter,
    slice: Slice,
) -> Result<(Vec<Event>, i64), Refusal> {
    actor.needs("audit.view")?;
    const WHERE: &str = "WHERE starts_with(a.action, $1) AND ($2 = '' OR u.login = $2)
        AND ($3 IS NULL OR a.at >= $3) AND ($4 IS NULL OR a.at < $4)";
    let total = format!("SELECT count(*) FROM ({EVENTS} {WHERE}) all_of_them");
    let total = sqlx::query_scalar(AssertSqlSafe(total))
        .bind(&filter.action)
        .bind(&filter.actor)
        .bind(filter.since)
        .bind(filter.until)
        .fetch_one(&mut *db)
        .await?;
    let way = if filter.ascending { "ASC" } else { "DESC" };
    let sql = format!("{EVENTS} {WHERE} ORDER BY a.at {way}, a.id {way} LIMIT $5 OFFSET $6");
    let events = sqlx::query_as(AssertSqlSafe(sql))
        .bind(&filter.action)
        .bind(&filter.actor)
        .bind(filter.since)
        .bind(filter.until)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(db)
        .await?;
    Ok((events, total))
}

pub async fn get(db: &mut PgConnection, actor: &Actor, id: i64) -> Result<Event, Refusal> {
    actor.needs("audit.view")?;
    let found = sqlx::query_as(AssertSqlSafe(format!("{EVENTS} WHERE a.id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(found.ok_or(Reason::NotFound)?)
}
