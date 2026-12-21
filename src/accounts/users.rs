//! What an administrator sees and changes about accounts.

use serde_json::json;
use sqlx::{AssertSqlSafe, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    Person, Row, Slice, created, email, insert, links,
    links::{Link, SETUP_HOURS},
    normal_email, normal_login, normal_name, person,
};
use crate::{
    access::{self, Actor, Change, Reason, Refusal},
    events::Event,
    session::{self, Which},
};

#[derive(sqlx::FromRow)]
pub struct User {
    #[sqlx(flatten)]
    pub person: Person,
    pub email: Option<String>,
    /// `active`, `disabled` or `deleted`.
    pub status: String,
    pub credentials_set: bool,
    pub google_linked: bool,
    /// A GitHub noreply address for the commits of what the person publishes.
    pub commit_email: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_sign_in_at: Option<OffsetDateTime>,
}

/// The columns of a `User`; `u` is `auth.users`.
macro_rules! user {
    () => {
        concat!(
            person!(),
            r#", u.email, u.status, u.credential_hash IS NOT NULL AS credentials_set,
               u.google_sub IS NOT NULL AS google_linked, u.commit_email, u.created_at, u.last_sign_in_at"#
        )
    };
}

/// An id from outside; one that is none belongs to nobody.
fn id_of(text: &str) -> Result<Uuid, Reason> {
    Uuid::try_parse(text).map_err(|_| Reason::NotFound)
}

async fn find(db: impl PgExecutor<'_>, id: Uuid) -> Result<User, Refusal> {
    let user = sqlx::query_as(concat!(
        "SELECT ",
        user!(),
        " FROM auth.users u WHERE u.id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(user.ok_or(Reason::NotFound)?)
}

/// The account that a change is about, with the rule that the acting person may manage it.
async fn managed(change: &mut Change, id: Uuid) -> Result<User, Refusal> {
    let user = find(&mut *change.db, id).await?;
    change.actor.manages(&user.person)?;
    Ok(user)
}

pub struct Filter {
    pub query: String,
    /// `None`: active and disabled accounts.
    pub status: Option<&'static str>,
    /// Empty: any role.
    pub role: String,
}

/// `order` is SQL of the caller and never text from outside.
pub async fn list(
    db: &mut PgConnection,
    actor: &Actor,
    filter: Filter,
    order: &'static str,
    slice: Slice,
) -> Result<(Vec<User>, i64), Refusal> {
    actor.needs("users.view")?;
    if !filter.role.is_empty() {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM auth.roles WHERE code = $1)")
                .bind(&filter.role)
                .fetch_one(&mut *db)
                .await?;
        if !known {
            return Err(Reason::UnknownRole.into());
        }
    }
    const WHERE: &str = "FROM auth.users u
        WHERE (position(lower($1) IN u.login) > 0 OR position(lower($1) IN lower(u.display_name)) > 0
               OR position(lower($1) IN u.email) > 0)
          AND CASE WHEN $2::text IS NULL THEN u.status <> 'deleted' ELSE u.status = $2 END
          AND ($3 = '' OR EXISTS (SELECT FROM auth.user_roles r WHERE r.user_id = u.id AND r.role_code = $3))";
    let total = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) {WHERE}")))
        .bind(&filter.query)
        .bind(filter.status)
        .bind(&filter.role)
        .fetch_one(&mut *db)
        .await?;
    let columns = user!();
    let sql = format!("SELECT {columns} {WHERE} ORDER BY {order}, u.login LIMIT $4 OFFSET $5");
    let users = sqlx::query_as(AssertSqlSafe(sql))
        .bind(&filter.query)
        .bind(filter.status)
        .bind(&filter.role)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(db)
        .await?;
    Ok((users, total))
}

pub async fn get(db: &mut PgConnection, actor: &Actor, id: &str) -> Result<User, Refusal> {
    let id = id_of(id)?;
    actor.needs_for(id, "users.view")?;
    find(db, id).await
}

pub struct NewUser {
    pub login: String,
    pub display_name: String,
    pub email: String,
    pub roles: Vec<String>,
}

/// Empty for none.
pub fn optional_email(text: &str) -> Result<Option<String>, Reason> {
    match text.trim() {
        "" => Ok(None),
        text => Ok(Some(normal_email(text).ok_or(Reason::InvalidEmail)?)),
    }
}

/// Empty for none; otherwise only a GitHub noreply address: `<id>+<login>@users.noreply.github.com` or
/// `<login>@users.noreply.github.com`, so that no mailbox of a person reaches a public repo.
pub fn commit_email(text: &str) -> Result<Option<String>, Reason> {
    let text = text.trim().to_lowercase();
    if text.is_empty() {
        return Ok(None);
    }
    let name = text
        .strip_suffix("@users.noreply.github.com")
        .ok_or(Reason::InvalidEmail)?;
    let login = match name.split_once('+') {
        Some((id, login))
            if (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            login
        }
        Some(_) => return Err(Reason::InvalidEmail),
        None => name,
    };
    // A GitHub login: letters, digits and single hyphens inside, at most 39.
    let fine = (1..=39).contains(&login.len())
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !login.starts_with('-')
        && !login.ends_with('-')
        && !login.contains("--");
    if fine {
        Ok(Some(text))
    } else {
        Err(Reason::InvalidEmail)
    }
}

/// One's own, on the account page.
pub async fn set_commit_email(change: &mut Change, email: Option<&str>) -> Result<(), Refusal> {
    let id = change.actor.person.id;
    let changed = sqlx::query(
        "UPDATE auth.users SET commit_email = $2, updated_at = now()
          WHERE id = $1 AND commit_email IS DISTINCT FROM $2",
    )
    .bind(id)
    .bind(email)
    .execute(&mut *change.db)
    .await?;
    if changed.rows_affected() > 0 {
        let detail = json!({ "changed": ["commit_email"] });
        change
            .record("user.updated", ("user", &id.to_string()), detail)
            .await?;
    }
    Ok(())
}

/// The account cannot sign in before its person used the link.
pub async fn create(change: &mut Change, new: NewUser) -> Result<(User, Link), Refusal> {
    change.actor.needs("users.create")?;
    change.actor.needs("users.assign_roles")?;
    let login = normal_login(&new.login).ok_or(Reason::InvalidLogin)?;
    let display_name = normal_name(&new.display_name).ok_or(Reason::InvalidDisplayName)?;
    let email = optional_email(&new.email)?;
    change.actor.gives_roles(&mut change.db, &new.roles).await?;
    let actor = Some(change.actor.person.id);
    let row = Row {
        login: &login,
        display_name: &display_name,
        email: email.as_deref(),
        email_set_by: actor,
        hash: None,
        google_sub: None,
        roles: &new.roles,
    };
    let id = insert(&mut change.db, row, actor).await?;
    created(&mut change.db, actor, id, json!({ "roles": new.roles })).await?;
    let link = links::new_setup(&mut change.db, id, actor, SETUP_HOURS).await?;
    Ok((find(&mut *change.db, id).await?, link))
}

/// `email`: `None` leaves it as it is.
pub async fn update(
    change: &mut Change,
    id: &str,
    display_name: &str,
    email: Option<&str>,
) -> Result<User, Refusal> {
    let id = id_of(id)?;
    change.actor.needs_for(id, "users.update")?;
    let user = managed(change, id).await?;
    if user.status == "deleted" {
        return Err(Reason::NotActive.into());
    }
    let display_name = normal_name(display_name).ok_or(Reason::InvalidDisplayName)?;
    let email = match email {
        Some(email) => optional_email(email)?,
        None => user.email.clone(),
    };
    let mut changed = Vec::new();
    if display_name != user.person.display_name {
        changed.push("display_name");
    }
    if email != user.email {
        // An open session alone would otherwise become new credentials, by way of `/forgot`.
        change.actor.is_not(id)?;
        changed.push("email");
    }
    if changed.is_empty() {
        return Ok(user);
    }
    sqlx::query(
        "UPDATE auth.users
            SET display_name = $2, email = $3, updated_at = now(),
                email_set_by = CASE WHEN email IS NOT DISTINCT FROM $3 THEN email_set_by ELSE $4 END
          WHERE id = $1",
    )
    .bind(id)
    .bind(display_name)
    .bind(email)
    .bind(change.actor.person.id)
    .execute(&mut *change.db)
    .await?;
    if changed.contains(&"email") {
        // One may be on its way to the old address.
        links::revoke_setup(&mut change.db, id, false).await?;
        email::forget(&mut change.db, id).await?;
        if let Some(old) = user.email {
            change.tell_of("address", old, user.person.login);
        }
    }
    let detail = json!({ "changed": changed });
    let target = id.to_string();
    change
        .record("user.updated", ("user", &target), detail)
        .await?;
    find(&mut *change.db, id).await
}

pub async fn set_roles(change: &mut Change, id: &str, roles: &[String]) -> Result<User, Refusal> {
    change.actor.needs("users.assign_roles")?;
    let id = id_of(id)?;
    let user = managed(change, id).await?;
    if user.status == "deleted" {
        return Err(Reason::NotActive.into());
    }
    change.actor.gives_roles(&mut change.db, roles).await?;
    let mut added: Vec<_> = roles
        .iter()
        .filter(|r| !user.person.roles.contains(r))
        .collect();
    added.sort();
    added.dedup();
    let removed: Vec<_> = user
        .person
        .roles
        .iter()
        .filter(|r| !roles.contains(r))
        .collect();
    if added.is_empty() && removed.is_empty() {
        return Ok(user);
    }
    // By difference and the new ones first: with no role for a moment, the last owner would be refused.
    sqlx::query(
        "INSERT INTO auth.user_roles (user_id, role_code, assigned_by) SELECT $1, unnest($2::text[]), $3",
    )
    .bind(id)
    .bind(&added)
    .bind(change.actor.person.id)
    .execute(&mut *change.db)
    .await?;
    sqlx::query("DELETE FROM auth.user_roles WHERE user_id = $1 AND role_code = ANY ($2)")
        .bind(id)
        .bind(&removed)
        .execute(&mut *change.db)
        .await?;
    let version = sqlx::query_scalar(
        "UPDATE auth.users SET security_version = security_version + 1, updated_at = now()
          WHERE id = $1 RETURNING security_version",
    )
    .bind(id)
    .fetch_one(&mut *change.db)
    .await?;
    change.announce(Event::new("user.roles_changed", id, version));
    let detail = json!({ "added": added, "removed": removed });
    let target = id.to_string();
    change
        .record("user.roles_changed", ("user", &target), detail)
        .await?;
    find(&mut *change.db, id).await
}

/// The account comes without its address when no message may go there.
pub async fn new_setup_link(change: &mut Change, id: &str) -> Result<(User, Link), Refusal> {
    change.actor.needs("users.update")?;
    let id = id_of(id)?;
    change.actor.is_not(id)?;
    let mut user = managed(change, id).await?;
    if user.status != "active" {
        return Err(Reason::NotActive.into());
    }
    let actor = Some(change.actor.person.id);
    let link = links::new_setup(&mut change.db, id, actor, SETUP_HOURS).await?;
    let set_by = sqlx::query_scalar("SELECT email_set_by FROM auth.users WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *change.db)
        .await?;
    let gives = &user.person.permissions;
    if !access::could_do(&mut change.db, set_by, links::MAKERS, gives).await? {
        // No message, as from `/forgot`; the administrator hands the link over.
        user.email = None;
    }
    Ok((user, link))
}

pub async fn disable(change: &mut Change, id: &str) -> Result<User, Refusal> {
    change.actor.needs("users.update")?;
    let id = id_of(id)?;
    change.actor.is_not(id)?;
    let user = managed(change, id).await?;
    match &*user.status {
        "active" => {}
        "disabled" => return Ok(user),
        _ => return Err(Reason::NotActive.into()),
    }
    set_status(change, id, "disabled").await?;
    session::revoke(&mut change.db, id, Which::All, "disabled").await?;
    links::revoke_setup(&mut change.db, id, false).await?;
    email::forget(&mut change.db, id).await?;
    links::revoke_made_by(change, id).await?;
    find(&mut *change.db, id).await
}

pub async fn enable(change: &mut Change, id: &str) -> Result<User, Refusal> {
    change.actor.needs("users.update")?;
    let id = id_of(id)?;
    let user = managed(change, id).await?;
    match &*user.status {
        "active" => return Ok(user),
        "disabled" => {}
        _ => return Err(Reason::NotActive.into()),
    }
    set_status(change, id, "active").await?;
    find(&mut *change.db, id).await
}

/// Id and login stay, so that the login is never given to someone else. Nothing personal does.
pub async fn delete(change: &mut Change, id: &str) -> Result<User, Refusal> {
    change.actor.needs("users.delete")?;
    let id = id_of(id)?;
    change.actor.is_not(id)?;
    let user = managed(change, id).await?;
    if user.status == "deleted" {
        return Ok(user);
    }
    set_status(change, id, "deleted").await?;
    sqlx::query("DELETE FROM auth.user_roles WHERE user_id = $1")
        .bind(id)
        .execute(&mut *change.db)
        .await?;
    sqlx::query("DELETE FROM auth.avatars WHERE user_id = $1")
        .bind(id)
        .execute(&mut *change.db)
        .await?;
    session::revoke(&mut change.db, id, Which::All, "deleted").await?;
    links::revoke_setup(&mut change.db, id, false).await?;
    email::forget(&mut change.db, id).await?;
    links::revoke_made_by(change, id).await?;
    find(&mut *change.db, id).await
}

/// With the new security version and the audit row `user.<what happened>`.
async fn set_status(change: &mut Change, id: Uuid, status: &str) -> Result<(), sqlx::Error> {
    let version = sqlx::query_scalar(
        "UPDATE auth.users
            SET status = $2, security_version = security_version + 1, updated_at = now(),
                display_name = CASE WHEN $2 = 'deleted' THEN login ELSE display_name END,
                email = CASE WHEN $2 = 'deleted' THEN NULL ELSE email END,
                email_set_by = CASE WHEN $2 = 'deleted' THEN NULL ELSE email_set_by END,
                credential_hash = CASE WHEN $2 = 'deleted' THEN NULL ELSE credential_hash END,
                google_sub = CASE WHEN $2 = 'deleted' THEN NULL ELSE google_sub END,
                commit_email = CASE WHEN $2 = 'deleted' THEN NULL ELSE commit_email END
          WHERE id = $1 RETURNING security_version",
    )
    .bind(id)
    .bind(status)
    .fetch_one(&mut *change.db)
    .await?;
    let action = match status {
        "active" => "user.enabled",
        "disabled" => "user.disabled",
        _ => "user.deleted",
    };
    // The sessions of an enabled account ended long ago, so the others have nothing to forget.
    if status != "active" {
        change.announce(Event::new(action, id, version));
    }
    let target = id.to_string();
    change.record(action, ("user", &target), json!({})).await
}

pub async fn sessions(
    db: &mut PgConnection,
    actor: &Actor,
    id: &str,
) -> Result<Vec<session::Listed>, Refusal> {
    let user = get(db, actor, id).await?;
    Ok(session::list(db, user.person.id).await?)
}

/// `session`: empty for all of them. Returns how many ended.
pub async fn revoke_sessions(change: &mut Change, id: &str, session: &str) -> Result<u64, Refusal> {
    let id = id_of(id)?;
    change.actor.needs_for(id, "users.update")?;
    managed(change, id).await?;
    let which = match session {
        "" => Which::All,
        text => {
            let session = id_of(text)?;
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM auth.sessions WHERE id = $1 AND user_id = $2)",
            )
            .bind(session)
            .bind(id)
            .fetch_one(&mut *change.db)
            .await?;
            if !known {
                return Err(Reason::NotFound.into());
            }
            Which::One(session)
        }
    };
    end_sessions(change, id, which).await
}

/// With the event and the audit row, when any ended.
pub async fn end_sessions(change: &mut Change, id: Uuid, which: Which) -> Result<u64, Refusal> {
    let own = id == change.actor.person.id;
    let reason = if own { "sign_out" } else { "admin" };
    let ended = session::end_from_outside(&mut change.db, id, which, reason).await?;
    let Some((ended, event)) = ended else {
        return Ok(0);
    };
    change.announce(event);
    let target = id.to_string();
    let detail = json!({ "sessions": ended });
    change
        .record("session.revoked", ("user", &target), detail)
        .await?;
    Ok(ended)
}

#[cfg(test)]
mod tests {
    use super::commit_email;

    #[test]
    fn only_github_noreply_addresses_for_commits() {
        for (text, kept) in [
            ("", None),
            ("  ", None),
            (
                "12345+sample-p@users.noreply.github.com",
                Some("12345+sample-p@users.noreply.github.com"),
            ),
            (
                " Sample-P@Users.Noreply.GitHub.com ",
                Some("sample-p@users.noreply.github.com"),
            ),
        ] {
            assert_eq!(
                commit_email(text).ok(),
                Some(kept.map(Into::into)),
                "{text:?}"
            );
        }
        for text in [
            "sample@example.org",
            "sample@gmail.com",
            "sample@noreply.github.com",
            "sample@users.noreply.github.com.example.org",
            "a+b+c@users.noreply.github.com",
            "x1+sample@users.noreply.github.com",
            "+sample@users.noreply.github.com",
            "12345+@users.noreply.github.com",
            "-sample@users.noreply.github.com",
            "sample-@users.noreply.github.com",
            "sa--mple@users.noreply.github.com",
            "sa_mple@users.noreply.github.com",
            "sa mple@users.noreply.github.com",
            &format!("{}@users.noreply.github.com", "a".repeat(40)),
        ] {
            assert!(commit_email(text).is_err(), "{text:?}");
        }
    }
}
