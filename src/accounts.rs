//! Accounts: who a person is, what they may do, and what the command line can change. The modules below hold what an
//! administrator changes.

pub mod linked;
pub mod links;
pub mod roles;
pub mod users;

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    App,
    access::{self, Change, Refusal},
    audit, hash,
    session::{self, Session, Which},
};

const MIN_PASSWORD: usize = 15;
const MAX_PASSWORD: usize = 256;

/// What a token and the pages need to know about an account.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Person {
    pub id: Uuid,
    pub login: String,
    pub display_name: String,
    pub security_version: i32,
    /// `<module>.<action>` of all roles together, sorted.
    pub permissions: Vec<String>,
}

/// The columns of a `Person`; `u` is `auth.users`. A macro, because a query is put together from literals.
macro_rules! person {
    () => {
        r#"u.id, u.login, u.display_name, u.security_version, ARRAY(
               SELECT DISTINCT p.permission_code COLLATE "C"
                 FROM auth.user_roles r JOIN auth.role_permissions p USING (role_code)
                WHERE r.user_id = u.id ORDER BY 1
           ) AS permissions"#
    };
}
pub(crate) use person;

impl Person {
    /// The admin is for anyone who may do more than control the simulation.
    pub fn uses_admin(&self) -> bool {
        self.permissions.iter().any(|code| code != "sim.control")
    }
}

/// Which rows of a list to read.
pub struct Slice {
    pub limit: i64,
    pub offset: i64,
}

/// As stored; `None` when no account can have this login.
pub fn normal_login(text: &str) -> Option<String> {
    let login = text.trim().to_ascii_lowercase();
    let valid = (1..=64).contains(&login.len())
        && login
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    valid.then_some(login)
}

fn normal_email(text: &str) -> Option<String> {
    let email = text.trim().to_lowercase();
    let (name, host) = email.split_once('@')?;
    let valid = !name.is_empty()
        && !host.is_empty()
        && !host.contains('@')
        && email.len() <= 254
        && !email.contains(|c: char| c.is_whitespace() || c.is_control());
    valid.then_some(email)
}

pub fn normal_name(text: &str) -> Option<String> {
    let name = text.trim();
    let valid = (1..=80).contains(&name.chars().count()) && !name.contains(char::is_control);
    valid.then(|| name.to_owned())
}

/// Whether this can be a new password.
pub fn fits(password: &str) -> bool {
    (MIN_PASSWORD..=MAX_PASSWORD).contains(&password.chars().count())
        && !password.contains(char::is_control)
}

async fn new_hash(password: String) -> Result<String, String> {
    if !fits(&password) {
        return Err(format!(
            "a password is one line of {MIN_PASSWORD} to {MAX_PASSWORD} characters"
        ));
    }
    hash::create(password).await
}

fn text(error: sqlx::Error) -> String {
    error.to_string()
}

pub struct NewAccount<'a> {
    pub login: &'a str,
    /// Empty: the login.
    pub display_name: &'a str,
    pub email: Option<&'a str>,
    pub roles: &'a [&'a str],
}

/// Adds an account on behalf of the command line and returns its login. The messages are for a person there.
pub async fn create(
    pool: &PgPool,
    new: NewAccount<'_>,
    password: String,
) -> Result<String, String> {
    let login = normal_login(new.login)
        .ok_or("a username is 1 to 64 letters (a-z), digits, dots, hyphens or underscores")?;
    let display_name = match new.display_name {
        "" => login.clone(),
        name => normal_name(name).ok_or("a name is 1 to 80 characters on one line")?,
    };
    let email = match new.email {
        None => None,
        Some(email) => Some(normal_email(email).ok_or("this is not an e-mail address")?),
    };
    if new.roles.is_empty() {
        return Err("an account needs at least one role".into());
    }
    let roles: Vec<String> = new.roles.iter().map(|role| role.to_string()).collect();
    let known: Vec<String> = sqlx::query_scalar("SELECT code FROM auth.roles ORDER BY code")
        .fetch_all(pool)
        .await
        .map_err(text)?;
    if let Some(role) = roles.iter().find(|role| !known.contains(role)) {
        let known = known.join(", ");
        return Err(format!("there is no role {role}; the roles are {known}"));
    }
    let hash = new_hash(password).await?;

    let creation = async {
        let mut tx = access::begin(pool).await?;
        let row = Row {
            login: &login,
            display_name: &display_name,
            email: email.as_deref(),
            email_set_by: None,
            hash: Some(&hash),
            google_sub: None,
            roles: &roles,
        };
        let id = insert(&mut tx, row, None).await?;
        created(&mut tx, None, id, json!({ "roles": roles })).await?;
        tx.commit().await?;
        Ok(())
    };
    match creation.await {
        Ok(()) => Ok(login),
        Err(Refusal::Rule(_)) => Err("another account has this username or e-mail address".into()),
        Err(Refusal::Database(error)) => Err(text(error)),
    }
}

/// Checked values for a new account.
struct Row<'a> {
    login: &'a str,
    display_name: &'a str,
    email: Option<&'a str>,
    /// The administrator who chose the address for them.
    email_set_by: Option<Uuid>,
    /// `None`: the person opens a set-up link first.
    hash: Option<&'a str>,
    google_sub: Option<&'a str>,
    roles: &'a [String],
}

/// Adds the account with its roles; the audit row is for the caller. The refusals are
/// `LoginTaken`, `EmailTaken` and a Google account that is taken.
async fn insert(
    db: &mut PgConnection,
    row: Row<'_>,
    assigned_by: Option<Uuid>,
) -> Result<Uuid, Refusal> {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO auth.users (login, display_name, email, credential_hash, google_sub, email_set_by)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(row.login)
    .bind(row.display_name)
    .bind(row.email)
    .bind(row.hash)
    .bind(row.google_sub)
    .bind(row.email_set_by)
    .fetch_one(&mut *db)
    .await?;
    sqlx::query(
        "INSERT INTO auth.user_roles (user_id, role_code, assigned_by)
         SELECT DISTINCT $1, unnest($2::text[]), $3",
    )
    .bind(id)
    .bind(row.roles)
    .bind(assigned_by)
    .execute(db)
    .await?;
    Ok(id)
}

async fn created(
    db: &mut PgConnection,
    actor: Option<Uuid>,
    id: Uuid,
    detail: serde_json::Value,
) -> Result<(), sqlx::Error> {
    let target = id.to_string();
    let target = Some(("user", target.as_str()));
    audit::record(db, actor, "user.created", target, detail).await
}

/// Gives an account new credentials on behalf of the command line, and ends what the old ones opened.
pub async fn set_credentials(pool: &PgPool, login: &str, password: String) -> Result<(), String> {
    let hash = new_hash(password).await?;
    let changed = async {
        let mut tx = access::begin(pool).await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM auth.users WHERE login = $1 AND status <> 'deleted'",
        )
        .bind(normal_login(login))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = id else { return Ok(false) };
        replace_credentials(&mut tx, id, &hash, None).await?;
        tx.commit().await?;
        Ok(true)
    };
    match changed.await.map_err(text)? {
        true => Ok(()),
        false => Err("there is no such account".into()),
    }
}

/// Stores new credentials and ends what the old ones opened: every session, and an open link that could replace the
/// new ones again.
async fn replace_credentials(
    db: &mut PgConnection,
    id: Uuid,
    hash: &str,
    actor: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth.users
            SET credential_hash = $2, security_version = security_version + 1, updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(hash)
    .execute(&mut *db)
    .await?;
    session::revoke(db, id, Which::All, "credentials_changed").await?;
    links::revoke_setup(db, id, false).await?;
    let target = id.to_string();
    let target = Some(("user", target.as_str()));
    audit::record(db, actor, "user.credentials_changed", target, json!({})).await
}

/// New credentials that a person chose while signed in, and knew the old ones for. `old_hash`: `None` when there were
/// none. Every session ends; the browser in front of them gets the new one. `None`: the old ones changed since they
/// were checked.
pub async fn change_credentials(
    app: &App,
    session: Uuid,
    old_hash: Option<&str>,
    new_hash: &str,
    user_agent: Option<&str>,
) -> Result<Option<Session>, Refusal> {
    let mut change = Change::begin(app, session).await?;
    let id = change.actor.person.id;
    let same: bool = sqlx::query_scalar(
        "SELECT credential_hash IS NOT DISTINCT FROM $2 FROM auth.users WHERE id = $1",
    )
    .bind(id)
    .bind(old_hash)
    .fetch_one(&mut *change.db)
    .await?;
    if !same {
        return Ok(None);
    }
    replace_credentials(&mut change.db, id, new_hash, Some(id)).await?;
    let session = session::open(&mut change.db, id, None, "credentials", user_agent).await?;
    change.commit().await?;
    Ok(session)
}

#[derive(Debug, PartialEq)]
pub struct Imported {
    pub copied: Vec<String>,
    /// Logins that `auth` has already; nothing about them changes.
    pub skipped: Vec<String>,
}

/// Copies the accounts of `cms` with their roles. `cms.users` is only read.
pub async fn import_cms(pool: &PgPool) -> Result<Imported, String> {
    let import = async {
        let mut tx = pool.begin().await?;
        let there: bool = sqlx::query_scalar("SELECT to_regclass('cms.users') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
        if !there {
            return Ok(None);
        }
        let copied: Vec<(Uuid, String)> = sqlx::query_as(
            "INSERT INTO auth.users (login, display_name, credential_hash, created_at)
             SELECT login, login, hash, created_at FROM cms.users ORDER BY id
             ON CONFLICT (login) DO NOTHING RETURNING id, login",
        )
        .fetch_all(&mut *tx)
        .await?;
        for (id, login) in &copied {
            let role: String = sqlx::query_scalar(
                "INSERT INTO auth.user_roles (user_id, role_code)
                 SELECT $1, role FROM cms.users WHERE login = $2 RETURNING role_code",
            )
            .bind(id)
            .bind(login)
            .fetch_one(&mut *tx)
            .await?;
            let target = id.to_string();
            let target = Some(("user", target.as_str()));
            let detail = json!({ "from": "cms", "roles": [role] });
            audit::record(&mut tx, None, "user.imported", target, detail).await?;
        }
        let copied: Vec<_> = copied.into_iter().map(|(_, login)| login).collect();
        let skipped = sqlx::query_scalar(
            "SELECT login FROM cms.users WHERE login <> ALL ($1::text[]) ORDER BY id",
        )
        .bind(&copied)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(Imported { copied, skipped }))
    };
    import
        .await
        .map_err(text)?
        .ok_or_else(|| "this database has no table cms.users".into())
}

/// Opens a session for a token of the command line; it ends with the token. Only an active account gets one.
pub async fn for_token(
    pool: &PgPool,
    login: &str,
) -> Result<(Person, Uuid, OffsetDateTime), String> {
    let open = async {
        let mut tx = pool.begin().await?;
        let login = normal_login(login);
        // In its own statement, as in `session::open`.
        sqlx::query("SELECT FROM auth.users WHERE login = $1 FOR UPDATE")
            .bind(&login)
            .execute(&mut *tx)
            .await?;
        let person: Option<Person> = sqlx::query_as(concat!(
            "SELECT ",
            person!(),
            " FROM auth.users u WHERE u.login = $1 AND u.status = 'active'"
        ))
        .bind(login)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(person) = person else {
            return Ok(None);
        };
        let (session, ends) =
            session::insert(&mut tx, person.id, "command_line", "10 minutes", None).await?;
        let target = person.id.to_string();
        let target = Some(("user", target.as_str()));
        audit::record(&mut tx, None, "token.minted", target, json!({})).await?;
        tx.commit().await?;
        Ok(Some((person, session, ends)))
    };
    open.await
        .map_err(text)?
        .ok_or_else(|| "there is no active account with this username".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins() {
        assert_eq!(normal_login(" Dida.P ").as_deref(), Some("dida.p"));
        for text in ["", " ", "a b", "a\0", "é", &"x".repeat(65)] {
            assert_eq!(normal_login(text), None, "{text:?}");
        }
    }

    #[test]
    fn emails_and_names() {
        assert_eq!(
            normal_email(" A@Example.org ").as_deref(),
            Some("a@example.org")
        );
        let long = format!("{}@b", "a".repeat(253));
        for text in ["", "a", "@b", "a@", "a@b@c", "a b@c", "a@b\nc", &long] {
            assert_eq!(normal_email(text), None, "{text:?}");
        }
        assert_eq!(normal_name(" Dida P ").as_deref(), Some("Dida P"));
        for text in [" ", "a\nb", &"x".repeat(81)] {
            assert_eq!(normal_name(text), None, "{text:?}");
        }
    }
}
