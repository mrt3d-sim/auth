//! Accounts: who a person is, what they may do, and what the command line can change. The modules below hold what an
//! administrator changes.

pub mod email;
pub mod linked;
pub mod links;
pub mod roles;
pub mod users;

use std::collections::BTreeSet;

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    App,
    access::{self, Change, Refusal},
    audit,
    events::Event,
    hash,
    session::{self, Session, Which},
};

/// For an account and for an invitation: the access token names them and has to fit in a cookie.
const MAX_ROLES: usize = 32;
const MIN_PASSWORD: usize = 15;
const MAX_PASSWORD: usize = 256;

/// What a token and the pages need to know about an account.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Person {
    pub id: Uuid,
    pub login: String,
    pub display_name: String,
    pub security_version: i32,
    /// Codes, sorted. For display; what a person may do stands in `permissions`.
    pub roles: Vec<String>,
    /// `<module>.<action>` of all roles together, sorted.
    pub permissions: Vec<String>,
    /// The file name of the picture below `/avatars/`: the one from Google before an uploaded one.
    pub avatar: Option<String>,
}

/// The columns of a `Person`; `u` is `auth.users`. A macro, because a query is put together from literals.
macro_rules! person {
    () => {
        r#"u.id, u.login, u.display_name, u.security_version, ARRAY(
               SELECT r.role_code COLLATE "C" FROM auth.user_roles r WHERE r.user_id = u.id ORDER BY 1
           ) AS roles, ARRAY(
               SELECT DISTINCT p.permission_code COLLATE "C"
                 FROM auth.user_roles r JOIN auth.role_permissions p USING (role_code)
                WHERE r.user_id = u.id ORDER BY 1
           ) AS permissions, (
               SELECT a.id || '.jpg' FROM auth.avatars a WHERE a.user_id = u.id ORDER BY a.source = 'google' DESC LIMIT 1
           ) AS avatar"#
    };
}
pub(crate) use person;

impl Person {
    /// The admin is for anyone who may do more than control the simulation.
    pub fn uses_admin(&self) -> bool {
        self.permissions.iter().any(|code| code != "sim.control")
    }

    /// Only of an account from before the limit are some left out.
    pub fn shown_roles(&self) -> &[String] {
        &self.roles[..self.roles.len().min(MAX_ROLES)]
    }

    /// Of the first and the last word of the display name.
    pub fn initials(&self) -> String {
        let mut words = self.display_name.split_whitespace();
        let ends = [words.next(), words.next_back()];
        let letters = ends.into_iter().flatten().filter_map(|w| w.chars().next());
        letters.flat_map(char::to_uppercase).collect()
    }
}

pub fn too_many(roles: &[String]) -> bool {
    BTreeSet::from_iter(roles).len() > MAX_ROLES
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

/// Why this cannot be a new password for `login`, as a key of the catalogs.
pub fn problem_of(password: &str, login: &str) -> Option<&'static str> {
    let first = password.chars().next();
    if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&password.chars().count())
        || password.contains(char::is_control)
    {
        Some("length")
    } else if password.chars().all(|c| Some(c) == first) || password.to_lowercase() == login {
        Some("simple")
    } else {
        None
    }
}

async fn new_hash(password: String, login: &str) -> Result<String, String> {
    match problem_of(&password, login) {
        None => hash::create(password).await,
        Some("length") => Err(format!(
            "a password is one line of {MIN_PASSWORD} to {MAX_PASSWORD} characters"
        )),
        Some(_) => Err("a password is not one character repeated, and not the username".into()),
    }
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
    if too_many(&roles) {
        return Err(format!("an account has at most {MAX_ROLES} roles"));
    }
    let known: Vec<String> = sqlx::query_scalar("SELECT code FROM auth.roles ORDER BY code")
        .fetch_all(pool)
        .await
        .map_err(text)?;
    if let Some(role) = roles.iter().find(|role| !known.contains(role)) {
        let known = known.join(", ");
        return Err(format!("there is no role {role}; the roles are {known}"));
    }
    let hash = new_hash(password, &login).await?;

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

/// Gives an account new credentials on behalf of the command line, and ends what the old ones opened. The event is for
/// the caller to send.
pub async fn set_credentials(
    pool: &PgPool,
    login: &str,
    password: String,
) -> Result<Event, String> {
    let login = normal_login(login).unwrap_or_default();
    let hash = new_hash(password, &login).await?;
    let changed = async {
        let mut tx = access::begin(pool).await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM auth.users WHERE login = $1 AND status <> 'deleted'",
        )
        .bind(login)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = id else { return Ok(None) };
        let event = replace_credentials(&mut tx, id, &hash, None).await?;
        email::forget(&mut tx, id).await?;
        tx.commit().await?;
        Ok(Some(event))
    };
    changed
        .await
        .map_err(text)?
        .ok_or_else(|| "there is no such account".into())
}

/// Stores new credentials and ends what the old ones opened: every session, and an open link that could replace the
/// new ones again. Returns what the other services have to know.
async fn replace_credentials(
    db: &mut PgConnection,
    id: Uuid,
    hash: &str,
    actor: Option<Uuid>,
) -> Result<Event, sqlx::Error> {
    let version = sqlx::query_scalar(
        "UPDATE auth.users
            SET credential_hash = $2, security_version = security_version + 1, updated_at = now()
          WHERE id = $1 RETURNING security_version",
    )
    .bind(id)
    .bind(hash)
    .fetch_one(&mut *db)
    .await?;
    session::revoke(db, id, Which::All, "credentials_changed").await?;
    links::revoke_setup(db, id, false).await?;
    let target = id.to_string();
    let target = Some(("user", target.as_str()));
    audit::record(db, actor, "user.credentials_changed", target, json!({})).await?;
    Ok(Event::new("user.credentials_changed", id, version))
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
    let event = replace_credentials(&mut change.db, id, new_hash, Some(id)).await?;
    change.announce(event);
    let session = session::open(&mut change.db, id, None, "credentials", user_agent).await?;
    change.commit().await?;
    Ok(session)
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
        assert_eq!(normal_login(" Sample.P ").as_deref(), Some("sample.p"));
        for text in ["", " ", "a b", "a\0", "é", &"x".repeat(65)] {
            assert_eq!(normal_login(text), None, "{text:?}");
        }
    }

    #[test]
    fn new_passwords() {
        const LOGIN: &str = "a.long.username";
        let long = "ab".repeat(128);
        for (password, problem) in [
            ("a few good words", None),
            (&long, None),
            ("fourteen chars", Some("length")),
            (&format!("{long}a"), Some("length")),
            ("two lines of it\nor more", Some("length")),
            ("aaaaaaaaaaaaaaa", Some("simple")),
            ("\u{1F687}".repeat(15).as_str(), Some("simple")),
            (LOGIN, Some("simple")),
            ("A.Long.Username", Some("simple")),
            ("a.long.username!", None),
        ] {
            assert_eq!(problem_of(password, LOGIN), problem, "{password:?}");
        }
    }

    #[test]
    fn initials_are_one_or_two_letters() {
        for (name, initials) in [
            ("Sample Person", "SP"),
            ("operator.one", "O"),
            (" ébé  de la Çam ", "ÉÇ"),
            ("李 小龙", "李小"),
        ] {
            let person = Person {
                id: Uuid::nil(),
                login: String::new(),
                display_name: name.into(),
                security_version: 1,
                roles: vec![],
                permissions: vec![],
                avatar: None,
            };
            assert_eq!(person.initials(), initials);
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
        assert_eq!(normal_name(" Sample P ").as_deref(), Some("Sample P"));
        for text in [" ", "a\nb", &"x".repeat(81)] {
            assert_eq!(normal_name(text), None, "{text:?}");
        }
    }
}
