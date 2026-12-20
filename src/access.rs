//! Who is acting, and the rules that hold for every change to an account, a role or an invitation (ADR 0014). Each rule
//! is written here once; the functions in `accounts` call them. The rule about the last owner is a trigger in the
//! database, and its name becomes a reason here.

use serde_json::Value;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    App,
    accounts::{self, Person},
    audit,
    events::Event,
    log::spawn,
    mail::{IN_THE_BACKGROUND, Letter},
    session,
};

/// Why a call is refused; the names are in the contract.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reason {
    Unauthenticated,
    SessionEnded,
    PermissionDenied,
    PermissionNotHeld,
    TargetHoldsMore,
    NotFound,
    LoginTaken,
    EmailTaken,
    CodeTaken,
    LastOwner,
    SelfForbidden,
    RoleLocked,
    RoleInUse,
    NotActive,
    InvalidLogin,
    InvalidEmail,
    InvalidDisplayName,
    InvalidCode,
    ReservedCode,
    InvalidName,
    InvalidPage,
    InvalidQuery,
    UnknownRole,
    UnknownPermission,
    NoRole,
    TooManyRoles,
    /// Only on the pages of this service, so not in the contract; a key under `problem.` of the catalogs.
    Google(&'static str),
}

#[derive(Debug)]
pub enum Refusal {
    Rule(Reason),
    Database(sqlx::Error),
}

impl From<Reason> for Refusal {
    fn from(reason: Reason) -> Self {
        Self::Rule(reason)
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(error: sqlx::Error) -> Self {
        let broken = match &error {
            sqlx::Error::Database(error) => error.constraint(),
            _ => None,
        };
        match broken {
            Some("last_owner") => Self::Rule(Reason::LastOwner),
            Some("users_login_key") => Self::Rule(Reason::LoginTaken),
            Some("users_email_key") => Self::Rule(Reason::EmailTaken),
            Some("users_google_sub_key") => Self::Rule(Reason::Google("google_taken")),
            Some("roles_pkey") => Self::Rule(Reason::CodeTaken),
            _ => Self::Database(error),
        }
    }
}

/// The person behind a call, as the database knows them now.
pub struct Actor {
    pub person: Person,
    pub session: Uuid,
}

impl Actor {
    /// `SessionEnded` also when the account was disabled or deleted.
    pub async fn of(db: &mut PgConnection, session: Uuid) -> Result<Self, Refusal> {
        let person = session::person_of(db, session).await?;
        let person = person.ok_or(Reason::SessionEnded)?;
        Ok(Self { person, session })
    }

    pub fn holds(&self, permission: &str) -> bool {
        self.person
            .permissions
            .iter()
            .any(|held| held == permission)
    }

    pub fn needs(&self, permission: &str) -> Result<(), Reason> {
        self.holds(permission)
            .then_some(())
            .ok_or(Reason::PermissionDenied)
    }

    /// For what everybody may do with their own account.
    pub fn needs_for(&self, target: Uuid, permission: &str) -> Result<(), Reason> {
        if target == self.person.id {
            return Ok(());
        }
        self.needs(permission)
    }

    /// Nobody gives what they do not hold, or takes it away.
    pub fn gives<'a>(
        &self,
        permissions: impl IntoIterator<Item = &'a String>,
    ) -> Result<(), Reason> {
        let mut permissions = permissions.into_iter();
        permissions
            .all(|permission| self.holds(permission))
            .then_some(())
            .ok_or(Reason::PermissionNotHeld)
    }

    /// The same for roles, with at least one role, not too many and none that does not exist.
    pub async fn gives_roles(
        &self,
        db: &mut PgConnection,
        roles: &[String],
    ) -> Result<(), Refusal> {
        if roles.is_empty() {
            return Err(Reason::NoRole.into());
        }
        if accounts::too_many(roles) {
            return Err(Reason::TooManyRoles.into());
        }
        let known: Vec<(String, Vec<String>)> = sqlx::query_as(
            "SELECT r.code, array_remove(array_agg(p.permission_code), NULL)
               FROM auth.roles r LEFT JOIN auth.role_permissions p ON p.role_code = r.code
              WHERE r.code = ANY ($1) GROUP BY r.code",
        )
        .bind(roles)
        .fetch_all(db)
        .await?;
        if !roles
            .iter()
            .all(|role| known.iter().any(|(code, _)| code == role))
        {
            return Err(Reason::UnknownRole.into());
        }
        Ok(self.gives(known.iter().flat_map(|(_, permissions)| permissions))?)
    }

    /// Nobody manages an account that holds a permission they lack. Without this rule, a person who may update
    /// accounts takes over an owner with a set-up link or a new address.
    pub fn manages(&self, target: &Person) -> Result<(), Reason> {
        self.gives(&target.permissions)
            .map_err(|_| Reason::TargetHoldsMore)
    }

    /// Nobody disables or deletes themselves.
    pub fn is_not(&self, target: Uuid) -> Result<(), Reason> {
        (target != self.person.id)
            .then_some(())
            .ok_or(Reason::SelfForbidden)
    }
}

/// A link does nothing that its maker could not do at the moment of its use: they are active, have one of `rights` and
/// hold everything that the link `gives`. Within `begin` no change of a right comes in between. `maker`: `None` for
/// one that nobody else had a hand in: the person themselves, or the command line.
pub async fn could_do(
    db: &mut PgConnection,
    maker: Option<Uuid>,
    rights: &[&str],
    gives: &[String],
) -> Result<bool, sqlx::Error> {
    let Some(maker) = maker else { return Ok(true) };
    let held: Vec<String> = sqlx::query_scalar(
        "SELECT p.permission_code
           FROM auth.users u JOIN auth.user_roles r ON r.user_id = u.id JOIN auth.role_permissions p USING (role_code)
          WHERE u.id = $1 AND u.status = 'active'",
    )
    .bind(maker)
    .fetch_all(db)
    .await?;
    let holds = |permission: &str| held.iter().any(|held| held == permission);
    Ok(rights.iter().any(|right| holds(right)) && gives.iter().all(|permission| holds(permission)))
}

/// Begins a transaction that changes accounts, roles or links. They run one after the other, so no rule ever judges by
/// something that another change is replacing at the same moment.
pub async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('auth.accounts'))")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// One change on behalf of a person. Nothing of it stays without `commit`.
pub struct Change {
    pub db: Transaction<'static, Postgres>,
    pub actor: Actor,
    app: App,
    to_send: Vec<Event>,
    /// The kind of a message, the address for it and the login that it names.
    to_tell: Vec<(&'static str, String, String)>,
}

impl Change {
    pub async fn begin(app: &App, session: Uuid) -> Result<Self, Refusal> {
        let mut db = begin(&app.pool).await?;
        let actor = Actor::of(&mut db, session).await?;
        Ok(Self {
            db,
            actor,
            app: app.clone(),
            to_send: Vec::new(),
            to_tell: Vec::new(),
        })
    }

    /// The other services learn it after the commit.
    pub fn announce(&mut self, event: Event) {
        self.to_send.push(event);
    }

    /// After the commit the old address of this account hears of the change: somebody else may have made it. `kind`: as
    /// in `Letter`.
    pub fn tell_of(&mut self, kind: &'static str, email: String, login: String) {
        self.to_tell.push((kind, email, login));
    }

    /// The same for the account of the acting person.
    pub fn tell(&mut self, kind: &'static str, email: String) {
        self.tell_of(kind, email, self.actor.person.login.clone());
    }

    /// The audit row; see `audit::record` for what `detail` may not hold.
    pub async fn record(
        &mut self,
        action: &str,
        target: (&str, &str),
        detail: Value,
    ) -> Result<(), sqlx::Error> {
        let actor = Some(self.actor.person.id);
        audit::record(&mut self.db, actor, action, Some(target), detail).await
    }

    pub async fn commit(self) -> Result<(), Refusal> {
        self.db.commit().await?;
        self.app.events.send(&self.to_send);
        for (kind, email, login) in self.to_tell {
            let config = self.app.config.clone();
            spawn(async move {
                let letter = Letter {
                    kind,
                    login: Some(&login),
                    link: None,
                };
                if let Some(mailer) = &config.mailer {
                    mailer.send(&email, &letter, IN_THE_BACKGROUND).await;
                }
            });
        }
        Ok(())
    }
}
