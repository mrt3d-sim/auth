//! Roles, and which permissions each of them holds.

use serde_json::json;
use sqlx::{AssertSqlSafe, PgConnection, PgExecutor};
use uuid::Uuid;

use super::Slice;
use crate::{
    access::{Actor, Change, Reason, Refusal},
    events::Event,
};

#[derive(sqlx::FromRow)]
pub struct Role {
    pub code: String,
    pub name: String,
    pub locked: bool,
    /// Sorted.
    pub permissions: Vec<String>,
    /// Active accounts that hold the role.
    pub members: i64,
}

const ROLE: &str = r#"SELECT r.code, r.name, r.locked, ARRAY(
        SELECT p.permission_code COLLATE "C" FROM auth.role_permissions p WHERE p.role_code = r.code ORDER BY 1
    ) AS permissions, (
        SELECT count(*) FROM auth.user_roles m JOIN auth.users u ON u.id = m.user_id
         WHERE m.role_code = r.code AND u.status = 'active'
    ) AS members FROM auth.roles r"#;

async fn find(db: impl PgExecutor<'_>, code: &str) -> Result<Option<Role>, sqlx::Error> {
    sqlx::query_as(AssertSqlSafe(format!("{ROLE} WHERE r.code = $1")))
        .bind(code)
        .fetch_optional(db)
        .await
}

/// Code, module and action, in the order of the matrix.
pub async fn permissions(
    db: &mut PgConnection,
    actor: &Actor,
) -> Result<Vec<(String, String, String)>, Refusal> {
    actor.needs("roles.view")?;
    let all = sqlx::query_as(
        "SELECT code, module, action FROM auth.permissions
          ORDER BY min(position) OVER (PARTITION BY module), position",
    );
    Ok(all.fetch_all(db).await?)
}

/// `order` is SQL of the caller and never text from outside.
pub async fn list(
    db: &mut PgConnection,
    actor: &Actor,
    query: &str,
    order: &'static str,
    slice: Slice,
) -> Result<(Vec<Role>, i64), Refusal> {
    // The last two choose roles in a form.
    let ways = ["roles.view", "users.assign_roles", "invitations.invite"];
    if !ways.iter().any(|permission| actor.holds(permission)) {
        return Err(Reason::PermissionDenied.into());
    }
    const WHERE: &str =
        "WHERE position(lower($1) IN r.code) > 0 OR position(lower($1) IN lower(r.name)) > 0";
    let total = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM auth.roles r {WHERE}"
    )))
    .bind(query)
    .fetch_one(&mut *db)
    .await?;
    let sql = format!("{ROLE} {WHERE} ORDER BY {order}, r.code LIMIT $2 OFFSET $3");
    let roles = sqlx::query_as(AssertSqlSafe(sql))
        .bind(query)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(db)
        .await?;
    Ok((roles, total))
}

pub async fn get(db: &mut PgConnection, actor: &Actor, code: &str) -> Result<Role, Refusal> {
    actor.needs("roles.view")?;
    Ok(find(db, code).await?.ok_or(Reason::NotFound)?)
}

/// Words in the addresses of the admin, where the code of a role would mean another page (decision 248). The list is
/// the one at `CreateRole` in the proto.
const RESERVED: [&str; 20] = [
    "access",
    "account",
    "apply",
    "audit",
    "content",
    "delete",
    "disable",
    "documents",
    "edit",
    "enable",
    "invitations",
    "matrix",
    "new",
    "publish",
    "releases",
    "restore",
    "revisions",
    "revoke",
    "roles",
    "users",
];

fn valid_code(code: &str) -> bool {
    (2..=32).contains(&code.len())
        && code.starts_with(|c: char| c.is_ascii_lowercase())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn normal_name(text: &str) -> Result<&str, Reason> {
    let name = text.trim();
    let valid = (1..=60).contains(&name.chars().count()) && !name.contains(char::is_control);
    valid.then_some(name).ok_or(Reason::InvalidName)
}

pub async fn known_permissions(db: &mut PgConnection, codes: &[String]) -> Result<(), Refusal> {
    let unknown: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT unnest($1::text[]) EXCEPT SELECT code FROM auth.permissions)",
    )
    .bind(codes)
    .fetch_one(db)
    .await?;
    if unknown {
        return Err(Reason::UnknownPermission.into());
    }
    Ok(())
}

async fn add(db: &mut PgConnection, role: &str, codes: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth.role_permissions (role_code, permission_code) SELECT $1, unnest($2::text[])
         ON CONFLICT DO NOTHING",
    )
    .bind(role)
    .bind(codes)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn create(
    change: &mut Change,
    code: &str,
    name: &str,
    permissions: &[String],
) -> Result<Role, Refusal> {
    change.actor.needs("roles.create")?;
    if !valid_code(code) {
        return Err(Reason::InvalidCode.into());
    }
    if RESERVED.contains(&code) {
        return Err(Reason::ReservedCode.into());
    }
    let name = normal_name(name)?;
    known_permissions(&mut change.db, permissions).await?;
    change.actor.gives(permissions)?;
    sqlx::query("INSERT INTO auth.roles (code, name) VALUES ($1, $2)")
        .bind(code)
        .bind(name)
        .execute(&mut *change.db)
        .await?;
    add(&mut change.db, code, permissions).await?;
    let role = find(&mut *change.db, code).await?.ok_or(Reason::NotFound)?;
    let detail = json!({ "permissions": role.permissions });
    change
        .record("role.created", ("role", code), detail)
        .await?;
    Ok(role)
}

/// A role that may be changed.
async fn unlocked(change: &mut Change, code: &str) -> Result<Role, Refusal> {
    let role = find(&mut *change.db, code).await?.ok_or(Reason::NotFound)?;
    if role.locked {
        return Err(Reason::RoleLocked.into());
    }
    Ok(role)
}

pub async fn rename(change: &mut Change, code: &str, name: &str) -> Result<Role, Refusal> {
    change.actor.needs("roles.update")?;
    let role = unlocked(change, code).await?;
    let name = normal_name(name)?;
    if name == role.name {
        return Ok(role);
    }
    sqlx::query("UPDATE auth.roles SET name = $2, updated_at = now() WHERE code = $1")
        .bind(code)
        .bind(name)
        .execute(&mut *change.db)
        .await?;
    let detail = json!({ "from": role.name, "to": name });
    change
        .record("role.renamed", ("role", code), detail)
        .await?;
    Ok(Role {
        name: name.into(),
        ..role
    })
}

pub async fn delete(change: &mut Change, code: &str) -> Result<(), Refusal> {
    change.actor.needs("roles.delete")?;
    let role = unlocked(change, code).await?;
    change.actor.gives(&role.permissions)?;
    let in_use: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM auth.user_roles WHERE role_code = $1) OR EXISTS (
             SELECT FROM auth.invitation_roles r JOIN auth.invitations i ON i.id = r.invitation_id
              WHERE r.role_code = $1 AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > now())",
    )
    .bind(code)
    .fetch_one(&mut *change.db)
    .await?;
    if in_use {
        return Err(Reason::RoleInUse.into());
    }
    sqlx::query("DELETE FROM auth.roles WHERE code = $1")
        .bind(code)
        .execute(&mut *change.db)
        .await?;
    change
        .record("role.deleted", ("role", code), json!({}))
        .await?;
    Ok(())
}

pub struct Difference {
    pub role: String,
    pub add: Vec<String>,
    pub remove: Vec<String>,
}

/// The save of the matrix. Returns the named roles as they are now and how many accounts it reached.
pub async fn update_permissions(
    change: &mut Change,
    differences: &[Difference],
) -> Result<(Vec<Role>, usize), Refusal> {
    change.actor.needs("roles.update")?;
    if differences.is_empty() {
        return Err(Reason::InvalidQuery.into());
    }
    let mut changed = Vec::new();
    for difference in differences {
        let code = &difference.role;
        let role = match unlocked(change, code).await {
            Err(Refusal::Rule(Reason::NotFound)) => return Err(Reason::UnknownRole.into()),
            role => role?,
        };
        known_permissions(&mut change.db, &difference.add).await?;
        known_permissions(&mut change.db, &difference.remove).await?;
        let sorted = |codes: &[String], wanted: &dyn Fn(&String) -> bool| {
            let mut codes: Vec<_> = codes.iter().filter(|code| wanted(code)).cloned().collect();
            codes.sort();
            codes.dedup();
            codes
        };
        let held = &role.permissions;
        let added = sorted(&difference.add, &|code| {
            !held.contains(code) && !difference.remove.contains(code)
        });
        let removed = sorted(&difference.remove, &|code| held.contains(code));
        change.actor.gives(added.iter().chain(&removed))?;
        if added.is_empty() && removed.is_empty() {
            continue;
        }
        add(&mut change.db, code, &added).await?;
        sqlx::query(
            "DELETE FROM auth.role_permissions WHERE role_code = $1 AND permission_code = ANY ($2)",
        )
        .bind(code)
        .bind(&removed)
        .execute(&mut *change.db)
        .await?;
        let detail = json!({ "added": added, "removed": removed });
        change
            .record("role.permissions_changed", ("role", code), detail)
            .await?;
        changed.push(code);
    }
    // Once per account, also when it holds two of them.
    let holders: Vec<(Uuid, i32)> = sqlx::query_as(
        "UPDATE auth.users SET security_version = security_version + 1, updated_at = now()
          WHERE id IN (SELECT user_id FROM auth.user_roles WHERE role_code = ANY ($1))
         RETURNING id, security_version",
    )
    .bind(&changed)
    .fetch_all(&mut *change.db)
    .await?;
    for (user, version) in &holders {
        change.announce(Event::new("user.roles_changed", *user, *version));
    }
    let mut roles: Vec<Role> = Vec::new();
    for Difference { role: code, .. } in differences {
        if !roles.iter().any(|role| role.code == *code) {
            roles.extend(find(&mut *change.db, code).await?);
        }
    }
    Ok((roles, holders.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_codes_are_those_of_the_contract() {
        let proto = include_str!("../proto/mrt3d/auth/v1/auth.proto").replace("\n  //", "");
        let start = "`reserved_code` for a word that is part of an address of the admin: ";
        let (_, list) = proto.split_once(start).unwrap();
        let (list, _) = list.split_once('.').unwrap();
        assert_eq!(list.split(", ").collect::<Vec<_>>(), RESERVED);
        assert!(RESERVED.iter().all(|code| valid_code(code)));
    }
}
