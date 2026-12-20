//! The database rules about accounts, and the command line as a person uses it.

mod common;

use std::{
    io::Write,
    process::{Output, Stdio},
};

use auth::{App, keys};
use common::{Browser, RIGHT, TestDb, add, program, router, run, texts};
use sqlx::PgPool;

/// Runs the program with `input` on stdin.
fn command(
    db: &TestDb,
    arguments: &[&str],
    key: Option<&str>,
    input: &str,
) -> (bool, String, String) {
    let mut command = program(&db.options.to_url());
    if let Some(key) = key {
        command.env("AUTH_SIGNING_KEY", key);
    }
    let mut process = command
        .args(arguments)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may refuse before it reads.
    let _ = process.stdin.take().unwrap().write_all(input.as_bytes());
    let Output {
        status,
        stdout,
        stderr,
    } = process.wait_with_output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    let (stdout, stderr) = (text(stdout), text(stderr));
    assert!(
        !format!("{stdout}{stderr}").contains("hunter2"),
        "{stdout}{stderr}"
    );
    (status.success(), stdout, stderr)
}

trait Address {
    fn to_url(&self) -> String;
}

impl Address for sqlx::postgres::PgConnectOptions {
    fn to_url(&self) -> String {
        sqlx::ConnectOptions::to_url_lossy(self).to_string()
    }
}

#[tokio::test]
async fn migrations_run_twice_and_seed_roles_and_permissions() {
    let Some(db) = TestDb::create("migrations").await else {
        return;
    };
    let pool = db.pool().await;
    run(&pool, "CREATE TABLE public._sqlx_migrations (mine text)")
        .await
        .unwrap();
    auth::migrate(&pool).await.unwrap();
    auth::migrate(&pool).await.unwrap();
    let outside =
        "SELECT count(*)::text FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace
        WHERE nspname = 'public'";
    assert_eq!(texts(&pool, outside).await, ["1"]);

    let roles = "SELECT r.code || ' ' || r.locked || ' ' || count(p) FROM auth.roles r
        JOIN auth.role_permissions p ON p.role_code = r.code GROUP BY r.code ORDER BY r.code";
    assert_eq!(
        texts(&pool, roles).await,
        [
            "editor false 6",
            "operator false 1",
            "owner true 22",
            "viewer false 4"
        ]
    );
    // A permission of a later version reaches the owner by itself.
    run(
        &pool,
        "INSERT INTO auth.permissions (position, module, action) VALUES (99, 'sim', 'watch')",
    )
    .await
    .unwrap();
    assert_eq!(texts(&pool, roles).await[2], "owner true 23");
    db.drop().await;
}

/// In the stack a role of its own runs the service: it has the schema `auth` and may make no other.
#[tokio::test]
async fn a_role_that_may_make_no_schema_runs_everything() {
    let Some(db) = TestDb::create("restricted").await else {
        return;
    };
    const ROLE: &str = "auth_test_restricted";
    let admin = db.pool().await;
    let _ = run(&admin, &format!("CREATE ROLE {ROLE} LOGIN")).await;
    run(&admin, &format!("CREATE SCHEMA auth AUTHORIZATION {ROLE}"))
        .await
        .unwrap();
    let pool = PgPool::connect_with(db.options.clone().username(ROLE))
        .await
        .unwrap();
    let refused = run(&pool, "CREATE SCHEMA IF NOT EXISTS auth").await;
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("permission denied")
    );

    for _start in 0..2 {
        auth::migrate(&pool).await.unwrap();
    }
    // The checksums are those of the files, so the version before starts as well.
    sqlx::migrate!()
        .dangerous_set_table_name("auth._sqlx_migrations")
        .run(&admin)
        .await
        .unwrap();
    auth::migrate(&admin).await.unwrap();

    add(&pool, "sample", &["owner"]).await.unwrap();
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("sample", RIGHT).await.location();
    assert_eq!(browser.refresh().await, 204);
    assert_eq!(browser.get("/account").await.status, 200);
    let owners = "SELECT DISTINCT tableowner::text FROM pg_tables WHERE schemaname = 'auth'";
    assert_eq!(texts(&admin, owners).await, [ROLE]);
    pool.close().await;
    run(&admin, &format!("DROP OWNED BY {ROLE} CASCADE"))
        .await
        .unwrap();
    run(&admin, &format!("DROP ROLE {ROLE}")).await.unwrap();
    db.drop().await;
}

#[tokio::test]
async fn the_audit_log_only_grows() {
    let Some((db, pool)) = TestDb::with_accounts("audit").await else {
        return;
    };
    for sql in [
        "UPDATE auth.audit_log SET action = 'a.b'",
        "DELETE FROM auth.audit_log",
        "TRUNCATE auth.audit_log",
    ] {
        let error = run(&pool, sql).await.unwrap_err().to_string();
        assert!(error.contains("only takes new rows"), "{error}");
    }
    let rows = "SELECT action || ' ' || (actor_id IS NULL) || ' ' || detail::text
        FROM auth.audit_log ORDER BY id LIMIT 1";
    assert_eq!(
        texts(&pool, rows).await,
        [r#"user.created true {"roles": ["owner"]}"#]
    );
    db.drop().await;
}

/// Whether the database refused because of the last owner.
async fn refused(pool: &PgPool, sql: &str) -> bool {
    match run(pool, sql).await {
        Ok(rows) => {
            assert_eq!(rows, 1, "{sql}");
            false
        }
        Err(error) => {
            let sqlx::Error::Database(error) = error else {
                panic!("{error}");
            };
            let constraint = error.constraint();
            assert_eq!(constraint, Some("last_owner"), "{error}");
            true
        }
    }
}

#[tokio::test]
async fn one_owner_who_can_sign_in_always_remains() {
    let Some((db, pool)) = TestDb::with_accounts("last_owner").await else {
        return;
    };
    const DISABLE: &str = "UPDATE auth.users SET status = 'disabled' WHERE login = 'olga'";
    const CLEAR: &str = "UPDATE auth.users SET credential_hash = NULL WHERE login = 'olga'";
    const DEMOTE: &str = "DELETE FROM auth.user_roles r USING auth.users u
        WHERE u.id = r.user_id AND u.login = 'olga' AND r.role_code = 'owner'";
    // A second owner who still waits for the set-up link does not count.
    run(
        &pool,
        "WITH u AS (INSERT INTO auth.users (login, display_name) VALUES ('oki', 'Oki') RETURNING id)
         INSERT INTO auth.user_roles (user_id, role_code) SELECT id, 'owner' FROM u",
    )
    .await
    .unwrap();
    for sql in [DISABLE, CLEAR, DEMOTE] {
        assert!(refused(&pool, sql).await, "{sql}");
    }
    // Everybody else is free to go, also an owner who could not sign in.
    for sql in [
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'edi'",
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'oki'",
        "DELETE FROM auth.user_roles r USING auth.users u WHERE u.id = r.user_id AND u.login = 'oki'",
        // New credentials instead of the old ones.
        "UPDATE auth.users SET credential_hash = 'x' WHERE login = 'olga'",
    ] {
        assert!(!refused(&pool, sql).await, "{sql}");
    }
    add(&pool, "omar", &["owner"]).await.unwrap();
    assert!(!refused(&pool, DISABLE).await);

    // Two owners who are taken away at the same time: the second one stays.
    run(
        &pool,
        "UPDATE auth.users SET status = 'active' WHERE login = 'olga'",
    )
    .await
    .unwrap();
    let mut first = pool.begin().await.unwrap();
    sqlx::query(DISABLE).execute(&mut *first).await.unwrap();
    let other = pool.clone();
    let second = tokio::spawn(async move {
        refused(
            &other,
            "UPDATE auth.users SET status = 'disabled' WHERE login = 'omar'",
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert!(second.await.unwrap());
    db.drop().await;
}

#[tokio::test]
async fn the_command_line_makes_accounts() {
    let Some(db) = TestDb::create("cli_create").await else {
        return;
    };
    let pool = db.pool().await;
    let create = |options: &[&str], input: &str| {
        let arguments: Vec<_> = ["user", "create"].iter().chain(options).copied().collect();
        command(&db, &arguments, None, input)
    };
    let full = [
        "--login",
        "Sample",
        "--role",
        "owner",
        "--role",
        "editor",
        "--email",
        "D@Example.org",
        "--name",
        "Sample P",
    ];
    let (ok, out, log) = create(&full, &format!("{RIGHT}\r\n"));
    assert!(ok, "{log}");
    assert_eq!(
        out,
        "Account sample is ready, with the role owner, editor.\n"
    );
    let row = "SELECT concat_ws('|', login, display_name, email, status, security_version,
        (SELECT string_agg(role_code, ',' ORDER BY role_code) FROM auth.user_roles)) FROM auth.users";
    assert_eq!(
        texts(&pool, row).await,
        ["sample|Sample P|d@example.org|active|1|editor,owner"]
    );
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("sample", RIGHT).await.location();

    let role = ["--role", "owner"];
    let long = "x".repeat(257);
    for (options, input, message) in [
        (vec!["--login", "sample"], RIGHT, "another account has"),
        (
            vec!["--login", "a", "--email", "d@example.org"],
            RIGHT,
            "another account has",
        ),
        (vec!["--login", "a b"], RIGHT, "a username is"),
        (
            vec!["--login", "a", "--email", "a"],
            RIGHT,
            "not an e-mail address",
        ),
        (vec!["--login", "a", "--name", "a\tb"], RIGHT, "a name is"),
        (
            vec!["--login", "a", "--role", "boss"],
            RIGHT,
            "the roles are editor, operator, owner, viewer",
        ),
        (
            vec!["--login", "a"],
            "fourteen chars",
            "15 to 256 characters",
        ),
        (vec!["--login", "a"], &long, "15 to 256 characters"),
        (
            vec!["--login", "a"],
            "zzzzzzzzzzzzzzzz",
            "not one character repeated",
        ),
        (
            vec!["--login", "a-long-username"],
            "A-Long-Username",
            "not the username",
        ),
        (
            vec!["--login", "a"],
            "two lines of it\nare one too many",
            "one line",
        ),
        (vec!["--login"], RIGHT, "usage"),
        (vec!["--lgoin", "a"], RIGHT, "usage"),
        (vec![], RIGHT, "usage"),
    ] {
        let options: Vec<_> = role.iter().copied().chain(options).collect();
        let (ok, out, log) = create(&options, input);
        assert!(!ok && out.is_empty(), "{options:?}");
        assert!(log.contains(message), "{options:?}: {log}");
    }
    let (ok, _, log) = create(&["--login", "a"], RIGHT);
    assert!(!ok && log.contains("at least one role"), "{log}");
    assert_eq!(
        texts(&pool, "SELECT login FROM auth.users").await,
        ["sample"]
    );
    db.drop().await;
}

#[tokio::test]
async fn new_credentials_end_what_the_old_ones_opened() {
    let Some((db, pool)) = TestDb::with_accounts("cli_set").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("olga", RIGHT).await.location();
    let device = browser.cookie("mrt3d_device").to_owned();
    run(
        &pool,
        "INSERT INTO auth.setup_links (code_hash, user_id, expires_at)
         SELECT sha256('a'), id, now() + interval '1 day' FROM auth.users WHERE login = 'olga'",
    )
    .await
    .unwrap();
    const NEW: &str = "another hunter2 battery";
    let set = |login: &str, input: &str| {
        command(
            &db,
            &["user", "set-credentials", "--login", login],
            None,
            input,
        )
    };
    let (ok, out, log) = set("olga", NEW);
    assert!(
        ok && out.contains("not told: AUTH_AMQP_URL is not set"),
        "{out}{log}"
    );
    assert_eq!(browser.state().await, "signed_out");
    assert_eq!(browser.sign_in("olga", RIGHT).await.status, 401);
    browser.sign_in("olga", NEW).await.location();
    assert_ne!(browser.cookie("mrt3d_device"), device);
    let row = "SELECT concat_ws('|', u.security_version, s.revoke_reason, l.revoked_at IS NOT NULL)
        FROM auth.users u JOIN auth.sessions s ON s.user_id = u.id JOIN auth.setup_links l ON l.user_id = u.id
        ORDER BY s.created_at";
    assert_eq!(texts(&pool, row).await, ["2|credentials_changed|t", "2|t"]);

    let (ok, _, log) = set("olga", "short");
    assert!(!ok && log.contains("15 to 256"), "{log}");
    let (ok, _, log) = set("nobody", NEW);
    assert!(!ok && log.contains("no such account"), "{log}");
    db.drop().await;
}

#[tokio::test]
async fn a_token_from_the_command_line_opens_a_short_session() {
    let Some((db, pool)) = TestDb::with_accounts("cli_mint").await else {
        return;
    };
    let (ok, key, _) = command(&db, &["key", "generate"], None, "");
    assert!(ok);
    let key = key.trim();
    let mint = |login: &str, key| command(&db, &["token", "mint", "--login", login], key, "");

    let (ok, token, log) = mint("otto", Some(key));
    assert!(ok, "{log}");
    let signing = keys::SigningKey::parse(key).unwrap();
    let keys = keys::Keys::new(signing, None, common::ORIGIN).unwrap();
    let claims = keys.verifier.verify(token.trim()).unwrap();
    assert_eq!(claims.login, "otto");
    assert_eq!(claims.perms, ["sim.control"]);
    assert!((598..=600).contains(&(claims.exp - claims.iat)));
    let app = auth::router(App::new(pool.clone(), common::config(&[]), keys, 100));
    let mut browser = Browser::new(&app);
    let cookie = (token.trim().to_owned(), "/".to_owned());
    browser.cookies.insert("mrt3d_access".into(), cookie);
    assert_eq!(browser.state().await, "signed_in");
    let rows = "SELECT u.login || ' ' || s.method || ' ' || (u.last_sign_in_at IS NULL)
        FROM auth.audit_log a JOIN auth.users u ON u.id::text = a.target_id JOIN auth.sessions s ON s.user_id = u.id
        WHERE action = 'token.minted'";
    assert_eq!(texts(&pool, rows).await, ["otto command_line true"]);
    run(&pool, "UPDATE auth.sessions SET expires_at = now()")
        .await
        .unwrap();
    assert_eq!(browser.state().await, "signed_out");

    // With a key of its own, the token would be refused everywhere.
    let (ok, out, log) = mint("otto", None);
    assert!(
        !ok && out.is_empty() && log.contains("no signing key that the running service has"),
        "{log}"
    );
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'otto'",
    )
    .await
    .unwrap();
    for login in ["otto", "nobody", ""] {
        let (ok, out, log) = mint(login, Some(key));
        assert!(
            !ok && out.is_empty() && log.contains("no active account"),
            "{log}"
        );
    }
    db.drop().await;
}
