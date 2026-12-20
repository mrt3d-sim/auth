//! The life of a session: rotation, reuse, the two limits in time, sign-out, and who may call from a script.

mod common;

use axum::http::Method;
use common::{
    Answer, Browser, DASHBOARD, ORIGIN, RIGHT, TestDb, app, router, run, texts, until_one_waits,
};
use serde_json::json;
use sqlx::PgPool;

const ACCESS: &str = "mrt3d_access";
const REFRESH: &str = "mrt3d_refresh";

#[tokio::test]
async fn a_refresh_token_works_once_and_late_reuse_ends_the_session() {
    let Some((db, pool)) = TestDb::with_accounts("rotation").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("otto", RIGHT).await.location();
    let stolen = browser.clone();
    let first = browser.cookie(REFRESH).to_owned();
    assert_eq!(first.len(), 64);
    let stored = texts(
        &pool,
        "SELECT encode(token_hash, 'hex') FROM auth.refresh_tokens",
    )
    .await;
    assert!(!stored.contains(&first));

    assert_eq!(browser.refresh().await, 204);
    assert_ne!(browser.cookie(REFRESH), first);
    assert_eq!(browser.state().await, "signed_in");

    // A second tab with the same cookie, a moment later: a sibling, and both go on.
    let mut tab = stolen.clone();
    assert_eq!(tab.refresh().await, 204);
    assert_eq!(tab.refresh().await, 204);
    assert_eq!(browser.refresh().await, 204);

    // Grace counts from the first use and not from the last one.
    run(
        &pool,
        "UPDATE auth.refresh_tokens SET used_at = used_at - interval '6 seconds'",
    )
    .await
    .unwrap();
    assert_eq!(stolen.clone().refresh().await, 204);
    run(
        &pool,
        "UPDATE auth.refresh_tokens SET used_at = used_at - interval '5 seconds'",
    )
    .await
    .unwrap();
    let mut thief = stolen.clone();
    assert_eq!(thief.refresh().await, 401);
    assert_eq!(thief.cookie(ACCESS), "", "the cookies are cleared");
    assert_eq!(thief.cookie(REFRESH), "");

    // Nobody can go on, also not with the newest token or an access token that has not run out.
    assert_eq!(browser.state().await, "signed_out");
    assert_eq!(browser.refresh().await, 401);
    assert_eq!(
        texts(&pool, "SELECT revoke_reason FROM auth.sessions").await,
        ["reuse"]
    );
    let reused = "SELECT target_id FROM auth.audit_log WHERE action = 'session.reused'";
    let sessions = texts(&pool, "SELECT id::text FROM auth.sessions").await;
    assert_eq!(texts(&pool, reused).await, sessions);
    db.drop().await;
}

#[tokio::test]
async fn tabs_that_refresh_at_the_same_moment_all_go_on() {
    let Some((db, pool)) = TestDb::with_accounts("parallel").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("otto", RIGHT).await.location();
    let mut tabs = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let mut tab = browser.clone();
        tabs.spawn(async move { tab.refresh().await });
    }
    assert_eq!(tabs.join_all().await, [204; 8]);
    db.drop().await;
}

/// Moves the life of every token so many seconds into the past.
async fn later(pool: &PgPool, seconds: u32) {
    let sql = format!(
        "UPDATE auth.refresh_tokens SET issued_at = issued_at - interval '{seconds} seconds',
                used_at = used_at - interval '{seconds} seconds'"
    );
    run(pool, &sql).await.unwrap();
}

#[tokio::test]
async fn a_copied_token_that_was_used_within_the_grace_period_is_found() {
    let Some((db, pool)) = TestDb::with_accounts("copied").await else {
        return;
    };
    // How long after the thief the person comes, and whether the next refresh of the thief finds that already.
    for (login, between, at_once) in [("otto", 8, true), ("edi", 2, false)] {
        let mut person = Browser::new(&router(&pool));
        person.sign_in(login, RIGHT).await.location();
        let mut thief = person.clone();
        assert_eq!(thief.refresh().await, 204);
        later(&pool, between).await;
        // Within the grace period both get a token and look like two tabs.
        assert_eq!(person.refresh().await, 204);
        later(&pool, 600).await;
        if !at_once {
            assert_eq!(thief.refresh().await, 204);
            later(&pool, 600).await;
            assert_eq!(person.refresh().await, 401);
        }
        assert_eq!(thief.refresh().await, 401, "{login}");
        assert_eq!(person.refresh().await, 401, "{login}");
        assert_eq!(person.state().await, "signed_out");
    }
    let reused = "SELECT action FROM auth.audit_log WHERE action = 'session.reused'";
    assert_eq!(texts(&pool, reused).await.len(), 2);
    db.drop().await;
}

/// The browser keeps the answer that comes last, which can be the one with the older token.
#[tokio::test]
async fn two_honest_tabs_go_on_with_either_token() {
    let Some((db, pool)) = TestDb::with_accounts("tabs").await else {
        return;
    };
    for keeps_older in [true, false] {
        let mut older = Browser::new(&router(&pool));
        older.sign_in("otto", RIGHT).await.location();
        let mut newer = older.clone();
        assert_eq!(older.refresh().await, 204);
        later(&pool, 2).await;
        assert_eq!(newer.refresh().await, 204);
        let mut browser = if keeps_older { older } else { newer };
        for _ in 0..3 {
            later(&pool, 600).await;
            assert_eq!(browser.refresh().await, 204, "{keeps_older}");
        }
    }
    db.drop().await;
}

#[tokio::test]
async fn a_session_ends_after_12_hours_without_use_and_after_7_days() {
    let Some((db, pool)) = TestDb::with_accounts("lifetimes").await else {
        return;
    };
    let app = router(&pool);
    let set = async |column: &str, value: &str| {
        let sql = format!("UPDATE auth.sessions SET {column} = now() {value}");
        run(&pool, &sql).await.unwrap();
    };
    let mut browser = Browser::new(&app);
    browser.sign_in("otto", RIGHT).await.location();
    let days = "SELECT extract(day FROM expires_at - created_at)::text FROM auth.sessions";
    assert_eq!(texts(&pool, days).await, ["7"]);

    // A refresh moves the first limit and not the second.
    set("last_used_at", "- interval '11 hours 59 minutes'").await;
    assert_eq!(browser.refresh().await, 204);
    let idle = "SELECT (last_used_at < now() - interval '1 hour')::text FROM auth.sessions";
    assert_eq!(texts(&pool, idle).await, ["false"]);
    set("last_used_at", "- interval '12 hours'").await;
    assert_eq!(browser.refresh().await, 401);

    let mut browser = Browser::new(&app);
    browser.sign_in("otto", RIGHT).await.location();
    set("expires_at", "+ interval '2 seconds'").await;
    assert_eq!(browser.refresh().await, 204);
    let expires = browser.get("/v1/session").await.json()["user"]["expires_at"].to_string();
    let session = "SELECT to_json(date_trunc('second', expires_at) AT TIME ZONE 'UTC')::text
        FROM auth.sessions WHERE expires_at > now()";
    // The access token does not outlive its session.
    let session = texts(&pool, session).await.remove(0);
    assert_eq!(expires.replace('Z', ""), session);
    set("expires_at", "- interval '1 second'").await;
    assert_eq!(browser.refresh().await, 401);

    // The next sign-in, also of somebody else, removes what is over.
    let mut browser = Browser::new(&app);
    browser.sign_in("edi", RIGHT).await.location();
    let rows = texts(&pool, "SELECT count(*)::text FROM auth.sessions").await;
    assert_eq!(rows, ["1"]);
    db.drop().await;
}

#[tokio::test]
async fn rights_come_from_the_tables_and_a_change_wants_for_a_new_token() {
    let Some((db, pool)) = TestDb::with_accounts("rights").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("otto", RIGHT).await.location();
    let user = browser.get("/v1/session").await.json()["user"].clone();
    assert_eq!(user["login"], "otto");
    assert_eq!(user["permissions"], json!(["sim.control"]));
    assert_eq!(user["roles"], json!(["operator"]));

    run(
        &pool,
        "WITH u AS (UPDATE auth.users SET security_version = 2 WHERE login = 'otto' RETURNING id)
         INSERT INTO auth.user_roles (user_id, role_code) SELECT id, 'viewer' FROM u",
    )
    .await
    .unwrap();
    assert_eq!(browser.state().await, "expired");
    assert_eq!(browser.refresh().await, 204);
    let user = browser.get("/v1/session").await.json()["user"].clone();
    assert_eq!(
        user["permissions"],
        json!([
            "content.view",
            "releases.view",
            "revisions.view",
            "sim.control",
            "station_facts.view"
        ])
    );
    assert_eq!(user["admin_url"], "http://localhost:8082/admin");
    assert_eq!(user["roles"], json!(["operator", "viewer"]));

    for status in ["disabled", "active"] {
        let sql = format!("UPDATE auth.users SET status = '{status}' WHERE login = 'otto'");
        run(&pool, &sql).await.unwrap();
        let state = if status == "active" {
            "signed_in"
        } else {
            "signed_out"
        };
        assert_eq!(browser.state().await, state);
        let expected = if status == "active" { 204 } else { 401 };
        assert_eq!(browser.clone().refresh().await, expected);
    }
    db.drop().await;
}

/// A sign-in that waits while the rights of the account change gets the new ones, with the new version.
#[tokio::test]
async fn a_token_never_has_old_rights_under_a_new_version() {
    let Some((db, pool)) = TestDb::with_accounts("together").await else {
        return;
    };
    let app = app(&pool, &[]);
    let router = auth::router(app.clone());
    let verifier = &app.keys.verifier;
    for way in ["page", "command line"] {
        let mut change = pool.begin().await.unwrap();
        for sql in [
            "UPDATE auth.users SET security_version = security_version + 1 WHERE login = 'edi'",
            "DELETE FROM auth.user_roles WHERE user_id = (SELECT id FROM auth.users WHERE login = 'edi')",
            match way {
                "page" => {
                    "INSERT INTO auth.user_roles (user_id, role_code)
                        SELECT id, 'operator' FROM auth.users WHERE login = 'edi'"
                }
                _ => {
                    "INSERT INTO auth.user_roles (user_id, role_code)
                        SELECT id, 'viewer' FROM auth.users WHERE login = 'edi'"
                }
            },
        ] {
            sqlx::query(sql).execute(&mut *change).await.unwrap();
        }
        let (app, mut browser) = (app.clone(), Browser::new(&router));
        let token = tokio::spawn(async move {
            if way == "page" {
                browser.sign_in("edi", RIGHT).await.location();
                browser.cookie(ACCESS).to_owned()
            } else {
                let (person, session, ends) =
                    auth::accounts::for_token(&app.pool, "edi").await.unwrap();
                app.keys.sign(&person, session, ends).unwrap()
            }
        });
        until_one_waits(&pool).await;
        change.commit().await.unwrap();
        let token = token.await.unwrap();
        let rights = [
            "SELECT security_version::text FROM auth.users WHERE login = 'edi'",
            "SELECT permission_code FROM auth.role_permissions JOIN auth.user_roles USING (role_code)
              WHERE user_id = (SELECT id FROM auth.users WHERE login = 'edi') ORDER BY permission_code COLLATE \"C\"",
        ];
        let claims = verifier.verify(&token).unwrap();
        assert_eq!(claims.ver.to_string(), texts(&pool, rights[0]).await[0]);
        assert_eq!(claims.perms, texts(&pool, rights[1]).await, "{way}");
    }
    db.drop().await;
}

/// Another site below the same domain can set a cookie of the same name, and browsers send it first when its path fits
/// better.
#[tokio::test]
async fn a_wrong_access_token_does_not_hide_the_right_one() {
    let Some((db, pool)) = TestDb::with_accounts("two_cookies").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("edi", RIGHT).await.location();
    let right = browser.cookie(ACCESS).to_owned();
    browser.cookies.clear();
    let both = format!("{ACCESS}=wrong; {ACCESS}={right}");
    let sent = [("cookie", &*both)];
    let state = |answer: Answer| answer.json()["state"].as_str().unwrap().to_owned();
    let answer = browser
        .send(Method::GET, "/v1/session", &sent, String::new())
        .await;
    assert_eq!(state(answer), "signed_in");
    // Signing out finds the session, too.
    browser
        .send(Method::POST, "/v1/session/sign-out", &sent, String::new())
        .await;
    let answer = browser
        .send(Method::GET, "/v1/session", &sent, String::new())
        .await;
    assert_eq!(state(answer), "signed_out");
    db.drop().await;
}

/// A browser drops a cookie over 4096 bytes, name and value together, and the person could not sign in.
#[tokio::test]
async fn the_longest_token_fits_in_a_cookie() {
    let Some((db, pool)) = TestDb::with_accounts("longest").await else {
        return;
    };
    let host = format!(
        "{}.{}.{}.example.org",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63)
    );
    let host = format!("{}.{host}", "d".repeat(252 - host.len()));
    assert_eq!(host.len(), 253);
    let origin = format!("https://{host}:65535");
    let settings = [
        ("AUTH_PUBLIC_ORIGIN", &*origin),
        ("AUTH_COOKIE_DOMAIN", &host),
    ];
    let app = common::router_with(&pool, &settings);
    let login = "x".repeat(64);
    common::add(&pool, &login, &["owner"]).await.unwrap();
    let name = format!(
        "UPDATE auth.users SET display_name = repeat('\u{1F687}', 80) WHERE login = '{login}'"
    );
    run(&pool, &name).await.unwrap();
    // With `owner`, which holds every permission, 32 roles; and then 40, as an account from before the limit.
    for (from, to) in [(2, 32), (33, 40)] {
        let roles = format!(
            "INSERT INTO auth.roles (code, name)
             SELECT 'r' || lpad(i::text, 31, '0'), 'R' FROM generate_series({from}, {to}) i"
        );
        run(&pool, &roles).await.unwrap();
        let given = format!(
            "INSERT INTO auth.user_roles (user_id, role_code) SELECT u.id, r.code FROM auth.users u, auth.roles r
              WHERE u.login = '{login}' AND r.code LIKE 'r0%' ON CONFLICT DO NOTHING"
        );
        run(&pool, &given).await.unwrap();

        let mut browser = Browser::new(&app);
        browser.origin = Some(origin.clone());
        browser.sign_in(&login, RIGHT).await.location();
        let size = ACCESS.len() + browser.cookie(ACCESS).len();
        assert!((3000..=4096).contains(&size), "{size}");
        let user = browser.get("/v1/session").await.json()["user"].clone();
        assert_eq!(user["roles"].as_array().unwrap().len(), 32);
        assert_eq!(user["permissions"].as_array().unwrap().len(), 22);
    }
    db.drop().await;
}

#[tokio::test]
async fn resume_refreshes_on_the_way_and_never_goes_in_circles() {
    let Some((db, pool)) = TestDb::with_accounts("resume").await else {
        return;
    };
    let app = router(&pool);
    const PAGE: &str = "http://localhost:8082/admin/releases?a=b%26c#d";
    const SENT: &str = "http%3A%2F%2Flocalhost%3A8082%2Fadmin%2Freleases%3Fa%3Db%2526c%23d";
    let resume = format!("/v1/session/resume?return_to={SENT}");

    let mut browser = Browser::new(&app);
    browser.sign_in("edi", RIGHT).await.location();
    let old = browser.cookie(REFRESH).to_owned();
    assert_eq!(browser.get(&resume).await.location(), PAGE);
    assert_ne!(browser.cookie(REFRESH), old);
    // A foreign address becomes the start page of the person.
    let answer = browser
        .get("/v1/session/resume?return_to=http://example.org")
        .await;
    assert_eq!(answer.location(), "http://localhost:8082/admin");

    // The sign-in page sees only the access cookie. When that is old, it tries a refresh first, once.
    let mut other = browser.clone();
    other.cookies.get_mut(ACCESS).unwrap().0 = "old".into();
    let page = format!("/sign-in?return_to={SENT}");
    assert_eq!(other.get(&page).await.location(), resume);
    assert_eq!(other.get(&resume).await.location(), PAGE);

    // A visitor lands on the sign-in page; somebody whose session ended also learns why.
    let answer = Browser::new(&app).get(&resume).await;
    assert_eq!(answer.location(), page);
    run(
        &pool,
        "UPDATE auth.sessions SET last_used_at = now() - interval '1 day'",
    )
    .await
    .unwrap();
    let ended = format!("/sign-in?problem=ended&return_to={SENT}");
    assert_eq!(browser.get(&resume).await.location(), ended);
    assert_eq!(browser.cookie(ACCESS), "");
    // Also in a browser that kept its cookie.
    browser.cookies = other.cookies;
    browser.cookies.get_mut(ACCESS).unwrap().0 = "old".into();
    let answer = browser.get(&ended).await;
    assert_eq!(answer.status, 200);
    assert!(answer.text.contains("Your session has ended."));
    db.drop().await;
}

#[tokio::test]
async fn sign_out_ends_the_session_for_every_app() {
    let Some((db, pool)) = TestDb::with_accounts("sign_out").await else {
        return;
    };
    let app = router(&pool);
    let mut browser = Browser::new(&app);
    browser.sign_in("otto", RIGHT).await.location();
    let mut copy = browser.clone();
    let mut elsewhere = Browser::new(&app);
    elsewhere.sign_in("otto", RIGHT).await.location();

    // From the form of an app.
    browser.origin = Some(DASHBOARD.into());
    let back = [("return_to", "http://localhost:5173/#x")];
    let answer = browser.post("/v1/session/sign-out", &back).await;
    assert_eq!(
        answer.location(),
        "/signed-out?return_to=http%3A%2F%2Flocalhost%3A5173%2F%23x"
    );
    assert_eq!(
        answer.set_cookies(),
        [
            "mrt3d_access=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
            "mrt3d_refresh=; Path=/v1/session; HttpOnly; SameSite=Lax; Max-Age=0"
        ]
    );
    assert_eq!(copy.state().await, "signed_out");
    assert_eq!(copy.refresh().await, 401);
    assert_eq!(elsewhere.state().await, "signed_in");

    // Again, with nothing, and with a foreign address: not an error.
    let foreign = [("return_to", "http://example.org/")];
    let answer = browser.post("/v1/session/sign-out", &foreign).await;
    assert_eq!(answer.location(), "/signed-out");
    let answer = browser
        .send(Method::POST, "/v1/session/sign-out", &[], String::new())
        .await;
    assert_eq!(answer.location(), "/signed-out");

    // With one of the two cookies only.
    for name in [ACCESS, REFRESH] {
        let mut browser = Browser::new(&app);
        browser.sign_in("edi", RIGHT).await.location();
        let mut copy = browser.clone();
        browser.cookies.retain(|kept, _| kept == name);
        browser.post("/v1/session/sign-out", &[]).await.location();
        assert_eq!(copy.refresh().await, 401, "{name}");
    }
    let rows = "SELECT DISTINCT revoke_reason FROM auth.sessions WHERE revoked_at IS NOT NULL";
    assert_eq!(texts(&pool, rows).await, ["sign_out"]);
    let rows = "SELECT u.login || ' ' || a.target_type FROM auth.audit_log a
        JOIN auth.users u ON u.id = a.actor_id WHERE action = 'session.signed_out' ORDER BY a.id";
    assert_eq!(
        texts(&pool, rows).await,
        ["otto session", "edi session", "edi session"]
    );
    db.drop().await;
}

#[tokio::test]
async fn only_the_apps_may_read_with_cookies_and_only_two_endpoints() {
    let Some((db, pool)) = TestDb::with_accounts("cors").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.origin = None;
    for (method, path) in [
        (Method::GET, "/v1/session"),
        (Method::POST, "/v1/session/refresh"),
    ] {
        for (origin, allowed) in [
            (DASHBOARD, true),
            (ORIGIN, false),
            ("null", false),
            ("http://localhost:5173.example.org", false),
            ("https://localhost:5173", false),
        ] {
            let headers = [("origin", origin)];
            let answer = browser
                .send(method.clone(), path, &headers, String::new())
                .await;
            let header = |name| answer.header(name);
            let expected = if allowed { (origin, "true") } else { ("", "") };
            let found = (
                header("access-control-allow-origin"),
                header("access-control-allow-credentials"),
            );
            assert_eq!(found, expected, "{method} {path} {origin}");
            // Also on a refusal, unless it never got this far.
            assert!(answer.status == 403 || header("vary") == "Origin");
        }
    }
    for path in [
        "/healthz",
        "/.well-known/jwks.json",
        "/sign-in",
        "/v1/session/resume",
        "/signed-out",
    ] {
        let headers = [("origin", DASHBOARD)];
        let answer = browser
            .send(Method::GET, path, &headers, String::new())
            .await;
        assert_eq!(answer.header("access-control-allow-origin"), "", "{path}");
    }
    db.drop().await;
}

/// A change of the account locks the account and then its sessions.
#[tokio::test]
async fn signing_out_takes_the_locks_in_the_same_order() {
    let Some((db, pool)) = TestDb::with_accounts("lock_order").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("edi", RIGHT).await;
    let mut change = pool.begin().await.unwrap();
    sqlx::query("SELECT FROM auth.users WHERE login = 'edi' FOR UPDATE")
        .execute(&mut *change)
        .await
        .unwrap();
    let late = tokio::spawn(async move { browser.post("/v1/session/sign-out", &[]).await.status });
    until_one_waits(&pool).await;
    let end = "UPDATE auth.sessions SET revoked_at = now(), revoke_reason = 'credentials_changed'";
    sqlx::query(end).execute(&mut *change).await.unwrap();
    change.commit().await.unwrap();
    assert_eq!(late.await.unwrap(), 303);
    db.drop().await;
}
