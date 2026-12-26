//! The pages and the sign-in form over the real router and PostgreSQL.

mod common;

use std::time::Duration;

use axum::http::Method;
use common::{
    Browser, DASHBOARD, ORIGIN, RIGHT, TestDb, router, router_with, run, texts, unreachable_pool,
};
use tokio::time::{advance, pause, resume};

const WRONG: &str = "wrong horse battery";
const HOSTED: &[(&str, &str)] = &[
    ("AUTH_PUBLIC_ORIGIN", "https://auth.example.org"),
    ("AUTH_ALLOWED_ORIGINS", "https://app.example.org"),
    ("AUTH_ADMIN_URL", "https://app.example.org/admin"),
    ("AUTH_HOME_URL", "https://app.example.org/"),
    ("AUTH_COOKIE_DOMAIN", "example.org"),
];

#[tokio::test]
async fn signs_in_with_safe_cookies_and_goes_where_it_should() {
    let Some((db, pool)) = TestDb::with_accounts("flow").await else {
        return;
    };
    let app = router(&pool);
    let mut browser = Browser::new(&app);
    let answer = browser.sign_in(" OTTO ", RIGHT).await;
    assert_eq!(answer.header("cache-control"), "no-store");
    let set = answer.set_cookies();
    assert_eq!(set.len(), 3);
    assert!(
        set[0].starts_with("mrt3d_device=")
            && set[0].ends_with("; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000")
    );
    assert!(
        set[1].starts_with("mrt3d_access=ey")
            && set[1].ends_with("; Path=/; HttpOnly; SameSite=Lax")
    );
    assert!(
        set[2].starts_with("mrt3d_refresh=")
            && set[2].ends_with("; Path=/v1/session; HttpOnly; SameSite=Lax")
    );
    let stored = texts(
        &pool,
        "SELECT u::text || s::text FROM auth.users u, auth.sessions s",
    )
    .await;
    assert!(!stored.concat().contains(RIGHT));
    assert!(!stored.concat().contains(browser.cookie("mrt3d_refresh")));

    // The start page by what a person may do; a checked address wins; a foreign one counts as none.
    for (login, sent, to) in [
        ("otto", "", "http://localhost:5173/"),
        ("edi", "", "http://localhost:8082/admin"),
        ("olga", "", "http://localhost:8082/admin"),
        (
            "olga",
            "http://localhost:5174/?focus=a#b",
            "http://localhost:5174/?focus=a#b",
        ),
        (
            "otto",
            "http://localhost:5173@example.org/",
            "http://localhost:5173/",
        ),
        ("otto", "//example.org", "http://localhost:5173/"),
        ("edi", "javascript:alert(1)", "http://localhost:8082/admin"),
    ] {
        let mut browser = Browser::new(&app);
        let fields = [("login", login), ("password", RIGHT), ("return_to", sent)];
        assert_eq!(browser.post("/sign-in", &fields).await.location(), to);
        // Somebody who is signed in does not see the form again.
        assert_eq!(browser.get("/").await.location(), "/sign-in");
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", sent)
            .finish();
        let answer = browser.get(&format!("/sign-in?{query}")).await;
        assert_eq!(answer.location(), to);
    }
    let rows = "SELECT count(*)::text FROM auth.audit_log a JOIN auth.sessions s
        ON s.id::text = a.target_id AND s.user_id = a.actor_id
        WHERE a.action = 'session.signed_in' AND a.request_id IS NOT NULL AND s.method = 'credentials'";
    assert_eq!(texts(&pool, rows).await, ["8"]);
    db.drop().await;
}

#[tokio::test]
async fn cookies_are_secure_when_the_service_is() {
    let Some((db, pool)) = TestDb::with_accounts("secure").await else {
        return;
    };
    let mut browser = Browser::new(&router_with(&pool, HOSTED));
    browser.origin = Some("https://auth.example.org".into());
    let answer = browser.sign_in("otto", RIGHT).await;
    let end = |cookie: &str| cookie.split_once(';').unwrap().1.to_owned();
    let set = answer.set_cookies();
    assert!(set[0].starts_with("__Host-mrt3d_device="));
    assert_eq!(
        set.into_iter().map(end).collect::<Vec<_>>(),
        [
            " Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=31536000",
            " Path=/; Domain=example.org; HttpOnly; SameSite=Lax; Secure",
            " Path=/; HttpOnly; SameSite=Lax; Secure",
        ]
    );
    // Another site below the same domain cannot put one of this name in its place.
    const REFRESH: &str = "__Host-mrt3d_refresh";
    assert!(answer.set_cookies()[2].starts_with(&format!("{REFRESH}=")));
    let old = browser.cookie(REFRESH).to_owned();
    assert_eq!(browser.refresh().await, 204);
    assert_ne!(browser.cookie(REFRESH), old);
    // Without the access token every page knows that there is a session.
    browser.cookies.remove("mrt3d_access");
    assert_eq!(browser.state().await, "expired");
    let answer = browser.get("/account").await;
    let to = answer.location().to_owned();
    assert!(to.starts_with("/v1/session/resume?"), "{to}");
    let answer = browser.get(&to).await;
    assert_eq!(answer.location(), "https://auth.example.org/account");
    assert_eq!(browser.get("/account").await.status, 200);
    // One that ended goes to the sign-in page and not in circles.
    let mut stale = browser.clone();
    browser.post("/v1/session/sign-out", &[]).await;
    assert!(
        browser
            .cookies
            .keys()
            .all(|name| name == "__Host-mrt3d_device")
    );
    stale.cookies.remove("mrt3d_access");
    let to = stale.get("/account").await.location().to_owned();
    assert!(
        stale
            .get(&to)
            .await
            .location()
            .starts_with("/sign-in?problem=ended")
    );
    assert!(
        stale
            .get("/account")
            .await
            .location()
            .starts_with("/sign-in?return_to=")
    );
    db.drop().await;
}

#[tokio::test]
async fn every_wrong_attempt_gets_the_same_answer() {
    let Some((db, pool)) = TestDb::with_accounts("wrong").await else {
        return;
    };
    run(
        &pool,
        "INSERT INTO auth.users (login, display_name) VALUES ('waits', 'Waits for a link')",
    )
    .await
    .unwrap();
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'edi'",
    )
    .await
    .unwrap();
    let app = router(&pool);
    let mut answers = Vec::new();
    for (login, password) in [
        ("otto", WRONG),
        ("nobody", RIGHT),
        ("edi", RIGHT),
        ("waits", RIGHT),
        ("waits", ""),
        ("not a login", RIGHT),
    ] {
        let mut browser = Browser::new(&app);
        let answer = browser.sign_in(login, password).await;
        assert_eq!(answer.status, 401, "{login}");
        assert!(answer.set_cookies().is_empty());
        assert!(!answer.text.contains(RIGHT) && !answer.text.contains(WRONG));
        // The username stays; what else differs is the nonce.
        let value = format!(r#"value="{login}""#);
        assert!(answer.text.contains(&value));
        let nonce = answer.text.split("nonce=\"").nth(1).unwrap();
        let nonce = nonce.split('"').next().unwrap();
        answers.push(answer.text.replace(nonce, "").replace(&value, ""));
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    assert!(answers[0].contains(r#"role="alert""#));
    assert!(answers[0].contains("Nama pengguna atau kata sandi salah."));
    db.drop().await;
}

#[tokio::test]
async fn the_limit_stops_a_burst_and_lets_go_again() {
    let Some((db, pool)) = TestDb::with_accounts("limit").await else {
        return;
    };
    let app = router(&pool);
    let mut known = Browser::new(&app);
    known.sign_in("olga", RIGHT).await.location();
    known.cookies.retain(|name, _| name == "mrt3d_device");

    for login in ["olga", "nobody"] {
        let mut burst = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let mut browser = Browser::new(&app);
            burst.spawn(async move { browser.sign_in(login, WRONG).await.status });
        }
        let answers = burst.join_all().await;
        let count = |status| answers.iter().filter(|a| **a == status).count();
        assert_eq!((count(401), count(429)), (5, 7), "{login}");
    }
    // One row for the start of each, and no name that has no account.
    let rows = "SELECT coalesce(u.login, '-') || detail::text FROM auth.audit_log a
        LEFT JOIN auth.users u ON u.id::text = a.target_id
        WHERE action = 'session.throttled' ORDER BY a.id";
    assert_eq!(texts(&pool, rows).await, ["olga{}", "-{}"]);

    // Even the right password has to wait, except in a browser that signed in before.
    let mut browser = Browser::new(&app);
    let answer = browser.sign_in("olga", RIGHT).await;
    assert_eq!(answer.status, 429);
    assert!(answer.text.contains("Terlalu banyak percobaan."));
    assert!(answer.text.contains(r#"value="olga""#) && !answer.text.contains(RIGHT));
    let path = String::from("/");
    browser
        .cookies
        .insert("mrt3d_device".into(), ("0".into(), path));
    assert_eq!(browser.sign_in("olga", RIGHT).await.status, 429);
    known.sign_in("olga", RIGHT).await.location();

    pause();
    advance(Duration::from_secs(60)).await;
    resume();
    browser.sign_in("olga", RIGHT).await.location();
    db.drop().await;
}

#[tokio::test]
async fn a_post_needs_the_origin_of_an_app_or_of_this_service() {
    let app = router(&unreachable_pool());
    let mut browser = Browser::new(&app);
    for origin in [
        None,
        Some("null"),
        Some("http://localhost:4321"),
        Some("http://localhost:8083.example.org"),
        Some("https://localhost:8083"),
    ] {
        browser.origin = origin.map(String::from);
        // Also where there is no route.
        for path in ["/sign-in", "/", "/nope", "/v1/session/sign-out", "/v1/nope"] {
            for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
                let answer = browser.send(method, path, &[], String::new()).await;
                assert_eq!(answer.status, 403, "{path} {origin:?}");
                if path.starts_with("/v1/") {
                    assert_eq!(answer.json()["reason"], "origin");
                } else {
                    assert!(answer.text.contains("Request refused"));
                }
            }
        }
    }
    for origin in [ORIGIN, DASHBOARD] {
        browser.origin = Some(origin.into());
        assert_eq!(browser.post("/nope", &[]).await.status, 404, "{origin}");
    }
}

#[tokio::test]
async fn nobody_can_sign_up() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    for name in ["register", "registration", "signup", "sign-up"] {
        for path in [format!("/{name}"), format!("/v1/{name}")] {
            assert_eq!(browser.get(&path).await.status, 404, "{path}");
            assert_eq!(browser.post(&path, &[]).await.status, 404, "{path}");
        }
        assert!(!browser.get("/sign-in").await.text.contains(name));
    }
}

#[tokio::test]
async fn a_form_that_cannot_be_read_and_no_database() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    let answer = browser.post("/sign-in", &[("login", "a")]).await;
    assert_eq!(answer.status, 422);
    let answer = browser.sign_in("a", &"x".repeat(9000)).await;
    assert_eq!(answer.status, 413);
    assert!(answer.text.contains("The form could not be read"));
    assert!(!answer.text.contains("xxxx"));

    let answer = browser.sign_in("otto", RIGHT).await;
    assert_eq!(answer.status, 503);
    assert!(answer.text.contains("The service is not available"));
    for path in ["/v1/session/resume", "/v1/session/sign-out"] {
        let cookie = [("cookie", "mrt3d_refresh=a")];
        let method = if path.ends_with("resume") {
            Method::GET
        } else {
            Method::POST
        };
        let answer = browser.send(method, path, &cookie, String::new()).await;
        assert_eq!(answer.status, 503, "{path}");
        // Somebody who is still signed in keeps the cookies and can try again.
        assert!(answer.set_cookies().is_empty(), "{path}");
    }
}

#[tokio::test]
async fn pages_have_safe_headers_and_a_new_nonce_each_time() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    let mut nonces = Vec::new();
    for (path, status) in [("/sign-in", 200), ("/signed-out", 200), ("/nope", 404)] {
        let answer = browser.get(path).await;
        assert_eq!(answer.status, status);
        let policy = answer.header("content-security-policy");
        let nonce = policy.split("'nonce-").nth(1).unwrap();
        let nonce = nonce.split('\'').next().unwrap().to_owned();
        assert_eq!(
            policy,
            format!(
                "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; \
                 font-src 'self'; img-src 'self'; form-action 'self' http://localhost:8082 \
                 http://localhost:5173 http://localhost:5174; frame-ancestors 'none'; base-uri 'none'"
            )
        );
        assert!(
            answer
                .text
                .contains(&format!(r#"<script nonce="{nonce}">"#))
        );
        assert_eq!(answer.header("referrer-policy"), "strict-origin");
        assert_eq!(answer.header("x-content-type-options"), "nosniff");
        assert_eq!(answer.header("cache-control"), "no-store");
        assert!(answer.text.contains("data-testid=\"disclaimer\""));
        nonces.push(nonce);
    }
    nonces.dedup();
    assert_eq!(nonces.len(), 3);

    let css = browser.get("/assets/app.css").await;
    assert_eq!((css.status, css.header("cache-control")), (200, "no-cache"));
    let known = [("if-none-match", css.header("etag"))];
    let again = browser
        .send(Method::GET, "/assets/app.css", &known, String::new())
        .await;
    assert_eq!((again.status, again.text.as_str()), (304, ""));
    assert_eq!(browser.get("/assets/..%2fCargo.toml").await.status, 404);
}

#[tokio::test]
async fn pages_without_an_account_say_what_the_project_is_and_draw_the_chart() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    for path in ["/sign-in", "/forgot", "/signed-out", "/nope"] {
        let page = browser.get(path).await.text;
        assert!(page.contains("Stasiun bawah tanah Bundaran HI"), "{path}");
        assert!(
            page.contains(r#"<div class="tracks" aria-hidden="true">"#),
            "{path}"
        );
        // The style of the page may only come from its files, so an attribute would do nothing.
        assert!(!page.contains(" style="), "{path}");
    }
}

#[tokio::test]
async fn language_and_return_address_survive_without_scripts() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    const SENT: &str = "return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Fa%3Db%26c%3Dd";
    const FIELD: &str = r#"name="return_to" value="http://localhost:5174/?a=b&#38;c=d""#;

    let page = browser.get(&format!("/sign-in?{SENT}")).await.text;
    assert!(
        page.contains(r#"<html lang="id""#) && page.contains(FIELD),
        "{page}"
    );
    assert!(page.contains("<title>Masuk · MRT3D Sim</title>"));
    assert!(page.contains(&format!(r#"href="?lang=en&#38;{SENT}""#)));

    let answer = browser.get(&format!("/sign-in?lang=en&{SENT}")).await;
    assert_eq!(
        answer.set_cookies(),
        ["mrt3d_prefs=lang=en; Path=/; SameSite=Lax; Max-Age=31536000"]
    );
    // Decision 144: the app gets the language back that was chosen here, with or without a link inside its page.
    const CHOSEN: &str = r#"value="http://localhost:5174/?a=b&#38;c=d&#38;lang=en""#;
    assert!(answer.text.contains(r#"<html lang="en""#) && answer.text.contains(CHOSEN));
    let page = browser.get("/sign-in?theme=dark&lang=id&return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Flang%3Den%23part").await;
    let both = r#"value="http://localhost:5174/?theme=dark&#38;lang=id#part""#;
    assert!(page.text.contains(both), "{}", page.text);
    browser.get("/sign-in?lang=en").await;
    assert!(answer.text.contains("<title>Sign in · MRT3D Sim</title>"));
    // The cookie holds, also what this address did not name; nonsense changes nothing.
    assert_eq!(browser.cookie("mrt3d_prefs"), "theme=dark&lang=en");
    let answer = browser.get("/sign-in?theme=sim&lang=fr").await;
    assert!(answer.text.contains(r#"<html lang="en""#) && answer.set_cookies().is_empty());

    // The refused form keeps it too, and text that is markup stays text.
    let fields = [
        ("login", r#""><script>"#),
        ("password", WRONG),
        ("return_to", "http://localhost:5174/?a=b&c=d"),
    ];
    let answer = browser.post("/sign-in", &fields).await;
    assert_eq!(answer.status, 401);
    assert!(answer.text.contains(FIELD) && !answer.text.contains(r#""><script>"#));

    let page = browser.get(&format!("/signed-out?{SENT}")).await.text;
    let back = r#"href="http://localhost:5174/?a=b&#38;c=d&#38;theme=dark&#38;lang=en""#;
    let again = format!(r#"href="/sign-in?{SENT}%26theme%3Ddark%26lang%3Den""#);
    assert!(page.contains(back) && page.contains(&again), "{page}");
    // After Back, a browser asks for an address again that names an older choice: the cookie counts.
    let old = "/sign-in?return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Ftheme%3Dlight%26lang%3Did";
    let answer = browser.get(old).await;
    let field = r#"value="http://localhost:5174/?theme=dark&#38;lang=en""#;
    assert!(answer.text.contains(field), "{}", answer.text);
    assert!(answer.set_cookies().is_empty());
    let page = browser
        .get("/signed-out?return_to=http://example.org")
        .await;
    assert!(page.text.contains(r#"href="http://localhost:5173/""#));
    assert!(!page.text.contains("example.org"));
}

#[tokio::test]
async fn accessibility_choices_count_without_scripts() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    // What no style knows is no attribute: a choice for the 3D view, and a name that another site made up.
    let chosen = "text=larger&read=easy&view=text&contrast=more&speech=on&motion=less&links=underline&focus=strong&lang=en";
    let cookie = (chosen.into(), "/".into());
    browser.cookies.insert("mrt3d_prefs".into(), cookie);
    let html = r#"<html lang="en" data-text="larger" data-read="easy" data-contrast="more" data-motion="less" data-links="underline" data-focus="strong" data-title-id="#;
    for path in ["/sign-in", "/nope"] {
        let page = browser.get(path).await.text;
        assert!(page.contains(html), "{page}");
    }
}

/// What an app adds to an address here, and what a hosted service answers to it.
const NAMED: &str = "theme=dark&lang=en";
const KEPT: &str = "mrt3d_prefs=theme=dark&lang=en; Path=/; Domain=example.org; SameSite=Lax; Secure; Max-Age=31536000";

/// Decision 582: on the way to a page there are redirects, and none may lose what the address named.
#[tokio::test]
async fn theme_and_language_of_an_app_survive_an_ended_session() {
    let Some((db, pool)) = TestDb::with_accounts("prefs").await else {
        return;
    };
    let app = router_with(&pool, HOSTED);
    const BACK: &str = "https://app.example.org/view";
    // The dashboard sends people to the sign-in page, the admin to `resume`.
    for (path, redirects) in [("/sign-in", 2), ("/v1/session/resume", 1)] {
        let mut browser = Browser::new(&app);
        for name in ["mrt3d_access", "__Host-mrt3d_refresh"] {
            let old = ("old".into(), "/".into());
            browser.cookies.insert(name.into(), old);
        }
        let first = format!("{path}?{NAMED}&return_to={BACK}");
        let mut answer = browser.get(&first).await;
        assert_eq!(answer.set_cookies().last(), Some(&KEPT), "{path}");
        for _ in 0..redirects {
            let to = answer.location().to_owned();
            answer = browser.get(&to).await;
        }
        assert!(answer.text.contains(r#"<html lang="en""#), "{path}");
        assert!(answer.text.contains("Your session has ended."), "{path}");
        let field = format!(r#"name="return_to" value="{BACK}?theme=dark&#38;lang=en""#);
        assert!(answer.text.contains(&field), "{}", answer.text);
        // This address names nothing, and a page that is only shown keeps nothing.
        assert!(answer.set_cookies().is_empty(), "{path}");
    }

    let mut browser = Browser::new(&app);
    browser.origin = Some("https://auth.example.org".into());
    browser.sign_in("otto", RIGHT).await.location();
    // Whoever is signed in goes on, with both, also when no app sent them.
    for path in ["/sign-in", "/v1/session/resume"] {
        let answer = browser.get(&format!("{path}?{NAMED}")).await;
        let to = "https://app.example.org/?theme=dark&lang=en";
        assert_eq!(answer.location(), to, "{path}");
    }
    browser.cookies.remove("mrt3d_prefs");
    browser.origin = Some("https://app.example.org".into());
    let sign_out = format!("/v1/session/sign-out?{NAMED}");
    let answer = browser.post(&sign_out, &[("return_to", BACK)]).await;
    let to = answer.location().to_owned();
    assert_eq!(answer.set_cookies().last(), Some(&KEPT));
    let page = browser.get(&to).await.text;
    let link = format!(r#"href="{BACK}?theme=dark&#38;lang=en" data-app"#);
    assert!(page.contains(r#"<html lang="en""#) && page.contains(&link));
    db.drop().await;
}

/// Decision 636: from the app, over the form, back to the app and out again. What this service does not know stays in the
/// cookie, and goes into no address.
#[tokio::test]
async fn choices_of_other_apps_survive_a_sign_in() {
    let Some((db, pool)) = TestDb::with_accounts("choices").await else {
        return;
    };
    let mut browser = Browser::new(&router_with(&pool, HOSTED));
    let before = "theme=light&text=large&contrast=more";
    let cookie = (before.into(), "/".into());
    browser.cookies.insert("mrt3d_prefs".into(), cookie);
    const BACK: &str = "https://app.example.org/view";
    let kept = KEPT.replace(NAMED, &format!("{NAMED}&text=large&contrast=more"));

    let link = format!("/sign-in?{NAMED}&text=larger&view=text&return_to={BACK}");
    let page = browser.get(&link).await;
    assert_eq!(page.set_cookies(), [&kept]);
    let field = format!(r#"name="return_to" value="{BACK}?theme=dark&#38;lang=en""#);
    assert!(page.text.contains(&field), "{}", page.text);

    browser.origin = Some("https://auth.example.org".into());
    let to = format!("{BACK}?{NAMED}");
    let fields = [("login", "otto"), ("password", RIGHT), ("return_to", &to)];
    assert_eq!(browser.post("/sign-in", &fields).await.location(), to);

    browser.origin = Some("https://app.example.org".into());
    let sign_out = format!("/v1/session/sign-out?{NAMED}");
    let answer = browser.post(&sign_out, &[("return_to", BACK)]).await;
    assert_eq!(answer.set_cookies().last(), Some(&&*kept));
    assert!(!answer.location().contains("text"));
    db.drop().await;
}

#[tokio::test]
async fn every_page_keeps_the_theme_and_the_language_of_its_address_and_nothing_else_does() {
    let mut browser = Browser::new(&router_with(&unreachable_pool(), HOSTED));
    for (path, status) in [
        ("/", 303),
        ("/sign-in", 200),
        ("/signed-out", 200),
        ("/forgot", 200),
        ("/account", 303),
        ("/setup/a", 503),
        ("/nope", 404),
    ] {
        let answer = browser.get(&format!("{path}?{NAMED}")).await;
        let kept = answer.set_cookies();
        assert_eq!((answer.status, kept), (status, vec![KEPT]), "{path}");
    }
    for path in [
        "/healthz",
        "/readyz",
        "/.well-known/jwks.json",
        "/assets/app.css",
        "/avatars/a.jpg",
        "/v1/session",
    ] {
        let answer = browser.get(&format!("{path}?{NAMED}")).await;
        assert!(answer.set_cookies().is_empty(), "{path}");
    }
    // Nor does a request that the origin check refuses.
    browser.origin = Some("https://example.com".into());
    let answer = browser.post(&format!("/sign-in?{NAMED}"), &[]).await;
    assert_eq!((answer.status, answer.set_cookies().len()), (403, 0));
}
