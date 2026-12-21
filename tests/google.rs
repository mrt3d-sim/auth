//! Sign-in with Google against a provider of our own: who gets in, what links an account, and every answer that must
//! not count. No test asks Google.

mod common;

use std::{sync::Arc, time::Instant};

use auth::{
    App,
    google::{Flow, Intent, Proof},
};
use common::{
    Answer, Browser, DASHBOARD, Log, ORIGIN, RIGHT, TestDb, app_with_patience, config,
    provider::{Change, Provider, asked},
    router, run, texts,
};
use sqlx::PgPool;

const NEW: &str = "another hunter2 sentence";
const EDI: &str = "hunter2-sub-of-edi";
const COOKIE: &str = "mrt3d_google";
const LINK: [(&str, &str); 2] = [("intent", "link"), ("current", RIGHT)];

async fn start(test: &str) -> Option<(TestDb, PgPool, Provider, App)> {
    let (db, pool) = TestDb::with_accounts(&format!("google_{test}")).await?;
    let provider = Provider::start().await;
    let app = provider.app(&pool, &[]);
    Some((db, pool, provider, app))
}

async fn give(pool: &PgPool, login: &str, sub: &str) {
    let sql = format!("UPDATE auth.users SET google_sub = '{sub}' WHERE login = '{login}'");
    assert_eq!(run(pool, &sql).await.unwrap(), 1);
}

/// Presses the button; returns the address at the provider.
async fn press(browser: &mut Browser, fields: &[(&str, &str)]) -> String {
    let answer = browser.post("/google/start", fields).await;
    let to = answer.location();
    assert!(to.contains("/authorize?"), "{to}");
    to.to_owned()
}

/// The whole way for the sign-in page.
async fn sign_in(browser: &mut Browser, provider: &Provider, sub: &str) -> Answer {
    let to = press(browser, &[("intent", "sign_in")]).await;
    let back = provider.approve(&to, sub, "e@example.org");
    browser.get(&back).await
}

async fn link(browser: &mut Browser, provider: &Provider, sub: &str) -> Answer {
    let to = press(browser, &[LINK[0], LINK[1], ("return_to", DASHBOARD)]).await;
    let back = provider.approve(&to, sub, "e@example.org");
    browser.get(&back).await
}

/// An open link as a call of the admin makes it, and its code.
async fn new_link(pool: &PgPool, kind: &str, login: &str) -> String {
    let code = uuid::Uuid::new_v4().simple().to_string();
    let hash = format!("sha256('{code}')");
    let end = "now() + interval '72 hours'";
    let sql = match kind {
        "setup" => format!(
            "INSERT INTO auth.setup_links (code_hash, user_id, expires_at)
             SELECT {hash}, id, {end} FROM auth.users WHERE login = '{login}'"
        ),
        _ => format!(
            "WITH i AS (INSERT INTO auth.invitations (code_hash, email, login, expires_at)
                        VALUES ({hash}, '{login}@example.org', '{login}', {end}) RETURNING id)
             INSERT INTO auth.invitation_roles SELECT id, 'operator' FROM i"
        ),
    };
    assert_eq!(run(pool, &sql).await.unwrap(), 1);
    code
}

async fn actions(pool: &PgPool, login: &str) -> Vec<String> {
    let sql = format!(
        "SELECT action FROM auth.audit_log WHERE action LIKE 'user.%' AND actor_id =
            (SELECT id FROM auth.users WHERE login = '{login}') ORDER BY id"
    );
    texts(pool, &sql).await
}

#[tokio::test]
async fn off_means_no_button_and_no_route() {
    let Some((db, pool)) = TestDb::with_accounts("google_off").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    assert!(!browser.get("/sign-in").await.text.contains("Google"));
    let code = new_link(&pool, "invitations", "nia").await;
    let page = browser.get(&format!("/invitations/{code}")).await;
    assert!(page.status == 200 && !page.text.contains("Google"));
    for path in [
        "/google/start",
        "/google/callback",
        "/account/google/unlink",
    ] {
        assert_eq!(browser.get(path).await.status, 404, "{path}");
        assert_eq!(browser.post(path, &[]).await.status, 404, "{path}");
    }
    browser.sign_in("edi", RIGHT).await.location();
    assert!(!browser.get("/account").await.text.contains("Google"));
    db.drop().await;
}

#[tokio::test]
async fn a_linked_account_signs_in_and_a_way_back_works_once() {
    let Some((db, pool, provider, app)) = start("flow").await else {
        return;
    };
    give(&pool, "edi", EDI).await;
    let (log, _guard) = Log::start();
    let mut browser = Browser::new(&auth::router(app));
    let page = browser.get("/sign-in").await;
    assert!(page.text.contains("Masuk dengan Google"));
    // Google's own button: its "G" in its colours, beside the words.
    assert!(page.text.contains(r#"<button class="btn btn-google" name="intent" value="sign_in"><svg class="google-mark" width="20""#));
    let policy = page.header("content-security-policy");
    let form = format!("http://localhost:5174 {}; frame", provider.issuer());
    assert!(policy.contains(&form), "{policy}");

    let return_to = "http://localhost:5174/?run=1#a";
    let fields = [("intent", "sign_in"), ("return_to", return_to)];
    let answer = browser.post("/google/start", &fields).await;
    let to = answer.location().to_owned();
    assert_eq!(
        asked(&to)["redirect_uri"],
        format!("{ORIGIN}/google/callback")
    );
    let set = answer.set_cookies();
    assert_eq!(set.len(), 1);
    assert!(
        set[0].starts_with("mrt3d_google=")
            && set[0].ends_with("; Path=/google/callback; HttpOnly; SameSite=Lax; Max-Age=600"),
        "{set:?}"
    );
    // What only this service may know is not in the address.
    assert!(!to.contains("hunter2") && !to.contains("verifier"));

    let kept = browser.clone();
    let back = provider.approve(&to, EDI, "hunter2@example.org");
    let answer = browser.get(&back).await;
    assert_eq!(answer.location(), return_to);
    let cleared = answer.set_cookies();
    assert_eq!(cleared.len(), 3, "{cleared:?}");
    assert!(cleared[2].starts_with("mrt3d_google=;") && cleared[2].ends_with("Max-Age=0"));
    assert_eq!(browser.state().await, "signed_in");
    let methods = "SELECT method || ' ' || (SELECT login FROM auth.users WHERE id = user_id) FROM auth.sessions";
    assert_eq!(texts(&pool, methods).await, ["google edi"]);

    // The same address again: without the cookie, with the one from before, and in another browser.
    for mut again in [browser.clone(), kept] {
        let before = again.cookie(COOKIE).to_owned();
        let answer = again.get(&back).await;
        assert_eq!(answer.status, 400, "{before}");
        assert!(answer.text.contains("sudah tidak berlaku"));
        assert_eq!(answer.set_cookies().len(), 1);
    }
    assert_eq!(texts(&pool, methods).await.len(), 1);

    // Only `sub` is stored, and nothing of it all is logged.
    let stored = "SELECT u::text || a::text FROM auth.users u, auth.audit_log a";
    assert!(!texts(&pool, stored).await.concat().contains("hunter2@"));
    let lines = serde_json::to_string(&log.take()).unwrap();
    for part in ["state", "code", "/authorize"] {
        assert!(!lines.contains(&format!("{part}=")), "{lines}");
    }
    assert!(lines.contains("signed in with Google"));
    db.drop().await;
}

#[tokio::test]
async fn nobody_gets_an_account_from_google() {
    let Some((db, pool, provider, app)) = start("unknown").await else {
        return;
    };
    let everything = "SELECT (SELECT count(*) FROM auth.users)::text || ' ' ||
        (SELECT count(*) FROM auth.sessions) || ' ' || (SELECT count(*) FROM auth.audit_log)";
    run(
        &pool,
        "UPDATE auth.users SET email = 'edi@example.org' WHERE login = 'edi'",
    )
    .await
    .unwrap();
    give(&pool, "otto", "disabled").await;
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'otto'",
    )
    .await
    .unwrap();
    let before = texts(&pool, everything).await;
    let mut browser = Browser::new(&auth::router(app));
    let mut pages = Vec::new();
    // Not by the address either, and a disabled account looks like none.
    for sub in ["stranger", "disabled"] {
        let fields = [("intent", "sign_in"), ("return_to", DASHBOARD)];
        let to = press(&mut browser, &fields).await;
        let answer = browser
            .get(&provider.approve(&to, sub, "edi@example.org"))
            .await;
        let to = answer.location().to_owned();
        assert_eq!(
            to,
            "/sign-in?problem=google_unknown&return_to=http%3A%2F%2Flocalhost%3A5173%2F"
        );
        assert_eq!(answer.set_cookies().len(), 1);
        let page = browser.get(&to).await;
        assert!(page.status == 200 && page.text.contains("belum terhubung"));
        pages.push(to);
    }
    assert_eq!(texts(&pool, everything).await, before);
    db.drop().await;
}

#[tokio::test]
async fn an_answer_that_is_not_right_signs_nobody_in() {
    let Some((db, pool, provider, app)) = start("wrong").await else {
        return;
    };
    give(&pool, "edi", EDI).await;
    let (log, _guard) = Log::start();
    let mut browser = Browser::new(&auth::router(app));
    let wrong: [(&str, Change); 15] = [
        ("from another sign-in", |c| c["nonce"] = "x".into()),
        ("from another sign-in", |c| c["nonce"] = ().into()),
        ("for another client", |c| c["aud"] = "other".into()),
        ("for another client", |c| c["azp"] = "other".into()),
        ("cannot be read", |c| c["aud"] = vec!["other", "x"].into()),
        ("from another issuer", |c| {
            c["iss"] = "https://accounts.google.com".into()
        }),
        ("wrong signature", |c| c["sign"] = "other key".into()),
        ("names no key", |c| c["sign"] = "none".into()),
        ("has expired", |c| {
            c["exp"] = (c["iat"].as_i64().unwrap() - 120).into()
        }),
        ("not made just now", |c| {
            c["iat"] = (c["iat"].as_i64().unwrap() - 3000).into()
        }),
        ("not made just now", |c| {
            c["iat"] = (c["iat"].as_i64().unwrap() + 3000).into()
        }),
        ("cannot be read", |c| c["exp"] = ().into()),
        ("cannot be read", |c| c["sub"] = ().into()),
        ("names nobody", |c| c["sub"] = "".into()),
        ("cannot be read", |c| c["iat"] = ().into()),
    ];
    for (why, change) in wrong {
        let to = press(&mut browser, &[("intent", "sign_in")]).await;
        let back = provider.approve_with(&to, EDI, "e@example.org", change);
        let answer = browser.get(&back).await;
        assert_eq!(answer.location(), "/sign-in?problem=google_failed", "{why}");
        let lines = serde_json::to_string(&log.take()).unwrap();
        assert!(lines.contains(why), "{why}: {lines}");
    }

    // One address comes back at most twenty times.
    browser.peer.set_ip([192, 0, 2, 2].into());
    // The provider refuses the code, or sends none.
    let to = press(&mut browser, &[("intent", "sign_in")]).await;
    let state = asked(&to)["state"].clone();
    for (query, problem) in [
        ("code=unknown", "failed"),
        ("", "failed"),
        ("error=server_error&code=x", "failed"),
        ("error=access_denied", "cancelled"),
    ] {
        let mut browser = browser.clone();
        let to = press(&mut browser, &[("intent", "sign_in")]).await;
        let state = &asked(&to)["state"];
        let answer = browser
            .get(&format!("/google/callback?state={state}&{query}"))
            .await;
        let expected = format!("/sign-in?problem=google_{problem}");
        assert_eq!(answer.location(), expected, "{query}");
        assert!(!browser.cookies.contains_key(COOKIE));
    }
    let lines = serde_json::to_string(&log.take()).unwrap();
    assert!(lines.contains("answered 400 invalid_grant"), "{lines}");

    // A state that is not the one of the cookie, none, two, or a cookie that somebody wrote.
    let back = provider.approve(&to, EDI, "e@example.org");
    let good = browser.clone();
    for query in [
        back.replace(&state, "0"),
        back.replace("state=", "other="),
        format!("{back}&state={state}"),
    ] {
        let mut browser = good.clone();
        assert_eq!(browser.get(&query).await.status, 400, "{query}");
    }
    let mut forged = good.clone();
    forged.cookies.get_mut(COOKIE).unwrap().0.push('A');
    assert_eq!(forged.get(&back).await.status, 400);
    assert!(
        texts(&pool, "SELECT id::text FROM auth.sessions")
            .await
            .is_empty()
    );

    // After all that the right one still works, also with a key that is new since the last time.
    provider.change_key("second");
    let mut browser = good;
    assert_eq!(
        browser.get(&back).await.location(),
        "http://localhost:8082/admin"
    );
    db.drop().await;
}

#[tokio::test]
async fn a_provider_in_trouble_costs_little_time() {
    let Some((db, pool, provider, _)) = start("trouble").await else {
        return;
    };
    let (log, _guard) = Log::start();
    for (trouble, why) in [
        ("error", "answered 502"),
        ("redirect", "answered 303"),
        ("huge", "cannot read the answer"),
        ("other issuer", "describes another one"),
        ("other page", "describes another one"),
        ("plain http", "describes another one"),
        ("no json", "something else"),
        ("silent", "cannot ask the provider"),
    ] {
        provider.trouble(trouble);
        // Only the last one is about the limit.
        let patience = if trouble == "silent" { 1 } else { 100 };
        let app = app_with_patience(&pool, &provider.settings(&[]), patience);
        let mut browser = Browser::new(&auth::router(app));
        let begin = Instant::now();
        let answer = browser
            .post("/google/start", &[("intent", "sign_in")])
            .await;
        assert_eq!(
            answer.location(),
            "/sign-in?problem=google_failed",
            "{trouble}"
        );
        assert!(answer.set_cookies().is_empty());
        assert!(begin.elapsed().as_secs() < 15, "{trouble}");
        let lines = serde_json::to_string(&log.take()).unwrap();
        assert!(lines.contains(why), "{trouble}: {lines}");
    }
    let page = Browser::new(&auth::router(provider.app(&pool, &[])))
        .get("/sign-in?problem=google_failed")
        .await;
    assert!(page.text.contains("Google tidak memberi jawaban"));
    db.drop().await;
}

#[tokio::test]
async fn the_return_address_is_checked_at_both_ends() {
    let Some((db, pool, provider, app)) = start("return").await else {
        return;
    };
    give(&pool, "otto", "sub").await;
    let mut browser = Browser::new(&auth::router(app.clone()));
    let fields = [("intent", "sign_in"), ("return_to", "http://example.org/")];
    let to = press(&mut browser, &fields).await;
    let answer = browser
        .get(&provider.approve(&to, "sub", "o@example.org"))
        .await;
    assert_eq!(answer.location(), "http://localhost:5173/");

    // An app that is not allowed any more when the person comes back.
    let fields = [
        ("intent", "sign_in"),
        ("return_to", "http://localhost:5174/"),
    ];
    let to = press(&mut browser, &fields).await;
    let mut later = app;
    later.config = Arc::new(config(&[(
        "AUTH_ALLOWED_ORIGINS",
        "http://localhost:8082,http://localhost:5173",
    )]));
    browser.app = auth::router(later);
    let answer = browser
        .get(&provider.approve(&to, "sub", "o@example.org"))
        .await;
    assert_eq!(answer.location(), "http://localhost:5173/");
    db.drop().await;
}

#[tokio::test]
async fn the_cookie_has_the_prefix_over_https() {
    let Some((db, pool, provider, _)) = start("https").await else {
        return;
    };
    let app = provider.app(
        &pool,
        &[
            ("AUTH_PUBLIC_ORIGIN", "https://auth.example.org"),
            ("AUTH_COOKIE_DOMAIN", "example.org"),
        ],
    );
    let mut browser = Browser::new(&auth::router(app));
    browser.origin = Some("https://auth.example.org".into());
    let answer = browser
        .post("/google/start", &[("intent", "sign_in")])
        .await;
    let callback = "https://auth.example.org/google/callback";
    assert_eq!(asked(answer.location())["redirect_uri"], callback);
    let cookie = answer.set_cookies()[0];
    assert!(
        cookie.starts_with("__Host-mrt3d_google=")
            && cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=600"),
        "{cookie}"
    );
    db.drop().await;
}

#[tokio::test]
async fn the_credentials_of_an_open_session_link_and_unlink() {
    let Some((db, pool, provider, app)) = start("link").await else {
        return;
    };
    let mut laptop = Browser::new(&auth::router(app));
    let mut phone = laptop.clone();
    for browser in [&mut laptop, &mut phone] {
        browser.sign_in("edi", RIGHT).await.location();
    }
    let version = "SELECT security_version::text FROM auth.users WHERE login = 'edi'";
    assert_eq!(texts(&pool, version).await, ["1"]);
    let page = laptop.get("/account").await.text;
    assert!(page.contains("Hubungkan akun Google"), "{page}");
    assert!(
        page.contains(
            r#"class="btn btn-google" name="intent" value="link"><svg class="google-mark""#
        ),
        "{page}"
    );

    // By way of a new access token, because the version went up; both browsers stay signed in.
    let answer = link(&mut laptop, &provider, EDI).await;
    let to = answer.location().to_owned();
    assert!(to.starts_with("/v1/session/resume?return_to="), "{to}");
    let to = laptop.get(&to).await.location().to_owned();
    let expected = "/account?done=google_linked&return_to=http%3A%2F%2Flocalhost%3A5173%2F";
    assert_eq!(to, format!("{ORIGIN}{expected}"));
    let page = laptop.get(expected).await.text;
    assert!(page.contains("Akun Google terhubung.") && page.contains("Putuskan akun Google"));
    // Undoing it does not look like Google's button.
    assert!(
        page.contains(r#"<button class="btn btn-danger"><svg class="google-mark" width="16""#),
        "{page}"
    );
    assert_eq!(texts(&pool, version).await, ["2"]);
    assert_eq!(phone.state().await, "expired");
    assert_eq!(phone.refresh().await, 204);

    // A second one, and one that somebody else has.
    let answer = link(&mut laptop, &provider, "another").await;
    assert!(
        answer
            .location()
            .starts_with("/account?problem=google_second")
    );
    let mut otto = Browser::new(&laptop.app);
    otto.sign_in("otto", RIGHT).await.location();
    let answer = link(&mut otto, &provider, EDI).await;
    let to = answer.location().to_owned();
    assert!(to.starts_with("/account?problem=google_taken"), "{to}");
    assert!(otto.get(&to).await.text.contains("akun MRT3D Sim lain"));
    assert_eq!(otto.state().await, "signed_in");

    // Started in one session and finished in another, or in none.
    let to = press(&mut otto, &LINK).await;
    let back = provider.approve(&to, "sub of otto", "o@example.org");
    let mut other = otto.clone();
    for name in ["mrt3d_access", "mrt3d_refresh"] {
        let cookie = laptop.cookies[name].clone();
        other.cookies.insert(name.into(), cookie);
    }
    assert_eq!(other.get(&back).await.status, 400);
    let to = press(&mut otto, &LINK).await;
    let back = provider.approve(&to, "sub of otto", "o@example.org");
    otto.post("/v1/session/sign-out", &[]).await;
    assert_eq!(otto.get(&back).await.status, 400);
    let links = "SELECT login FROM auth.users WHERE google_sub IS NOT NULL";
    assert_eq!(texts(&pool, links).await, ["edi"]);
    // Nobody signed in: first the sign-in page.
    let answer = otto.post("/google/start", &[("intent", "link")]).await;
    assert!(answer.location().starts_with("/sign-in?return_to="));

    // The access token ran out at Google; the session goes on.
    otto.sign_in("otto", RIGHT).await.location();
    let to = press(&mut otto, &LINK).await;
    otto.cookies.get_mut("mrt3d_access").unwrap().0 = "old".into();
    let back = provider.approve(&to, "sub of otto", "o@example.org");
    let answer = otto.get(&back).await;
    assert!(answer.location().starts_with("/v1/session/resume"));

    // Without Google: every session that it may have opened ends, and this browser stays.
    phone.cookies.clear();
    sign_in(&mut phone, &provider, EDI).await.location();
    let answer = laptop.post("/account/google/unlink", &LINK[1..]).await;
    let to = laptop.get(answer.location()).await.location().to_owned();
    assert_eq!(to, format!("{ORIGIN}/account?done=google_unlinked"));
    assert_eq!(laptop.state().await, "signed_in");
    assert_eq!(phone.state().await, "signed_out");
    assert_eq!(texts(&pool, version).await, ["3"]);
    let answer = sign_in(&mut phone, &provider, EDI).await;
    assert_eq!(answer.location(), "/sign-in?problem=google_unknown");
    assert_eq!(
        actions(&pool, "edi").await,
        ["user.google_linked", "user.google_unlinked"]
    );
    db.drop().await;
}

/// Whoever stole a session must not be able to stay with a Google account of their own.
#[tokio::test]
async fn an_open_session_alone_neither_links_nor_unlinks() {
    let Some((db, pool, provider, app)) = start("proof").await else {
        return;
    };
    let google = app.google.clone().unwrap();
    let (log, _guard) = Log::start();
    let mut browser = Browser::new(&auth::router(app));
    browser.sign_in("edi", RIGHT).await.location();
    let linked = "SELECT login FROM auth.users WHERE google_sub IS NOT NULL";
    let none: [String; 0] = [];

    // Missing, empty and wrong: nobody is sent to Google, and what was typed does not come back.
    let wrong = "hunter2 of somebody else";
    for proof in [vec![], vec![("current", "")], vec![("current", wrong)]] {
        let mut fields = vec![("intent", "link"), ("return_to", DASHBOARD)];
        fields.extend(proof);
        let answer = browser.post("/google/start", &fields).await;
        assert_eq!(answer.status, 422);
        assert!(answer.set_cookies().is_empty());
        assert!(answer.text.contains("salah atau belum diisi"));
        assert!(answer.text.contains("wrong or missing"));
        assert!(!answer.text.contains(wrong));
        let back = format!(r#"name="return_to" value="{DASHBOARD}/""#);
        assert!(answer.text.contains(&back), "the way back is kept");
    }

    // A flow that started as a sign-in, which needs no proof, links nothing.
    let to = press(&mut browser, &[("intent", "sign_in")]).await;
    let back = provider.approve(&to, "thief", "e@example.org");
    let answer = browser.get(&back).await;
    assert_eq!(answer.location(), "/sign-in?problem=google_unknown");
    // The proof of another account, and that of another session.
    let ids = "SELECT s.id || ' ' || s.user_id FROM auth.sessions s";
    let ids = texts(&pool, ids).await[0].clone();
    let (session, user) = ids.split_once(' ').unwrap();
    let (session, user) = (session.parse().unwrap(), user.parse().unwrap());
    let other = uuid::Uuid::new_v4();
    for (proof, status) in [
        (
            Proof {
                session,
                user: other,
            },
            303,
        ),
        (
            Proof {
                session: other,
                user,
            },
            400,
        ),
    ] {
        let flow = Flow::new(Intent::Link(proof), None);
        let to = google.address(&flow).await.unwrap();
        let cookie = (google.seal(&flow).unwrap(), "/google/callback".to_owned());
        browser.cookies.insert(COOKIE.into(), cookie);
        let back = provider.approve(&to, "thief", "e@example.org");
        let answer = browser.get(&back).await;
        assert_eq!(answer.status, status);
        assert!(status == 400 || answer.location() == "/account");
    }
    assert_eq!(texts(&pool, linked).await, none);

    // The right one, and then credentials that changed while the person was at Google: the proof is worth nothing.
    let to = press(&mut browser, &LINK).await;
    let back = provider.approve(&to, EDI, "e@example.org");
    let mut stale = browser.clone();
    let fields = [LINK[1], ("password", NEW), ("again", NEW)];
    let answer = browser.post("/account/credentials", &fields).await;
    assert_eq!(answer.location(), "/account?done=credentials");
    stale.get(&back).await;
    assert_eq!(texts(&pool, linked).await, none);
    let fields = [LINK[0], ("current", NEW)];
    let to = press(&mut browser, &fields).await;
    let back = provider.approve(&to, EDI, "e@example.org");
    let answer = browser.get(&back).await;
    browser.get(answer.location()).await.location();
    assert_eq!(texts(&pool, linked).await, ["edi"]);

    // The same for unlinking, also right after a sign-in with Google.
    sign_in(&mut browser, &provider, EDI).await.location();
    for proof in [vec![], vec![("current", wrong)]] {
        let answer = browser.post("/account/google/unlink", &proof).await;
        assert_eq!(answer.status, 422);
        assert!(answer.text.contains("salah atau belum diisi") && !answer.text.contains(wrong));
    }
    assert_eq!(texts(&pool, linked).await, ["edi"]);
    // Those were five wrong ones together: linking, unlinking and the sign-in page share one allowance.
    let answer = browser
        .post("/google/start", &[LINK[0], ("current", NEW)])
        .await;
    assert!(answer.status == 429 && answer.text.contains("Terlalu banyak percobaan"));
    assert_eq!(texts(&pool, linked).await, ["edi"]);
    assert!(!log.take().is_empty());
    db.drop().await;
}

#[tokio::test]
async fn an_invitation_needs_the_invited_address_and_then_first_credentials_are_possible() {
    let Some((db, pool, provider, app)) = start("invitation").await else {
        return;
    };
    let code = new_link(&pool, "invitations", "nia").await;
    let by_olga =
        "UPDATE auth.invitations SET invited_by = (SELECT id FROM auth.users WHERE login = 'olga')";
    run(&pool, by_olga).await.unwrap();
    let page = format!("/invitations/{code}");
    let mut browser = Browser::new(&auth::router(app));
    let html = browser.get(&page).await.text;
    assert!(
        html.contains(r#"formaction="/google/start" formnovalidate"#),
        "{html}"
    );
    // The button sends the whole form.
    let fields = [
        ("code", &*code),
        ("display_name", "Nia N."),
        ("password", ""),
        ("again", ""),
        ("intent", "invitation"),
    ];

    let long = "x".repeat(81);
    let mut too_long = fields;
    too_long[1].1 = &long;
    let answer = browser.post("/google/start", &too_long).await;
    let to = answer.location().to_owned();
    let html = browser.get(&to).await.text;
    assert!(html.contains("harus 1 sampai 80") && html.contains(&long));

    for (email, change) in [
        ("other@example.org", (|_| {}) as Change),
        ("nia@example.org", |c| c["email_verified"] = false.into()),
        ("nia@example.org", |c| c["email_verified"] = ().into()),
        ("nia@example.org", |c| c["email"] = ().into()),
    ] {
        let to = press(&mut browser, &fields).await;
        let back = provider.approve_with(&to, "sub of nia", email, change);
        let to = browser.get(&back).await.location().to_owned();
        assert_eq!(to, format!("{page}?problem=google_email&name=Nia+N."));
        let html = browser.get(&to).await.text;
        assert!(html.contains("bukan alamat yang diundang") && html.contains(r#"value="Nia N.""#));
    }
    let accounts = "SELECT login FROM auth.users WHERE login = 'nia'";
    assert!(texts(&pool, accounts).await.is_empty());

    let to = press(&mut browser, &fields).await;
    let back = provider.approve(&to, "sub of nia", "Nia@Example.org");
    assert_eq!(
        browser.get(&back).await.location(),
        "http://localhost:5173/"
    );
    let session = browser.get("/v1/session").await.json();
    assert_eq!(session["user"]["display_name"], "Nia N.");
    assert_eq!(
        actions(&pool, "nia").await,
        ["user.created", "user.google_linked"]
    );
    assert_eq!(browser.get(&page).await.status, 410);
    let answer = browser.post("/google/start", &fields).await;
    assert_eq!(answer.status, 410);

    // Google is the only way in, so it stays.
    assert!(
        browser
            .get("/account")
            .await
            .text
            .contains("satu-satunya cara masuk")
    );
    let answer = browser.post("/account/google/unlink", &[]).await;
    assert_eq!(answer.location(), "/account?problem=google_last");
    let sub = "SELECT google_sub FROM auth.users WHERE login = 'nia'";
    assert_eq!(texts(&pool, sub).await, ["sub of nia"]);
    // Google verified the address, so it does not hang on who invited.
    let proven = "SELECT login FROM auth.users WHERE login = 'nia' AND email_set_by IS NULL";
    assert_eq!(texts(&pool, proven).await, ["nia"]);

    // Own credentials without old ones: only a moment after Google.
    let first = [("password", NEW), ("again", NEW)];
    run(
        &pool,
        "UPDATE auth.sessions SET created_at = now() - interval '16 minutes'",
    )
    .await
    .unwrap();
    let html = browser.get("/account").await.text;
    assert!(html.contains("Masuk lagi dengan Google") && !html.contains(r#"id="again""#));
    assert!(html.contains("nia@example.org") && !html.contains(r#"id="email""#));
    let answer = browser.post("/account/credentials", &first).await;
    assert!(answer.status == 422 && answer.text.contains("lebih dari 15 menit"));
    for (path, fields) in [
        ("/account/google/unlink", &[][..]),
        ("/google/start", &LINK[..1]),
        ("/account/email", &[("email", "new@example.org")]),
    ] {
        let answer = browser.post(path, fields).await;
        assert!(answer.status == 422 && answer.text.contains("lebih dari 15 menit"));
        // The stored address and not the refused one.
        assert!(answer.text.contains("<b>nia@example.org</b>"), "{path}");
    }
    let mut guess = first.to_vec();
    guess.push(("current", ""));
    assert_eq!(
        browser.post("/account/credentials", &guess).await.status,
        422
    );
    let hash = "SELECT 'set' FROM auth.users WHERE login = 'nia' AND credential_hash IS NOT NULL";
    assert!(texts(&pool, hash).await.is_empty());

    let account = format!("{ORIGIN}/account");
    let fields = [("intent", "sign_in"), ("return_to", &*account)];
    let to = press(&mut browser, &fields).await;
    let back = provider.approve(&to, "sub of nia", "nia@example.org");
    assert_eq!(browser.get(&back).await.location(), account);
    let html = browser.get("/account").await.text;
    assert!(html.contains(r#"id="again""#) && !html.contains(r#"id="current""#));
    assert!(html.contains(r#"id="email""#) && !html.contains(r#"name="current""#));
    // The address of now again, because a new one waits for a message.
    let address = [("email", "nia@example.org")];
    let answer = browser.post("/account/email", &address).await;
    assert_eq!(answer.location(), "/account?done=email");
    let answer = browser.post("/account/credentials", &first).await;
    assert_eq!(answer.location(), "/account?done=credentials");
    assert_eq!(browser.state().await, "signed_in");
    // From now on the old ones are asked, however fresh the sign-in is.
    sign_in(&mut browser, &provider, "sub of nia")
        .await
        .location();
    let answer = browser.post("/account/credentials", &first).await;
    assert!(answer.status == 422 && answer.text.contains("sekarang salah"));
    assert_eq!(browser.sign_in("nia", NEW).await.status, 303);
    db.drop().await;
}

#[tokio::test]
async fn a_set_up_link_takes_google_too_and_an_account_without_a_name_gets_its_username() {
    let Some((db, pool, provider, app)) = start("setup").await else {
        return;
    };
    give(&pool, "olga", "sub of olga").await;
    let mut before = Browser::new(&auth::router(app));
    before.sign_in("edi", RIGHT).await.location();
    let code = new_link(&pool, "setup", "edi").await;
    let mut browser = Browser::new(&before.app);
    let fields = [("code", &*code), ("intent", "setup")];

    let to = press(&mut browser, &fields).await;
    let back = provider.approve(&to, "sub of olga", "o@example.org");
    let to = browser.get(&back).await.location().to_owned();
    assert_eq!(to, format!("/setup/{code}?problem=google_taken"));
    assert_eq!(
        browser.get(&to).await.status,
        200,
        "the link is not used up"
    );

    let to = press(&mut browser, &fields).await;
    let back = provider.approve(&to, EDI, "any@example.org");
    assert_eq!(
        browser.get(&back).await.location(),
        "http://localhost:8082/admin"
    );
    assert_eq!(browser.state().await, "signed_in");
    assert_eq!(before.state().await, "signed_out");
    assert_eq!(browser.get(&format!("/setup/{code}")).await.status, 410);
    // The old credentials are gone with it.
    assert_eq!(
        actions(&pool, "edi").await,
        ["user.google_linked", "user.credentials_changed"]
    );
    assert_eq!(before.sign_in("edi", RIGHT).await.status, 401);

    // Used up by somebody else while the person was at Google.
    let code = new_link(&pool, "invitations", "nia").await;
    let fields = [("code", &*code), ("intent", "invitation")];
    let mut second = browser.clone();
    let first = press(&mut browser, &fields).await;
    let late = press(&mut second, &fields).await;
    let back = provider.approve(&first, "sub of nia", "nia@example.org");
    browser.get(&back).await.location();
    let name = "SELECT display_name FROM auth.users WHERE login = 'nia'";
    assert_eq!(texts(&pool, name).await, ["nia"]);
    let back = provider.approve(&late, "another", "nia@example.org");
    let to = second.get(&back).await;
    let page = match to.status {
        303 => second.get(to.location()).await,
        _ => to,
    };
    assert_eq!(page.status, 410);

    for (fields, status) in [
        ([("intent", "setup"), ("code", "0000")], 404),
        ([("intent", "nonsense"), ("code", "")], 422),
        ([("intent", "Link"), ("code", "")], 422),
    ] {
        let answer = browser.post("/google/start", &fields).await;
        assert_eq!(answer.status, status, "{fields:?}");
    }
    db.drop().await;
}

/// Whoever had the other way in, for example a thief who linked a Google account, must not keep it.
#[tokio::test]
async fn a_set_up_link_leaves_only_the_way_in_that_was_chosen() {
    let Some((db, pool, provider, app)) = start("one_way").await else {
        return;
    };
    let ways = "SELECT concat_ws(' ', CASE WHEN credential_hash IS NOT NULL THEN 'credentials' END, google_sub)
        FROM auth.users WHERE login = 'edi'";
    let says = "Cara masuk lain ke akun ini dihapus";
    let mut browser = Browser::new(&auth::router(app));

    // Own credentials stand beside the button for Google.
    let code = new_link(&pool, "setup", "edi").await;
    let html = browser.get(&format!("/setup/{code}")).await.text;
    assert!(
        html.contains(says) && html.contains("Any other way to sign in to this account is removed")
    );
    let without = router(&pool);
    let html = Browser::new(&without)
        .get(&format!("/setup/{code}"))
        .await
        .text;
    assert!(!html.contains(says), "nothing but credentials is there");

    give(&pool, "edi", "thief").await;
    assert_eq!(texts(&pool, ways).await, ["credentials thief"]);
    let html = Browser::new(&without)
        .get(&format!("/setup/{code}"))
        .await
        .text;
    assert!(html.contains(says), "also when Google is off");
    let fields = [("password", NEW), ("again", NEW)];
    let answer = browser.post(&format!("/setup/{code}"), &fields).await;
    assert_eq!(answer.status, 303);
    assert_eq!(texts(&pool, ways).await, ["credentials"]);
    let answer = sign_in(&mut Browser::new(&browser.app), &provider, "thief").await;
    assert_eq!(answer.location(), "/sign-in?problem=google_unknown");

    let code = new_link(&pool, "setup", "edi").await;
    let to = press(&mut browser, &[("code", &*code), ("intent", "setup")]).await;
    let back = provider.approve(&to, EDI, "any@example.org");
    browser.get(&back).await.location();
    assert_eq!(texts(&pool, ways).await, [EDI]);
    assert_eq!(browser.sign_in("edi", NEW).await.status, 401);
    let rows = "SELECT action || ' ' || detail FROM auth.audit_log WHERE action LIKE 'user.%'
        AND action <> 'user.created' ORDER BY id";
    assert_eq!(
        texts(&pool, rows).await,
        [
            "user.credentials_changed {}",
            "user.google_unlinked {}",
            "user.google_linked {}",
            r#"user.credentials_changed {"removed": true}"#,
        ]
    );
    db.drop().await;
}

/// The trigger in the database counts a Google account as a way in.
#[tokio::test]
async fn an_owner_with_google_only_counts_as_an_owner() {
    let Some((db, pool, provider, app)) = start("owner").await else {
        return;
    };
    give(&pool, "olga", "sub of olga").await;
    run(
        &pool,
        "UPDATE auth.users SET credential_hash = NULL WHERE login = 'olga'",
    )
    .await
    .unwrap();
    let mut browser = Browser::new(&auth::router(app));
    sign_in(&mut browser, &provider, "sub of olga")
        .await
        .location();
    let answer = browser.post("/account/google/unlink", &[]).await;
    assert_eq!(answer.location(), "/account?problem=google_last");
    let gone = "UPDATE auth.users SET google_sub = NULL WHERE login = 'olga'";
    assert!(run(&pool, gone).await.is_err());
    db.drop().await;
}

/// Polls, because the picture comes in the background.
async fn google_picture(pool: &PgPool) -> Option<String> {
    let sql = "SELECT id FROM auth.avatars WHERE source = 'google'";
    for _ in 0..100 {
        if let Some(id) = texts(pool, sql).await.pop() {
            return Some(id);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    None
}

#[tokio::test]
async fn the_picture_of_google_is_kept_here_and_goes_with_the_link() {
    let Some((db, pool, provider, app)) = start("picture").await else {
        return;
    };
    give(&pool, "edi", EDI).await;
    let mut browser = Browser::new(&auth::router(app));
    let in_with_picture = async |browser: &mut Browser| {
        let to = press(browser, &[("intent", "sign_in")]).await;
        let back = provider.approve_with(&to, EDI, "e@example.org", Provider::with_picture);
        browser.get(&back).await.location().to_owned()
    };
    in_with_picture(&mut browser).await;
    let id = google_picture(&pool)
        .await
        .expect("the picture from Google");
    let answer = browser.get(&format!("/avatars/{id}.jpg")).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("content-type"), "image/jpeg");
    let session = browser.get("/v1/session").await.json();
    let url = session["user"]["avatar_url"].as_str().unwrap();
    assert!(url.ends_with(&format!("/avatars/{id}.jpg")), "{url}");

    // The same picture again is no change.
    in_with_picture(&mut browser).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(google_picture(&pool).await.unwrap(), id);
    let set = "SELECT detail::text FROM auth.audit_log WHERE action = 'user.avatar_set'";
    assert_eq!(texts(&pool, set).await, [r#"{"source": "google"}"#]);

    // No upload while Google is linked.
    let page = browser.get("/account").await.text;
    assert!(!page.contains(r#"action="/account/avatar""#), "{page}");
    assert!(page.contains("Google tidak memberi tahu kami"), "{page}");

    // Unlinking takes the picture away.
    let answer = browser
        .post("/account/google/unlink", &[("current", RIGHT)])
        .await;
    assert!(
        answer.location().contains("google_unlinked"),
        "{}",
        answer.location()
    );
    assert_eq!(texts(&pool, "SELECT id FROM auth.avatars").await, [""; 0]);
    assert_eq!(browser.get(&format!("/avatars/{id}.jpg")).await.status, 404);
    let removed = "SELECT detail::text FROM auth.audit_log WHERE action = 'user.avatar_removed'";
    assert_eq!(texts(&pool, removed).await, [r#"{"source": "google"}"#]);
    db.drop().await;
}

#[tokio::test]
async fn a_picture_elsewhere_is_not_fetched_and_the_sign_in_works() {
    let Some((db, pool, provider, app)) = start("picture_elsewhere").await else {
        return;
    };
    give(&pool, "edi", EDI).await;
    let mut browser = Browser::new(&auth::router(app));
    let to = press(&mut browser, &[("intent", "sign_in")]).await;
    let back = provider.approve_with(&to, EDI, "e@example.org", |claims| {
        claims["picture"] = "https://evil.example.org/a.png".into();
    });
    browser.get(&back).await.location();
    assert_eq!(browser.state().await, "signed_in");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(texts(&pool, "SELECT id FROM auth.avatars").await, [""; 0]);
    db.drop().await;
}
