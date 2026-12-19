//! The page where a person changes the own account.

mod common;

use common::{Browser, Log, ORIGIN, RIGHT, TestDb, router, texts};

const WRONG: &str = "wrong horse battery";
const NEW: &str = "another hunter2 sentence";
const FROM: &str = "http://localhost:5174/?run=1";

#[tokio::test]
async fn needs_a_session_and_comes_back_after_the_sign_in() {
    let Some((db, pool)) = TestDb::with_accounts("account_session").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    let mut elsewhere = browser.clone();
    let answer = browser
        .get("/account?return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Frun%3D1")
        .await;
    let to = answer.location().to_owned();
    assert!(
        to.starts_with("/sign-in?return_to=http%3A%2F%2Flocalhost%3A8083%2Faccount"),
        "{to}"
    );
    let page = browser.get(&to).await.text;
    let back = format!("{ORIGIN}/account?return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Frun%3D1");
    assert!(page.contains(&format!(r#"value="{back}""#)), "{page}");
    let fields = [("login", "edi"), ("password", RIGHT), ("return_to", &back)];
    assert_eq!(browser.post("/sign-in", &fields).await.location(), back);
    let page = browser.get(back.strip_prefix(ORIGIN).unwrap()).await.text;
    assert!(
        page.contains(&format!(r#"href="{FROM}""#)) && page.contains("Sesi ini"),
        "{page}"
    );
    // The only page of this service that is a place to come back to.
    for other in ["/sign-out", "/v1/session/resume", "/account/name"] {
        let page = elsewhere
            .get(&format!("/sign-in?return_to={ORIGIN}{other}"))
            .await;
        assert!(!page.text.contains("name=\"return_to\""), "{other}");
    }

    // With an old token the page renews on the way; a form comes back with the name, but not saved.
    browser.cookies.get_mut("mrt3d_access").unwrap().0 = "old".into();
    let to = browser.get("/account").await.location().to_owned();
    assert!(to.starts_with("/v1/session/resume?return_to="), "{to}");
    assert_eq!(
        browser.get(&to).await.location(),
        format!("{ORIGIN}/account")
    );
    browser.cookies.get_mut("mrt3d_access").unwrap().0 = "old".into();
    let to = browser
        .post("/account/name", &[("display_name", "E. D.")])
        .await
        .location()
        .to_owned();
    let back = browser.get(&to).await.location().to_owned();
    let page = browser.get(back.strip_prefix(ORIGIN).unwrap()).await.text;
    assert!(
        page.contains(r#"value="E. D.""#) && page.contains("belum disimpan"),
        "{page}"
    );
    assert_eq!(
        texts(
            &pool,
            "SELECT display_name FROM auth.users WHERE login = 'edi'"
        )
        .await,
        ["edi"]
    );
    db.drop().await;
}

#[tokio::test]
async fn changes_the_name_the_credentials_and_the_sessions_of_oneself() {
    let Some((db, pool)) = TestDb::with_accounts("account_change").await else {
        return;
    };
    let (log, _guard) = Log::start();
    let mut phone = Browser::new(&router(&pool));
    let mut laptop = phone.clone();
    let mut other = phone.clone();
    for browser in [&mut phone, &mut laptop] {
        browser.sign_in("edi", RIGHT).await;
    }
    other.sign_in("otto", RIGHT).await;

    let answer = laptop
        .post(
            "/account/name",
            &[("display_name", " Edi E. "), ("return_to", FROM)],
        )
        .await;
    assert_eq!(
        answer.location(),
        "/account?done=name&return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Frun%3D1"
    );
    let page = laptop.get(answer.location()).await.text;
    assert!(
        page.contains("Nama tampilan disimpan") && page.contains(r#"value="Edi E.""#),
        "{page}"
    );
    assert_eq!(page.matches("<li>").count(), 2, "{page}");
    let answer = laptop.post("/account/name", &[("display_name", " ")]).await;
    assert!(answer.status == 422 && answer.text.contains("harus 1 sampai 80"));
    let answer = laptop
        .post("/account/name", &[("display_name", r#""><script>"#)])
        .await;
    assert!(
        !laptop
            .get(answer.location())
            .await
            .text
            .contains(r#""><script>"#)
    );

    for (current, first, second, text) in [
        (RIGHT, NEW, RIGHT, "tidak sama"),
        (RIGHT, "hunter2", "hunter2", "15 sampai 256"),
        (WRONG, NEW, NEW, "Kata sandi yang sekarang salah"),
    ] {
        let fields = [("current", current), ("password", first), ("again", second)];
        let answer = laptop.post("/account/credentials", &fields).await;
        assert!(
            answer.status == 422 && answer.text.contains(text),
            "{}",
            answer.text
        );
        assert!(!answer.text.contains("hunter2"));
        assert_eq!(phone.state().await, "signed_in");
    }
    let fields = [("current", RIGHT), ("password", NEW), ("again", NEW)];
    let answer = laptop.post("/account/credentials", &fields).await;
    assert_eq!(answer.location(), "/account?done=credentials");
    assert!(
        laptop
            .get("/account?done=credentials")
            .await
            .text
            .contains("Kata sandi baru disimpan")
    );
    assert_eq!(
        (laptop.state().await, phone.state().await),
        ("signed_in".into(), "signed_out".into())
    );
    assert_eq!(phone.sign_in("edi", RIGHT).await.status, 401);
    assert_eq!(phone.sign_in("edi", NEW).await.status, 303);

    assert_eq!(
        laptop.post("/account/sessions", &[]).await.location(),
        "/account?done=sessions"
    );
    let page = laptop.get("/account").await.text;
    assert!(
        page.matches("<li>").count() == 1 && !page.contains("Akhiri sesi lain"),
        "{page}"
    );
    assert_eq!(
        (phone.state().await, other.state().await),
        ("signed_out".into(), "signed_in".into())
    );
    let actions =
        "SELECT DISTINCT action FROM auth.audit_log a JOIN auth.users u ON u.id = a.actor_id
                    WHERE u.login = 'edi' ORDER BY 1";
    assert_eq!(
        texts(&pool, actions).await,
        [
            "session.revoked",
            "session.signed_in",
            "user.credentials_changed",
            "user.updated"
        ]
    );
    log.take();
    db.drop().await;
}

#[tokio::test]
async fn an_open_session_is_no_way_to_guess() {
    let Some((db, pool)) = TestDb::with_accounts("account_guess").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("edi", RIGHT).await;
    browser.cookies.remove("mrt3d_device");
    let fields = [("current", WRONG), ("password", NEW), ("again", NEW)];
    let mut answers = Vec::new();
    for _ in 0..12 {
        answers.push(browser.post("/account/credentials", &fields).await.status);
    }
    assert_eq!((answers[0], answers[11]), (422, 429), "{answers:?}");
    let throttled = "SELECT action FROM auth.audit_log WHERE action = 'session.throttled'";
    assert_eq!(texts(&pool, throttled).await.len(), 1);
    // A request from another site changes nothing.
    browser.origin = Some("http://example.org".into());
    assert_eq!(browser.post("/account/sessions", &[]).await.status, 403);
    db.drop().await;
}
