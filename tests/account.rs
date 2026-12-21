//! The page where a person changes the own account.

mod common;

use common::{Browser, Log, ORIGIN, RIGHT, TestDb, router, run, texts};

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
    // By way of a new token, because that has the name as well.
    let answer = laptop.get(answer.location()).await;
    let to = answer.location().strip_prefix(ORIGIN).unwrap();
    assert_eq!(
        to,
        "/account?done=name&return_to=http%3A%2F%2Flocalhost%3A5174%2F%3Frun%3D1"
    );
    let page = laptop.get(to).await.text;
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
    laptop.get(answer.location()).await.location();
    // In the field, and in the header, which has it from the token.
    for path in ["/account", "/nope"] {
        let page = laptop.get(path).await.text;
        assert!(page.contains("&#62;&#60;script") && !page.contains(r#""><script>"#));
    }

    for (current, first, second, text) in [
        (RIGHT, NEW, RIGHT, "tidak sama"),
        (RIGHT, "hunter2", "hunter2", "15 sampai 256"),
        (
            RIGHT,
            "aaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaa",
            "satu karakter yang diulang",
        ),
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

    let answer = laptop.post("/account/sessions", &[]).await;
    assert_eq!(
        laptop.get(answer.location()).await.location(),
        format!("{ORIGIN}/account?done=sessions")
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

#[tokio::test]
async fn ones_own_address_changes_with_proof_only() {
    let Some((db, pool)) = TestDb::with_accounts("account_email").await else {
        return;
    };
    let (log, _guard) = Log::start();
    for sql in [
        "UPDATE auth.users SET email = login || '@example.org' WHERE login <> 'otto'",
        "INSERT INTO auth.setup_links (code_hash, user_id, expires_at)
         SELECT sha256('asked'), id, now() + interval '1 hour' FROM auth.users WHERE login = 'olga'",
    ] {
        run(&pool, sql).await.unwrap();
    }
    let email = "SELECT coalesce(email, '-') FROM auth.users WHERE login = 'olga'";
    let open = "SELECT 'x' FROM auth.setup_links WHERE revoked_at IS NULL";
    // The only owner.
    let mut browser = Browser::new(&router(&pool));
    browser.sign_in("olga", RIGHT).await;
    let page = browser.get("/account").await.text;
    assert!(page.contains(r#"value="olga@example.org""#), "{page}");

    let new = "olga.new@example.org";
    for (address, current, status, text) in [
        (new, None, 422, "sekarang salah atau belum diisi"),
        (new, Some(WRONG), 422, "sekarang salah atau belum diisi"),
        ("olga.new", Some(RIGHT), 422, "bukan alamat e-mail"),
        ("edi@example.org", Some(RIGHT), 409, "sudah dipakai"),
    ] {
        let mut fields = vec![("email", address)];
        fields.extend(current.map(|current| ("current", current)));
        let answer = browser.post("/account/email", &fields).await;
        assert!(
            answer.status == status && answer.text.contains(text),
            "{address}: {} {}",
            answer.status,
            answer.text
        );
        // What was typed comes back, but never the credentials.
        assert!(answer.text.contains(&format!(r#"value="{address}""#)));
        assert!(!answer.text.contains("hunter2") && !answer.text.contains(WRONG));
        assert_eq!(texts(&pool, email).await, ["olga@example.org"]);
        assert_eq!(texts(&pool, open).await.len(), 1);
    }

    // The address of now again, and none at all, count at once; a new one waits for its link (tests/links.rs).
    let fields = [
        ("email", " Olga@example.org "),
        ("current", RIGHT),
        ("return_to", FROM),
    ];
    let to = browser.post("/account/email", &fields).await;
    let to = to.location().to_owned();
    assert!(to.starts_with("/account?done=email&return_to="), "{to}");
    let page = browser.get(&to).await.text;
    assert!(page.contains("Alamat e-mail disimpan"), "{page}");
    assert_eq!(texts(&pool, email).await, ["olga@example.org"]);
    assert!(texts(&pool, open).await.is_empty());
    let none = [("email", ""), ("current", RIGHT)];
    let answer = browser.post("/account/email", &none).await;
    assert_eq!(answer.location(), "/account?done=email");
    assert_eq!(texts(&pool, email).await, ["-"]);

    let rows = "SELECT action || detail::text FROM auth.audit_log WHERE action LIKE 'user.up%' ORDER BY id";
    let row = r#"user.updated{"changed": ["email"]}"#;
    assert_eq!(texts(&pool, rows).await, [row, row]);
    let lines = serde_json::to_string(&log.take()).unwrap();
    assert!(!lines.contains("example.org"), "{lines}");
    db.drop().await;
}

/// The header: nobody, or who is signed in and what they can open (decisions 251, 252 and 254).
#[tokio::test]
async fn the_header_says_who_is_signed_in() {
    let Some((db, pool)) = TestDb::with_accounts("header").await else {
        return;
    };
    let landing = [("AUTH_LANDING_URL", "https://example.org/mrt")];
    let app = common::router_with(&pool, &landing);
    const ADMIN: &str = r#"href="http://localhost:8082/admin""#;
    const SIGN_IN: &str = r#"class="btn sign-in" href="/sign-in"#;
    const MENU: &str = r#"aria-controls="menu-account""#;
    let mut browser = Browser::new(&app);
    for (path, button) in [("/nope", true), ("/forgot", true), ("/sign-in", false)] {
        let page = browser.get(path).await.text;
        assert!(page.contains(r#"class="brand" href="https://example.org/mrt""#));
        assert_eq!(page.contains(SIGN_IN), button, "{path}");
        assert!(!page.contains(MENU), "{path}");
    }

    for sql in [
        "INSERT INTO auth.roles (code, name) VALUES ('night_shift', 'Night')",
        "INSERT INTO auth.user_roles (user_id, role_code)
         SELECT id, 'night_shift' FROM auth.users WHERE login = 'otto'",
    ] {
        run(&pool, sql).await.unwrap();
    }
    for (login, admin) in [("olga", true), ("otto", false)] {
        let mut browser = Browser::new(&app);
        browser.sign_in(login, RIGHT).await.location();
        for path in ["/nope?return_to=http://localhost:5174/", "/account"] {
            let page = browser.get(path).await.text;
            assert!(
                page.contains(MENU) && !page.contains(SIGN_IN),
                "{login} {path}"
            );
            assert!(page.contains(&format!("<b>{login}</b>")), "{login} {path}");
            // The role that somebody made has only its code.
            assert_eq!(page.contains(">Pemilik<"), admin);
            assert_eq!(page.contains("night_shift"), !admin);
            assert_eq!(
                page.contains(ADMIN) && page.contains(">Admin<"),
                admin,
                "{login} {path}"
            );
        }
        let page = browser.get("/nope?return_to=http://localhost:5174/").await;
        let back = r#"<input type="hidden" name="return_to" value="http://localhost:5174/">"#;
        // In the menu, and in the list without JavaScript.
        assert_eq!(page.text.matches(back).count(), 2);
        assert!(
            page.text
                .contains("/account?return_to=http%3A%2F%2Flocalhost%3A5174%2F")
        );
        browser.post("/v1/session/sign-out", &[]).await.location();
        assert!(browser.get("/nope").await.text.contains(SIGN_IN));
    }
    // It comes from the token, so it waits for no database.
    let mut browser = Browser::new(&app);
    browser.sign_in("olga", RIGHT).await.location();
    pool.close().await;
    let page = browser.get("/nope").await;
    assert!(page.status == 404 && page.text.contains("<b>olga</b>"));
    db.drop().await;
}

fn upload(bytes: &[u8]) -> (String, Vec<u8>) {
    let mut body =
        b"--XyZ\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.gif\"\r\n\
        Content-Type: image/gif\r\n\r\n"
            .to_vec();
    body.extend_from_slice(bytes);
    body.extend_from_slice(b"\r\n--XyZ--\r\n");
    ("multipart/form-data; boundary=XyZ".into(), body)
}

fn png() -> Vec<u8> {
    let mut png = Vec::new();
    // Noise does not compress, so the file is far over the 8 KiB of other forms.
    let picture = image::RgbImage::from_fn(400, 300, |x, y| {
        let n = (x * 7919 + y * 104_729).wrapping_mul(2_654_435_761) >> 8;
        image::Rgb([n as u8, (n >> 8) as u8, (n >> 16) as u8])
    });
    picture
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    png
}

/// The bytes say what a file is, not its name; a picture is re-encoded, shown here and to the apps, and removed. No
/// session ends.
#[tokio::test]
async fn a_picture_is_uploaded_and_removed() {
    let Some((db, pool)) = TestDb::with_accounts("account_picture").await else {
        return;
    };
    let mut browser = Browser::new(&router(&pool));
    let mut phone = browser.clone();
    browser.sign_in("edi", RIGHT).await.location();
    phone.sign_in("edi", RIGHT).await.location();
    let send = async |browser: &mut Browser, bytes: &[u8]| {
        let (kind, body) = upload(bytes);
        let headers = [("content-type", kind.as_str())];
        browser
            .send(axum::http::Method::POST, "/account/avatar", &headers, body)
            .await
    };

    for wrong in [
        &b"GIF89a not a picture"[..],
        b"<svg/>",
        &[0; 3 * 1024 * 1024],
    ] {
        let answer = send(&mut browser, wrong).await;
        assert!(matches!(answer.status, 413 | 422), "{}", answer.status);
        if answer.status == 422 {
            assert!(
                answer.text.contains("Pilih foto PNG, JPEG, atau WebP"),
                "{}",
                answer.text
            );
        }
    }
    assert_eq!(texts(&pool, "SELECT id FROM auth.avatars").await, [""; 0]);

    let picture = png();
    assert!(picture.len() > 100_000, "{}", picture.len());
    let answer = send(&mut browser, &picture).await;
    let to = answer.location().to_owned();
    assert!(to.starts_with("/v1/session/resume?"), "{to}");
    let to = browser.get(&to).await.location().to_owned();
    assert_eq!(to, format!("{ORIGIN}/account?done=avatar"));
    let id = texts(&pool, "SELECT id FROM auth.avatars WHERE source = 'upload'").await;
    let file = format!("/avatars/{}.jpg", id[0]);
    let page = browser.get("/account?done=avatar").await.text;
    assert!(
        page.contains("Foto disimpan.") && page.contains(&file),
        "{page}"
    );
    // The header too, from the new token.
    assert_eq!(
        page.matches(&format!(r#"<img src="{file}" alt="">"#))
            .count(),
        3,
        "{page}"
    );
    let answer = browser.get(&file).await;
    assert_eq!(
        (
            answer.status,
            answer.header("content-type"),
            answer.header("cache-control")
        ),
        (200, "image/jpeg", "public, max-age=31536000, immutable")
    );
    let session = phone.get("/v1/session").await.json();
    assert_eq!(session["user"]["avatar_url"], format!("{ORIGIN}{file}"));
    assert_eq!(phone.state().await, "signed_in");

    let answer = browser.post("/account/avatar/remove", &[]).await;
    browser.get(answer.location()).await.location();
    assert_eq!(texts(&pool, "SELECT id FROM auth.avatars").await, [""; 0]);
    assert_eq!(browser.get(&file).await.status, 404);
    assert_eq!(browser.get("/avatars/x.jpg").await.status, 404);
    let session = phone.get("/v1/session").await.json();
    assert_eq!(session["user"]["avatar_url"], serde_json::Value::Null);
    let rows = "SELECT action || detail::text FROM auth.audit_log WHERE action LIKE 'user.avatar%' ORDER BY id";
    assert_eq!(
        texts(&pool, rows).await,
        [
            r#"user.avatar_set{"source": "upload"}"#,
            r#"user.avatar_removed{"source": "upload"}"#
        ]
    );
    db.drop().await;
}

#[tokio::test]
async fn only_a_github_noreply_address_for_commits() {
    let Some((db, pool)) = TestDb::with_accounts("account_commit_email").await else {
        return;
    };
    let mut olga = Browser::new(&router(&pool));
    olga.sign_in("olga", RIGHT).await.location();
    let page = olga.get("/account").await.text;
    assert!(page.contains("E-mail GitHub untuk commit"), "{page}");
    let mut otto = Browser::new(&olga.app);
    otto.sign_in("otto", RIGHT).await.location();
    assert!(
        !otto
            .get("/account")
            .await
            .text
            .contains("E-mail GitHub untuk commit")
    );

    let answer = olga
        .post(
            "/account/commit-email",
            &[("commit_email", "olga@example.org")],
        )
        .await;
    assert_eq!(answer.status, 422);
    assert!(
        answer.text.contains(r#"value="olga@example.org""#),
        "{}",
        answer.text
    );
    assert!(
        answer.text.contains("Hanya alamat noreply GitHub"),
        "{}",
        answer.text
    );
    let stored = "SELECT coalesce(commit_email, '-') FROM auth.users WHERE login = 'olga'";
    assert_eq!(texts(&pool, stored).await, ["-"]);

    let email = [("commit_email", " 12345+Olga@users.noreply.github.com ")];
    let answer = olga.post("/account/commit-email", &email).await;
    assert_eq!(answer.location(), "/account?done=commit_email");
    assert_eq!(
        texts(&pool, stored).await,
        ["12345+olga@users.noreply.github.com"]
    );
    assert_eq!(olga.state().await, "signed_in");
    olga.post("/account/commit-email", &[("commit_email", "")])
        .await
        .location();
    assert_eq!(texts(&pool, stored).await, ["-"]);
    let rows = "SELECT detail::text FROM auth.audit_log WHERE action = 'user.updated'";
    assert_eq!(
        texts(&pool, rows).await,
        [r#"{"changed": ["commit_email"]}"#; 2]
    );
    db.drop().await;
}
