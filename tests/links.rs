//! Invitations, set-up links and the forgotten credentials: the pages behind a link, the message that carries it, and
//! what a link can never do.

mod common;

use std::{
    env,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use auth::{
    App, accounts,
    proto::{
        CreateInvitationRequest, CreateInvitationResponse, CreateSetupLinkRequest,
        DeleteUserRequest, DisableUserRequest, EnableUserRequest, RevokeInvitationRequest,
        SetupLink, UpdateUserRequest, invitation_service_client::InvitationServiceClient,
        user_service_client::UserServiceClient,
    },
};
use common::{
    Answer, Browser, Log, RIGHT, TestDb, app, app_with_patience, required, router_with, run, texts,
    until_one_waits,
};
use serde_json::Value;
use sqlx::PgPool;
use tokio::{
    io::copy_bidirectional,
    net::{self, TcpListener},
    sync::mpsc,
};
use tonic::Request;

/// Chosen on a page. The text "hunter2" must not reach the log.
const NEW: &str = "another hunter2 sentence";

/// The address of a page of this service, as the test browser wants it.
fn path(url: &str) -> &str {
    url.strip_prefix(common::ORIGIN)
        .unwrap_or_else(|| panic!("{url}"))
}

async fn request<T>(app: &App, login: &str, message: T) -> Request<T> {
    let (person, session, ends) = accounts::for_token(&app.pool, login).await.unwrap();
    let token = app.keys.sign(&person, session, ends).unwrap();
    let mut request = Request::new(message);
    let value = format!("Bearer {token}").parse().unwrap();
    request.metadata_mut().insert("authorization", value);
    request
}

async fn invite(app: &App, email: &str, login: &str) -> CreateInvitationResponse {
    invite_by(app, "olga", email, login).await
}

async fn invite_by(app: &App, by: &str, email: &str, login: &str) -> CreateInvitationResponse {
    let message = CreateInvitationRequest {
        email: email.into(),
        login: login.into(),
        role_codes: vec!["editor".into()],
    };
    let request = request(app, by, message).await;
    let mut client = InvitationServiceClient::new(auth::grpc(app.clone()));
    client
        .create_invitation(request)
        .await
        .unwrap()
        .into_inner()
}

async fn id_of(pool: &PgPool, login: &str) -> String {
    let sql = format!("SELECT id::text FROM auth.users WHERE login = '{login}'");
    texts(pool, &sql).await.remove(0)
}

async fn setup_link(app: &App, login: &str) -> SetupLink {
    setup_link_by(app, "olga", login).await
}

async fn setup_link_by(app: &App, by: &str, login: &str) -> SetupLink {
    let user_id = id_of(&app.pool, login).await;
    let request = request(app, by, CreateSetupLinkRequest { user_id }).await;
    let mut client = UserServiceClient::new(auth::grpc(app.clone()));
    client
        .create_setup_link(request)
        .await
        .unwrap()
        .into_inner()
        .setup_link
        .unwrap()
}

async fn choose(browser: &mut Browser, path: &str, password: &str) -> Answer {
    let fields = [
        ("display_name", "Nia N."),
        ("password", password),
        ("again", password),
    ];
    browser.post(path, &fields).await
}

async fn start(test: &str) -> Option<(TestDb, PgPool, App)> {
    let (db, pool) = TestDb::with_accounts(&format!("links_{test}")).await?;
    let app = app(&pool, &[]);
    Some((db, pool, app))
}

#[tokio::test]
async fn an_invitation_makes_one_account_and_signs_it_in() {
    let Some((db, pool, app)) = start("invitation").await else {
        return;
    };
    let (log, _guard) = Log::start();
    let invited = invite(&app, "nia@example.org", "nia").await;
    assert!(!invited.email_sent, "there is no mail server");
    let link = path(&invited.accept_url).to_owned();
    let code = link.strip_prefix("/invitations/").unwrap();
    let mut browser = Browser::new(&auth::router(app.clone()));

    let page = browser.get(&link).await;
    assert_eq!(
        (page.status, page.header("cache-control")),
        (200, "no-store")
    );
    assert!(page.text.contains("nia@example.org") && page.text.contains(r#"value="nia""#));
    // A page that is only opened, also by a program that reads mail, uses nothing up.
    assert_eq!(browser.get(&link).await.status, 200);

    // A refused form comes back with the name and without the credentials; the link still works.
    for (name, first, second, text) in [
        (
            "Nia",
            "short hunter2",
            "short hunter2",
            "harus 15 sampai 256",
        ),
        (
            "Nia",
            "................",
            "................",
            "satu karakter yang diulang",
        ),
        ("Nia", NEW, RIGHT, "tidak sama"),
        (" ", NEW, NEW, "Nama tampilan harus"),
    ] {
        let fields = [
            ("display_name", name),
            ("password", first),
            ("again", second),
        ];
        let page = browser.post(&link, &fields).await;
        assert_eq!(page.status, 422);
        assert!(
            page.text.contains(text) && !page.text.contains("hunter2"),
            "{}",
            page.text
        );
        assert!(page.text.contains(&format!(r#"value="{name}""#)));
    }
    assert_eq!(
        texts(&pool, "SELECT login FROM auth.users WHERE login = 'nia'")
            .await
            .len(),
        0
    );

    let answer = choose(&mut browser, &link, NEW).await;
    assert_eq!(
        answer.location(),
        "http://localhost:8082/admin",
        "the page of an editor"
    );
    let session = browser.get("/v1/session").await.json();
    assert_eq!(session["user"]["display_name"], "Nia N.");
    assert_eq!(session["user"]["admin_url"], "http://localhost:8082/admin");
    assert_eq!(
        texts(
            &pool,
            "SELECT method || ' ' || (SELECT login FROM auth.users WHERE id = user_id)
                        FROM auth.sessions WHERE method <> 'command_line'"
        )
        .await,
        ["link nia"]
    );
    let actions = "SELECT string_agg(action, ' ' ORDER BY id) FROM auth.audit_log WHERE id >=
        (SELECT id FROM auth.audit_log WHERE action = 'invitation.created')";
    let expected = "invitation.created user.created invitation.accepted session.signed_in";
    assert_eq!(texts(&pool, actions).await, [expected]);
    assert_eq!(browser.sign_in("nia", NEW).await.status, 303);

    // The second time, also for another browser.
    let mut other = Browser::new(&browser.app);
    for answer in [
        other.get(&link).await,
        choose(&mut other, &link, RIGHT).await,
    ] {
        assert_eq!(answer.status, 410);
        assert!(
            answer.text.contains("Tautan sudah dipakai"),
            "{}",
            answer.text
        );
    }
    assert_eq!(other.get("/invitations/0000").await.status, 404);
    assert_eq!(
        choose(&mut other, "/invitations/0000", NEW).await.status,
        404
    );

    // Neither the code nor the address is written down: not in the log, not in the database.
    let lines = serde_json::to_string(&log.take()).unwrap();
    assert!(
        lines.contains("/invitations/{code}") && !lines.contains(code),
        "{lines}"
    );
    assert!(!lines.contains("nia@example.org"));
    let rows = texts(
        &pool,
        "SELECT detail::text || coalesce(target_id, '') FROM auth.audit_log",
    )
    .await;
    assert!(!rows.concat().contains("@") && !rows.concat().contains(code));
    let stored = texts(
        &pool,
        "SELECT encode(code_hash, 'hex') FROM auth.invitations",
    )
    .await;
    assert_ne!(stored, [code]);
    db.drop().await;
}

#[tokio::test]
async fn each_end_of_a_link_has_its_own_sentence() {
    let Some((db, pool, app)) = start("ends").await else {
        return;
    };
    let mut browser = Browser::new(&auth::router(app.clone()));
    let first = invite(&app, "nia@example.org", "nia").await;
    let link = path(&first.accept_url);

    run(
        &pool,
        "UPDATE auth.invitations SET created_at = now() - interval '73 hours',
                       expires_at = now() - interval '1 hour'",
    )
    .await
    .unwrap();
    assert!(
        browser
            .get(link)
            .await
            .text
            .contains("Tautan sudah kedaluwarsa")
    );
    assert_eq!(choose(&mut browser, link, NEW).await.status, 410);

    let second = invite(&app, "nia@example.org", "nia").await;
    let message = RevokeInvitationRequest {
        invitation_id: second.invitation.unwrap().id,
    };
    let request = request(&app, "olga", message).await;
    let mut client = InvitationServiceClient::new(auth::grpc(app.clone()));
    client.revoke_invitation(request).await.unwrap();
    let link = path(&second.accept_url);
    let page = browser.get(&format!("{link}?lang=en")).await;
    assert!(page.status == 410 && page.text.contains("This link is no longer valid"));
    assert_eq!(choose(&mut browser, link, NEW).await.status, 410);

    // Somebody else has the username by now: the link stays open, but it cannot make a second account.
    let third = invite(&app, "nia@example.org", "nia").await;
    common::add(&pool, "nia", &["operator"]).await.unwrap();
    let page = choose(&mut browser, path(&third.accept_url), NEW).await;
    assert!(
        page.status == 410 && page.text.contains("cannot be used"),
        "{}",
        page.text
    );

    // A newer set-up link ends the one before, and a disabled account has none.
    let old = setup_link(&app, "edi").await;
    let new = setup_link(&app, "edi").await;
    let page = browser.get(path(&old.url)).await;
    assert!(page.status == 410 && page.text.contains("no longer valid"));
    assert_eq!(browser.get(path(&new.url)).await.status, 200);
    run(
        &pool,
        "UPDATE auth.users SET status = 'disabled' WHERE login = 'edi'",
    )
    .await
    .unwrap();
    assert_eq!(browser.get(path(&new.url)).await.status, 410);
    assert_eq!(choose(&mut browser, path(&new.url), NEW).await.status, 410);
    assert_eq!(browser.sign_in("edi", NEW).await.status, 401);
    db.drop().await;
}

#[tokio::test]
async fn a_set_up_link_replaces_the_credentials_and_ends_every_older_session() {
    let Some((db, pool, app)) = start("setup").await else {
        return;
    };
    let mut before = Browser::new(&auth::router(app.clone()));
    before.sign_in("edi", RIGHT).await;
    let version = "SELECT security_version::text FROM auth.users WHERE login = 'edi'";
    let old_version: i64 = texts(&pool, version).await[0].parse().unwrap();
    let link = setup_link(&app, "edi").await;
    let link = path(&link.url);

    let mut browser = Browser::new(&before.app);
    let page = browser.get(link).await.text;
    assert!(page.contains(r#"value="edi""#) && !page.contains("display_name"));
    assert_eq!(choose(&mut browser, link, NEW).await.status, 303);
    assert_eq!(browser.state().await, "signed_in");
    assert_eq!(
        (before.state().await, before.refresh().await),
        ("signed_out".into(), 401)
    );
    assert_eq!(before.sign_in("edi", RIGHT).await.status, 401);
    let new_version: i64 = texts(&pool, version).await[0].parse().unwrap();
    assert_eq!(new_version, old_version + 1);
    db.drop().await;
}

#[tokio::test]
async fn one_of_many_wins_a_link() {
    let Some((db, pool, app)) = start("race").await else {
        return;
    };
    let invited = invite(&app, "nia@example.org", "nia").await;
    let link = setup_link(&app, "edi").await;
    let router = auth::router(app.clone());
    for url in [&invited.accept_url, &link.url] {
        let tries: Vec<_> = (0..4)
            .map(|_| {
                let (mut browser, url) = (Browser::new(&router), path(url).to_owned());
                tokio::spawn(async move { choose(&mut browser, &url, NEW).await.status })
            })
            .collect();
        let mut answers = Vec::new();
        for one in tries {
            answers.push(one.await.unwrap());
        }
        answers.sort();
        assert_eq!(answers, [303, 410, 410, 410]);
    }
    let sessions = "SELECT id::text FROM auth.sessions WHERE method = 'link'";
    assert_eq!(texts(&pool, sessions).await.len(), 2);
    db.drop().await;
}

/// Mailpit, or `None` (skip) without one, unless `AUTH_REQUIRE_INFRA=1`.
fn mail_server() -> Option<(String, String)> {
    let both = env::var("AUTH_TEST_SMTP_URL")
        .ok()
        .zip(env::var("AUTH_TEST_MAILPIT_URL").ok());
    if both.is_none() {
        assert!(!required("AUTH_REQUIRE_INFRA"), "AUTH_TEST_SMTP_URL unset");
        eprintln!("skipped: AUTH_TEST_SMTP_URL or AUTH_TEST_MAILPIT_URL is not set");
    }
    both
}

fn mailpit(url: &str, path: &str) -> Value {
    let host = url.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(host).unwrap();
    write!(stream, "GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n").unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    serde_json::from_str(answer.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// The messages to this address, the newest first, once there are `count`.
async fn messages(url: &str, email: &str, count: usize) -> Vec<Value> {
    let search = format!("/api/v1/search?query=to:{email}");
    let start = Instant::now();
    loop {
        let found = mailpit(url, &search)["messages"]
            .as_array()
            .unwrap()
            .clone();
        if found.len() >= count || start.elapsed() > Duration::from_secs(60) {
            assert_eq!(found.len(), count, "{found:?}");
            let read = |message: &Value| {
                let id = message["ID"].as_str().unwrap();
                mailpit(url, &format!("/api/v1/message/{id}"))
            };
            return found.iter().map(read).collect();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An address that no other run of the tests used.
fn fresh(name: &str) -> String {
    format!("{name}-{}@example.org", uuid::Uuid::new_v4().simple())
}

#[tokio::test]
async fn links_travel_by_mail() {
    let Some((smtp, mailpit)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("mail").await else {
        return;
    };
    let app = app(
        &pool,
        &[
            ("AUTH_SMTP_URL", &smtp),
            ("AUTH_MAIL_FROM", "MRT3D Sim <sim@example.org>"),
        ],
    );
    let nia = fresh("nia");
    let invited = invite(&app, &nia, "nia").await;
    assert!(invited.email_sent);
    let message = messages(&mailpit, &nia, 1).await.remove(0);
    assert_eq!(message["From"]["Address"], "sim@example.org");
    assert_eq!(
        message["Subject"],
        "Undangan ke MRT3D Sim / Invitation to MRT3D Sim"
    );
    let text = message["Text"].as_str().unwrap();
    assert!(
        text.contains(&invited.accept_url) && text.contains("not an official"),
        "{text}"
    );
    assert_eq!(message["HTML"], "");

    // A set-up link goes to the address of the account, if it has one.
    assert!(!setup_link(&app, "edi").await.email_sent);
    let edi = fresh("edi");
    run(
        &pool,
        &format!("UPDATE auth.users SET email = '{edi}' WHERE login = 'edi'"),
    )
    .await
    .unwrap();
    let link = setup_link(&app, "edi").await;
    assert!(link.email_sent);
    let message = messages(&mailpit, &edi, 1).await.remove(0);
    assert!(message["Text"].as_str().unwrap().contains(&link.url));
    db.drop().await;
}

#[tokio::test]
async fn a_mail_server_in_trouble_fails_no_call() {
    let Some((db, pool, _)) = start("no_mail").await else {
        return;
    };
    // One that refuses, and one that takes the connection and never says a word.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for (address, login) in [(closed, "nia"), (silent.local_addr().unwrap(), "nuri")] {
        let (log, _guard) = Log::start();
        // Three times the 8 s that a call waits for a mail server. One that refuses is not waited for.
        let mail = [("AUTH_SMTP_URL", &*format!("smtp://{address}"))];
        let app = app_with_patience(&pool, &mail, 3);
        let limit = Duration::from_secs(if address == closed { 20 } else { 40 });
        let start = Instant::now();
        let invited = invite(&app, &format!("{login}@example.org"), login).await;
        assert!(!invited.email_sent && start.elapsed() < limit);
        let mut browser = Browser::new(&auth::router(app));
        assert_eq!(browser.get(path(&invited.accept_url)).await.status, 200);
        let lines = serde_json::to_string(&log.take()).unwrap();
        assert!(
            lines.contains("a message was not sent") && !lines.contains("@example"),
            "{lines}"
        );
    }
    db.drop().await;
}

/// A mail server that is far away, or on a busy machine, needs longer than the database may.
#[tokio::test]
async fn a_slow_mail_server_gets_the_message_and_holds_up_nobody_else() {
    let Some((smtp, mailpit)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("slow_mail").await else {
        return;
    };
    let edi = "UPDATE auth.users SET email = 'edi@example.org' WHERE login = 'edi'";
    run(&pool, edi).await.unwrap();
    let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("smtp://{}", slow.local_addr().unwrap());
    let (asked, mut is_asked) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = slow.accept().await.unwrap();
            let mut server = net::TcpStream::connect(smtp.strip_prefix("smtp://").unwrap())
                .await
                .unwrap();
            asked.send(()).unwrap();
            // With a patience of 3: more than the 6 s for the database.
            tokio::time::sleep(Duration::from_secs(7)).await;
            let _ = copy_bidirectional(&mut client, &mut server).await;
        }
    });
    let app = app_with_patience(&pool, &[("AUTH_SMTP_URL", &url)], 3);

    let nia = fresh("nia");
    let start = Instant::now();
    let (invited, others) = tokio::join!(
        async {
            let invited = invite(&app, &nia, "nia").await;
            (invited.email_sent, start.elapsed())
        },
        async {
            is_asked.recv().await.unwrap();
            // Changes run one after the other, and `otto` has no address.
            setup_link(&app, "otto").await;
            start.elapsed()
        }
    );
    assert!(invited.0 && others < invited.1, "{invited:?} {others:?}");
    messages(&mailpit, &nia, 1).await;
    assert!(setup_link(&app, "edi").await.email_sent);
    db.drop().await;
}

#[tokio::test]
async fn a_forgotten_account_gets_a_link_and_nobody_learns_whether_it_exists() {
    let Some((smtp, mailpit)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("forgot").await else {
        return;
    };
    let edi = fresh("edi");
    run(
        &pool,
        &format!("UPDATE auth.users SET email = '{edi}' WHERE login = 'edi'"),
    )
    .await
    .unwrap();
    let mut browser = Browser::new(&router_with(&pool, &[("AUTH_SMTP_URL", &smtp)]));
    let page = browser
        .get("/forgot?return_to=http://localhost:5174/")
        .await
        .text;
    assert!(
        page.contains(r#"action="/forgot""#) && page.contains(r#"value="http://localhost:5174/""#)
    );
    let page = browser
        .get("/sign-in?return_to=http://localhost:5174/")
        .await
        .text;
    assert!(
        page.contains(r#"href="/forgot?return_to=http%3A%2F%2Flocalhost%3A5174%2F""#),
        "{page}"
    );

    // `otto` has no address, `nobody` no account.
    let (log, _guard) = Log::start();
    for name in [" EDI ", &edi, "otto", "nobody", "a\0b"] {
        let answer = browser.post("/forgot", &[("login", name)]).await;
        assert_eq!(
            (answer.location(), answer.set_cookies().len()),
            ("/forgot?done=sent", 0)
        );
    }
    let page = browser.get("/forgot?done=sent").await.text;
    assert!(page.contains("Jika akun itu ada") && !page.contains("<form method"));
    let found = messages(&mailpit, &edi, 2).await;
    let lines = serde_json::to_string(&log.take()).unwrap();
    assert!(
        !lines.contains("example.org") && !lines.contains("nobody"),
        "{lines}"
    );

    // The newest link works, for an hour; the one before is no longer valid.
    let links: Vec<_> = found
        .iter()
        .map(|message| {
            let text = message["Text"].as_str().unwrap();
            let start = text.find("/setup/").unwrap();
            text[start..].split_whitespace().next().unwrap().to_owned()
        })
        .collect();
    let mut answers = Vec::new();
    for link in &links {
        answers.push(browser.get(link).await.status);
    }
    answers.sort();
    assert_eq!(answers, [200, 410]);
    let hours = "SELECT (extract(epoch FROM expires_at - created_at) / 3600)::int::text FROM auth.setup_links";
    assert_eq!(texts(&pool, hours).await, ["1", "1"]);

    // Three links for one name, known or not, and then a break.
    let mut browser = Browser::new(&router_with(&pool, &[("AUTH_SMTP_URL", &smtp)]));
    for name in ["edi", "nobody"] {
        let mut answers = Vec::new();
        for _ in 0..4 {
            answers.push(browser.post("/forgot", &[("login", name)]).await.status);
        }
        assert_eq!(answers, [303, 303, 303, 429], "{name}");
    }
    db.drop().await;
}

/// An address that somebody else took away is the last place where the person can hear of it.
#[tokio::test]
async fn the_old_address_hears_that_the_account_left_it() {
    let Some((smtp, mailpit)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("left").await else {
        return;
    };
    let (first, second, third) = (fresh("first"), fresh("second"), fresh("third"));
    let sql = format!("UPDATE auth.users SET email = '{first}' WHERE login = 'edi'");
    run(&pool, &sql).await.unwrap();
    let app = app(&pool, &[("AUTH_SMTP_URL", &smtp)]);
    let edi = id_of(&pool, "edi").await;
    let mut users = UserServiceClient::new(auth::grpc(app.clone()));
    let mut update = async |name: &str, email: &str| {
        let message = UpdateUserRequest {
            user_id: edi.clone(),
            display_name: name.into(),
            email: email.into(),
        };
        let request = request(&app, "olga", message).await;
        users.update_user(request).await
    };

    let (log, _guard) = Log::start();
    // An administrator; another name, a refused address and the same one are no reason to write.
    update("Edi", &first).await.unwrap();
    update("Edi", "nothing").await.unwrap_err();
    update("Edi", &second).await.unwrap();
    // The person takes it away, and then the administrator does.
    let mut browser = Browser::new(&auth::router(app.clone()));
    browser.sign_in("edi", RIGHT).await.location();
    for _ in 0..2 {
        browser
            .post("/account/email", &[("email", ""), ("current", RIGHT)])
            .await
            .location();
    }
    update("Edi", &third).await.unwrap();
    update("Edi", "").await.unwrap();

    for old in [&first, &second, &third] {
        let message = messages(&mailpit, old, 1).await.remove(0);
        assert_eq!(
            message["Subject"],
            "Alamat e-mail akun MRT3D Sim Anda berubah / The e-mail address of your MRT3D Sim account changed"
        );
        let text = message["Text"].as_str().unwrap();
        assert!(text.contains("Username: edi") && text.contains("Nama pengguna: edi"));
        // Nothing that only the owner of the new address should know.
        assert!(!text.contains("example.org"), "{text}");
    }
    let lines = serde_json::to_string(&log.take()).unwrap();
    assert!(!lines.contains("example.org"), "{lines}");
    db.drop().await;
}

/// Anybody can press the button on `/forgot`, for any name.
#[tokio::test]
async fn a_stranger_cannot_end_the_link_of_an_administrator() {
    let Some((db, pool, _)) = start("stranger").await else {
        return;
    };
    run(
        &pool,
        "UPDATE auth.users SET email = 'edi@example.org' WHERE login = 'edi'",
    )
    .await
    .unwrap();
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let app = app(&pool, &[("AUTH_SMTP_URL", &format!("smtp://{closed}"))]);
    let link = setup_link(&app, "edi").await;
    let link = path(&link.url);
    let mut browser = Browser::new(&auth::router(app.clone()));
    let open = "SELECT (created_by IS NULL)::text FROM auth.setup_links
        WHERE used_at IS NULL AND revoked_at IS NULL ORDER BY 1";
    let (log, _guard) = Log::start();
    for _ in 0..2 {
        browser.post("/forgot", &[("login", "edi")]).await;
        log.wait_for("a message was not sent").await;
        log.take();
        assert_eq!(texts(&pool, open).await, ["false", "true"]);
        assert_eq!(browser.get(link).await.status, 200);
    }
    // An administrator who makes a new one ends both, and so does its use.
    let newer = setup_link(&app, "edi").await;
    assert_eq!(texts(&pool, open).await, ["false"]);
    assert_eq!(browser.get(link).await.status, 410);
    browser.post("/forgot", &[("login", "edi")]).await;
    log.wait_for("a message was not sent").await;
    assert_eq!(
        choose(&mut browser, path(&newer.url), NEW).await.status,
        303
    );
    assert!(texts(&pool, open).await.is_empty());
    db.drop().await;
}

#[tokio::test]
async fn without_a_mail_server_the_page_names_an_owner() {
    let Some((db, pool, app)) = start("off").await else {
        return;
    };
    let mut browser = Browser::new(&auth::router(app));
    let page = browser.get("/forgot").await.text;
    assert!(page.contains("pemilik (owner)") && !page.contains("<form method"));
    let answer = browser.post("/forgot", &[("login", "edi")]).await;
    assert!(answer.status == 200 && answer.text.contains("pemilik (owner)"));
    assert!(
        texts(&pool, "SELECT id::text FROM auth.setup_links")
            .await
            .is_empty()
    );
    db.drop().await;
}

/// `lena` may update accounts and invite people, and holds everything that an editor holds.
async fn with_lena(test: &str) -> Option<(TestDb, PgPool, App)> {
    let (db, pool, app) = start(test).await?;
    for sql in [
        "INSERT INTO auth.roles (code, name) VALUES ('lead', 'Lead')",
        "INSERT INTO auth.role_permissions (role_code, permission_code)
             SELECT 'lead', permission_code FROM auth.role_permissions WHERE role_code = 'editor'
             UNION VALUES ('lead', 'users.update'), ('lead', 'invitations.invite')",
    ] {
        run(&pool, sql).await.unwrap();
    }
    common::add(&pool, "lena", &["lead"]).await.unwrap();
    Some((db, pool, app))
}

/// Each change, and how it goes away again.
const PROMOTE_EDI: (&str, &str) = (
    "INSERT INTO auth.user_roles (user_id, role_code) SELECT id, 'owner' FROM auth.users WHERE login = 'edi'",
    "DELETE FROM auth.user_roles WHERE role_code = 'owner'
        AND user_id = (SELECT id FROM auth.users WHERE login = 'edi')",
);
const MORE_FOR_EDITORS: (&str, &str) = (
    "INSERT INTO auth.role_permissions (role_code, permission_code) VALUES ('editor', 'releases.publish')",
    "DELETE FROM auth.role_permissions WHERE role_code = 'editor' AND permission_code = 'releases.publish'",
);
const LENA_DISABLED: (&str, &str) = (
    "UPDATE auth.users SET status = 'disabled' WHERE login = 'lena'",
    "UPDATE auth.users SET status = 'active' WHERE login = 'lena'",
);
const LENA_HOLDS_LESS: (&str, &str) = (
    "DELETE FROM auth.role_permissions WHERE role_code = 'lead' AND permission_code = 'content.update'",
    "INSERT INTO auth.role_permissions (role_code, permission_code) VALUES ('lead', 'content.update')",
);
const NO_UPDATES: (&str, &str) = (
    "DELETE FROM auth.role_permissions WHERE role_code = 'lead' AND permission_code = 'users.update'",
    "INSERT INTO auth.role_permissions (role_code, permission_code) VALUES ('lead', 'users.update')",
);
const NO_INVITATIONS: (&str, &str) = (
    "DELETE FROM auth.role_permissions WHERE role_code = 'lead' AND permission_code = 'invitations.invite'",
    "INSERT INTO auth.role_permissions (role_code, permission_code) VALUES ('lead', 'invitations.invite')",
);

/// The link is gone while each change holds, for who opens it and for who sends the form, and works without any.
async fn gone_while(pool: &PgPool, app: &App, link: &str, changes: &[(&'static str, &str)]) {
    let mut browser = Browser::new(&auth::router(app.clone()));
    for (change, back) in changes {
        assert_eq!(run(pool, change).await.unwrap(), 1, "{change}");
        let page = browser.get(link).await;
        assert_eq!(page.status, 410, "{change}");
        assert!(page.text.contains("Tautan tidak berlaku lagi"));
        assert_eq!(choose(&mut browser, link, NEW).await.status, 410);
        assert_eq!(run(pool, back).await.unwrap(), 1, "{back}");
    }
    let used = "SELECT 'x' FROM auth.sessions WHERE method = 'link'";
    assert!(texts(pool, used).await.is_empty());

    // The same at the last moment: the change is under way when the form arrives, and counts.
    let mut change = pool.begin().await.unwrap();
    for sql in [
        "SELECT pg_advisory_xact_lock(hashtext('auth.accounts'))",
        changes[0].0,
    ] {
        sqlx::query(sql).execute(&mut *change).await.unwrap();
    }
    let path = link.to_owned();
    let late = tokio::spawn(async move { choose(&mut browser, &path, NEW).await.status });
    until_one_waits(pool).await;
    change.commit().await.unwrap();
    assert_eq!(late.await.unwrap(), 410);
    assert!(texts(pool, used).await.is_empty());

    run(pool, changes[0].1).await.unwrap();
    let mut browser = Browser::new(&auth::router(app.clone()));
    assert_eq!(choose(&mut browser, link, NEW).await.status, 303);
}

#[tokio::test]
async fn a_set_up_link_does_nothing_that_its_maker_could_not_do_now() {
    let Some((db, pool, app)) = with_lena("maker_setup").await else {
        return;
    };
    let link = setup_link_by(&app, "lena", "edi").await;
    // Nobody in particular made this one: it went to the address of the account, whatever that may do by now.
    run(
        &pool,
        "INSERT INTO auth.setup_links (code_hash, user_id, expires_at)
         SELECT sha256('asked'), id, now() + interval '1 hour' FROM auth.users WHERE login = 'edi'",
    )
    .await
    .unwrap();
    run(&pool, PROMOTE_EDI.0).await.unwrap();
    let mut browser = Browser::new(&auth::router(app.clone()));
    assert_eq!(browser.get("/setup/asked").await.status, 200);
    run(&pool, PROMOTE_EDI.1).await.unwrap();

    let changes = [
        PROMOTE_EDI,
        MORE_FOR_EDITORS,
        LENA_DISABLED,
        LENA_HOLDS_LESS,
        NO_UPDATES,
    ];
    gone_while(&pool, &app, path(&link.url), &changes).await;
    db.drop().await;
}

#[tokio::test]
async fn an_invitation_gives_nothing_that_its_maker_could_not_give_now() {
    let Some((db, pool, app)) = with_lena("maker_invitation").await else {
        return;
    };
    let invited = invite_by(&app, "lena", "nia@example.org", "nia").await;
    let changes = [
        MORE_FOR_EDITORS,
        LENA_DISABLED,
        LENA_HOLDS_LESS,
        NO_INVITATIONS,
    ];
    gone_while(&pool, &app, path(&invited.accept_url), &changes).await;
    db.drop().await;
}

#[tokio::test]
async fn another_address_and_a_disabled_account_end_open_set_up_links() {
    let Some((db, pool, app)) = start("address").await else {
        return;
    };
    let id = id_of(&pool, "edi").await;
    let mut users = UserServiceClient::new(auth::grpc(app.clone()));
    let update = |name: &str, email: &str| UpdateUserRequest {
        user_id: id.clone(),
        display_name: name.into(),
        email: email.into(),
    };
    let first = request(&app, "olga", update("Edi", "edi@example.org")).await;
    users.update_user(first).await.unwrap();
    let open = "SELECT (created_by IS NULL)::text FROM auth.setup_links
        WHERE used_at IS NULL AND revoked_at IS NULL ORDER BY 1";
    let asked = "INSERT INTO auth.setup_links (code_hash, user_id, expires_at)
        SELECT sha256(uuidv4()::text::bytea), id, now() + interval '1 hour' FROM auth.users WHERE login = 'edi'";
    for step in ["name", "address", "no address", "disable", "delete"] {
        setup_link(&app, "edi").await;
        run(&pool, asked).await.unwrap();
        assert_eq!(texts(&pool, open).await, ["false", "true"], "{step}");
        let user_id = id.clone();
        match step {
            "name" | "address" | "no address" => {
                let message = match step {
                    "name" => update("Edi E.", "edi@example.org"),
                    "address" => update("Edi E.", "new@example.org"),
                    _ => update("Edi E.", ""),
                };
                let request = request(&app, "olga", message).await;
                users.update_user(request).await.unwrap();
            }
            "disable" => {
                let message = DisableUserRequest { user_id };
                let request = request(&app, "olga", message).await;
                users.disable_user(request).await.unwrap();
            }
            _ => {
                let message = DeleteUserRequest { user_id };
                let request = request(&app, "olga", message).await;
                users.delete_user(request).await.unwrap();
            }
        }
        let left = texts(&pool, open).await;
        match step {
            "name" => assert_eq!(left, ["false", "true"]),
            _ => assert!(left.is_empty(), "{step}: {left:?}"),
        }
        if step == "disable" {
            let message = EnableUserRequest {
                user_id: id.clone(),
            };
            let request = request(&app, "olga", message).await;
            users.enable_user(request).await.unwrap();
            assert!(texts(&pool, open).await.is_empty());
        }
    }
    db.drop().await;
}

/// A link on its way to the old address while an administrator enters the new one.
#[tokio::test]
async fn a_forgotten_account_gets_no_link_to_an_address_it_no_longer_has() {
    let Some((db, pool, _)) = start("old_address").await else {
        return;
    };
    run(
        &pool,
        "UPDATE auth.users SET email = 'old@example.org' WHERE login = 'edi'",
    )
    .await
    .unwrap();
    let app = app(&pool, &[("AUTH_SMTP_URL", "smtp://127.0.0.1:9")]);
    let mut browser = Browser::new(&auth::router(app));
    let mut change = pool.begin().await.unwrap();
    for sql in [
        "SELECT pg_advisory_xact_lock(hashtext('auth.accounts'))",
        "UPDATE auth.users SET email = 'new@example.org' WHERE login = 'edi'",
    ] {
        sqlx::query(sql).execute(&mut *change).await.unwrap();
    }
    let answer = browser.post("/forgot", &[("login", "edi")]).await;
    assert_eq!(answer.location(), "/forgot?done=sent");
    until_one_waits(&pool).await;
    change.commit().await.unwrap();
    // Whoever takes the lock after the link has waited for it.
    let mut after = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('auth.accounts'))")
        .execute(&mut *after)
        .await
        .unwrap();
    let links = "SELECT id::text FROM auth.setup_links";
    assert!(texts(&pool, links).await.is_empty());
    after.commit().await.unwrap();
    db.drop().await;
}

/// Presses the button on `/forgot`, waits until the work behind the answer is done, and counts the links ever made.
async fn forgot(pool: &PgPool, browser: &mut Browser, name: &str) -> usize {
    let lock = "SELECT pg_advisory_xact_lock(hashtext('auth.accounts'))";
    let mut before = pool.begin().await.unwrap();
    sqlx::query(lock).execute(&mut *before).await.unwrap();
    let answer = browser.post("/forgot", &[("login", name)]).await;
    assert_eq!(answer.location(), "/forgot?done=sent");
    until_one_waits(pool).await;
    before.commit().await.unwrap();
    let mut after = pool.begin().await.unwrap();
    sqlx::query(lock).execute(&mut *after).await.unwrap();
    after.commit().await.unwrap();
    let links = "SELECT id::text FROM auth.setup_links";
    texts(pool, links).await.len()
}

/// Otherwise whoever gave an account its address gets the account, however much it may do by then.
#[tokio::test]
async fn no_link_goes_to_an_address_that_a_lesser_person_set() {
    let Some((smtp, _)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = with_lena("lesser_address").await else {
        return;
    };
    let app = app(&pool, &[("AUTH_SMTP_URL", &smtp)]);
    let mut users = UserServiceClient::new(auth::grpc(app.clone()));
    let user_id = id_of(&pool, "edi").await;
    let set = |email: &str| UpdateUserRequest {
        user_id: user_id.clone(),
        display_name: "Edi".into(),
        email: email.into(),
    };
    let edi = fresh("edi");
    let request_of_lena = request(&app, "lena", set(&edi)).await;
    users.update_user(request_of_lena).await.unwrap();

    // While Lena could do the same herself, the address is as good as any.
    // Each with a limiter of its own: this asks for more links than one name gets.
    let visitor = || Browser::new(&router_with(&pool, &[("AUTH_SMTP_URL", &smtp)]));
    assert_eq!(forgot(&pool, &mut visitor(), "edi").await, 1);
    run(
        &pool,
        "UPDATE auth.setup_links SET code_hash = sha256('asked')",
    )
    .await
    .unwrap();
    assert_eq!(visitor().get("/setup/asked").await.status, 200);

    // Not any more, also for the link that is on its way and for one that an owner makes.
    for (change, back) in [PROMOTE_EDI, MORE_FOR_EDITORS, LENA_DISABLED, NO_UPDATES] {
        run(&pool, change).await.unwrap();
        assert_eq!(
            forgot(&pool, &mut visitor(), "edi").await,
            1,
            "a link after {change}"
        );
        assert_eq!(visitor().get("/setup/asked").await.status, 410, "{change}");
        run(&pool, back).await.unwrap();
    }
    run(&pool, PROMOTE_EDI.0).await.unwrap();
    assert!(!setup_link(&app, "edi").await.email_sent);

    // The person says that the address is right; or somebody sets one who could do all of it.
    let mut browser = visitor();
    browser.sign_in("edi", RIGHT).await;
    let fields = [("email", &*edi), ("current", RIGHT)];
    let answer = browser.post("/account/email", &fields).await;
    assert_eq!(answer.location(), "/account?done=email");
    assert_eq!(forgot(&pool, &mut visitor(), "edi").await, 3);
    let request_of_olga = request(&app, "olga", set(&fresh("edi"))).await;
    users.update_user(request_of_olga).await.unwrap();
    assert_eq!(forgot(&pool, &mut visitor(), "edi").await, 4);
    assert!(setup_link(&app, "edi").await.email_sent);

    db.drop().await;
}

#[tokio::test]
async fn who_is_disabled_or_deleted_leaves_no_open_link_behind() {
    let Some((db, pool, app)) = with_lena("left_behind").await else {
        return;
    };
    let user_id = id_of(&pool, "lena").await;
    let mut users = UserServiceClient::new(auth::grpc(app.clone()));
    let open = "SELECT 'link' FROM auth.setup_links WHERE used_at IS NULL AND revoked_at IS NULL
        UNION ALL SELECT 'invitation' FROM auth.invitations WHERE accepted_at IS NULL AND revoked_at IS NULL
        ORDER BY 1";
    let revoked = "SELECT u.login || ' ' || a.detail::text FROM auth.audit_log a JOIN auth.users u ON u.id = a.actor_id
        WHERE a.action = 'invitation.revoked'";
    // Those of others stay.
    invite(&app, "other@example.org", "other").await;
    setup_link(&app, "otto").await;
    for (round, step) in ["disable", "delete"].into_iter().enumerate() {
        let link = setup_link_by(&app, "lena", "edi").await;
        let invited = invite_by(&app, "lena", "nia@example.org", "nia").await;
        assert_eq!(texts(&pool, open).await.len(), 4);
        let user_id = user_id.clone();
        if step == "disable" {
            let message = DisableUserRequest {
                user_id: user_id.clone(),
            };
            let request_of_olga = request(&app, "olga", message).await;
            users.disable_user(request_of_olga).await.unwrap();
            let message = EnableUserRequest { user_id };
            let request_of_olga = request(&app, "olga", message).await;
            users.enable_user(request_of_olga).await.unwrap();
        } else {
            let message = DeleteUserRequest { user_id };
            let request_of_olga = request(&app, "olga", message).await;
            users.delete_user(request_of_olga).await.unwrap();
        }
        assert_eq!(texts(&pool, open).await, ["invitation", "link"], "{step}");
        let mut browser = Browser::new(&auth::router(app.clone()));
        for url in [&link.url, &invited.accept_url] {
            assert_eq!(browser.get(path(url)).await.status, 410, "{step}");
        }
        assert_eq!(texts(&pool, revoked).await, vec!["olga {}"; round + 1]);
    }
    db.drop().await;
}

/// Whoever invites sees the link, so an accepted invitation does not prove whose address it names.
#[tokio::test]
async fn an_invitation_to_an_address_of_the_inviter_opens_no_later_owner() {
    let Some((smtp, _)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = with_lena("invited_address").await else {
        return;
    };
    let app = app(&pool, &[("AUTH_SMTP_URL", &smtp)]);
    let visitor = || Browser::new(&router_with(&pool, &[("AUTH_SMTP_URL", &smtp)]));
    let address = fresh("lena");
    let invited = invite_by(&app, "lena", &address, "nia").await;
    let mut nia = visitor();
    let answer = choose(&mut nia, path(&invited.accept_url), NEW).await;
    assert_eq!(answer.status, 303);
    // As long as Lena may act on the account herself, the link goes out.
    assert_eq!(forgot(&pool, &mut visitor(), "nia").await, 1);

    let promote = "INSERT INTO auth.user_roles (user_id, role_code) SELECT id, 'owner' FROM auth.users WHERE login = 'nia'";
    run(&pool, promote).await.unwrap();
    for name in ["nia", &address] {
        assert_eq!(forgot(&pool, &mut visitor(), name).await, 1, "{name}");
    }
    // Until the person says that the address is right.
    nia.sign_in("nia", NEW).await;
    let fields = [("email", &*address), ("current", NEW)];
    let answer = nia.post("/account/email", &fields).await;
    assert_eq!(answer.location(), "/account?done=email");
    assert_eq!(forgot(&pool, &mut visitor(), "nia").await, 2);
    db.drop().await;
}

const CONFIRM: &str = "/account/confirm/";
const WAITING: &str = "SELECT email FROM auth.pending_emails ORDER BY 1";

/// The account `edi` asks for this address.
async fn ask(browser: &mut Browser, email: &str) -> Answer {
    let fields = [("email", email), ("current", RIGHT)];
    browser.post("/account/email", &fields).await
}

/// The path of the link in a message.
fn link_in(message: &Value, start: &str) -> String {
    let text = message["Text"].as_str().unwrap();
    let start = text.find(start).unwrap_or_else(|| panic!("{text}"));
    let mut words = text[start..].split_whitespace();
    words.next().unwrap().to_owned()
}

/// An address that waits for the link with this code, as if `edi` had asked for it.
async fn waits(pool: &PgPool, email: &str, code: &str) {
    let sql = format!(
        "INSERT INTO auth.pending_emails (user_id, email, code_hash, expires_at)
         SELECT id, '{email}', sha256('{code}'), now() + interval '1 hour' FROM auth.users WHERE login = 'edi'"
    );
    run(pool, &sql).await.unwrap();
}

async fn address_of(pool: &PgPool, login: &str) -> String {
    let sql = format!("SELECT coalesce(email, '-') FROM auth.users WHERE login = '{login}'");
    texts(pool, &sql).await.remove(0)
}

/// Finding L9: a mistyped address belongs to a stranger, who could otherwise ask for new credentials.
#[tokio::test]
async fn ones_own_new_address_counts_after_its_link() {
    let Some((smtp, mailpit)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("confirm").await else {
        return;
    };
    let (old, new) = (fresh("old"), fresh("new"));
    // Somebody else set the address, and a link of an administrator is open.
    let sql = format!(
        "UPDATE auth.users SET email = '{old}', email_set_by = (SELECT id FROM auth.users WHERE login = 'olga')
          WHERE login = 'edi'"
    );
    run(&pool, &sql).await.unwrap();
    let app = app(&pool, &[("AUTH_SMTP_URL", &smtp)]);
    let setup = setup_link(&app, "edi").await;
    messages(&mailpit, &old, 1).await;
    let (log, _guard) = Log::start();
    let router = auth::router(app.clone());
    let mut edi = Browser::new(&router);
    edi.sign_in("edi", RIGHT).await.location();

    let typed = format!(" {} ", new.to_uppercase());
    let to = ask(&mut edi, &typed).await.location().to_owned();
    assert_eq!(to, "/account?done=email_asked");
    let page = edi.get(&to).await.text;
    for text in [
        "sudah dikirim ke alamat baru",
        "is on its way to the new address",
        "Menunggu konfirmasi",
        &format!("<b>{old}</b>"),
        &format!("<b>{new}</b>"),
        r#"action="/account/email/cancel""#,
    ] {
        assert!(page.contains(text), "{text}: {page}");
    }
    assert_eq!(address_of(&pool, "edi").await, old);
    let minutes =
        "SELECT (extract(epoch FROM expires_at - now()) / 60)::int::text FROM auth.pending_emails";
    assert!(["59", "60"].contains(&&*texts(&pool, minutes).await[0]));

    // The message to the new address does not say whose account it is.
    let message = messages(&mailpit, &new, 1).await.remove(0);
    let text = message["Text"].as_str().unwrap();
    assert!(
        text.contains("Konfirmasi") || text.contains("konfirmasi"),
        "{text}"
    );
    for told in ["edi", "Username", "Nama pengguna", &old] {
        assert!(!text.contains(told), "{told}: {text}");
    }
    let link = link_in(&message, CONFIRM);
    // The old one hears that it was asked for, and not where it goes.
    let message = messages(&mailpit, &old, 2).await.remove(0);
    assert!(
        message["Subject"]
            .as_str()
            .unwrap()
            .starts_with("Permintaan mengganti alamat")
    );
    let text = message["Text"].as_str().unwrap();
    assert!(
        text.contains("Username: edi") && !text.contains("example.org"),
        "{text}"
    );

    // Until then it opens nothing: the old address gets the link of `/forgot`, also when the new one is named.
    let mut stranger = Browser::new(&router);
    for name in [&*new, "edi"] {
        stranger.post("/forgot", &[("login", name)]).await;
    }
    let found = messages(&mailpit, &old, 3).await;
    link_in(&found[0], "/setup/");
    messages(&mailpit, &new, 1).await;

    // The stranger has the link but no session, and then one of another account.
    let back = format!("{}{link}", common::ORIGIN);
    for _ in 0..2 {
        let query = url::form_urlencoded::byte_serialize(back.as_bytes()).collect::<String>();
        let sign_in = format!("/sign-in?return_to={query}");
        assert_eq!(stranger.get(&link).await.location(), sign_in);
        assert_eq!(stranger.post(&link, &[]).await.location(), sign_in);
    }
    stranger.sign_in("otto", RIGHT).await.location();
    let unknown = format!("{CONFIRM}{}", "0".repeat(64));
    for path in [&link, &unknown] {
        let answers = [stranger.get(path).await, stranger.post(path, &[]).await];
        for answer in answers {
            assert_eq!(answer.status, 410);
            assert!(answer.text.contains("Tautan tidak berlaku lagi"));
            assert!(!answer.text.contains(&new));
        }
    }
    assert_eq!(address_of(&pool, "otto").await, "-");

    // The person signs in on another device and comes back. To look changes nothing.
    let mut phone = Browser::new(&router);
    let fields = [("login", "edi"), ("password", RIGHT), ("return_to", &back)];
    assert_eq!(phone.post("/sign-in", &fields).await.location(), back);
    for _ in 0..2 {
        let page = phone.get(&link).await;
        assert!(page.status == 200 && page.text.contains(&format!("<b>{new}</b>")));
    }
    phone.origin = Some("http://example.org".into());
    assert_eq!(phone.post(&link, &[]).await.status, 403);
    phone.origin = Some(common::ORIGIN.into());
    assert_eq!(address_of(&pool, "edi").await, old);

    // With an old token the form goes by way of a new one, and is sent once more.
    phone.cookies.get_mut("mrt3d_access").unwrap().0 = "old".into();
    let to = phone.post(&link, &[]).await.location().to_owned();
    let to = phone.get(&to).await.location().to_owned();
    let page = phone.get(path(&to)).await.text;
    assert!(page.contains("belum disimpan"), "{page}");
    assert_eq!(address_of(&pool, "edi").await, old);

    let answer = phone.post(&link, &[]).await;
    assert_eq!(answer.location(), "/account?done=email");
    assert_eq!(address_of(&pool, "edi").await, new);
    let left = "SELECT 'set_by' FROM auth.users WHERE login = 'edi' AND email_set_by IS NOT NULL
        UNION ALL SELECT 'waiting' FROM auth.pending_emails
        UNION ALL SELECT 'link' FROM auth.setup_links WHERE revoked_at IS NULL";
    assert!(texts(&pool, left).await.is_empty());
    assert_eq!(stranger.get(path(&setup.url)).await.status, 410);
    assert_eq!(phone.get(&link).await.status, 410);
    assert_eq!(phone.post(&link, &[]).await.status, 410);
    let page = phone.get("/account").await.text;
    assert!(!page.contains("Menunggu konfirmasi") && page.contains(&new));
    let rows = "SELECT detail::text FROM auth.audit_log WHERE action = 'user.updated'";
    assert_eq!(texts(&pool, rows).await, [r#"{"changed": ["email"]}"#]);
    let audit = texts(&pool, "SELECT a::text FROM auth.audit_log a").await;
    assert!(!audit.concat().contains("example.org"));

    let lines = serde_json::to_string(&log.take()).unwrap();
    let code = link.strip_prefix(CONFIRM).unwrap();
    assert!(
        !lines.contains("example.org") && !lines.contains(code),
        "{lines}"
    );
    db.drop().await;
}

/// What ends a waiting address, so that its link is as dead as one that never was.
#[tokio::test]
async fn a_waiting_address_ends_with_what_it_was_asked_for() {
    let Some((smtp, _)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("waiting").await else {
        return;
    };
    let app = app(&pool, &[("AUTH_SMTP_URL", &smtp)]);
    let edi = id_of(&pool, "edi").await;
    let mut users = UserServiceClient::new(auth::grpc(app.clone()));
    let mut browser = Browser::new(&auth::router(app.clone()));
    browser.sign_in("edi", RIGHT).await.location();
    run(
        &pool,
        "UPDATE auth.users SET email = 'edi@example.org' WHERE login = 'edi'",
    )
    .await
    .unwrap();
    let (link, next) = (format!("{CONFIRM}aa"), fresh("next"));
    let mut password = RIGHT;
    for how in [
        "cancel", "same", "replace", "none", "expire", "admin", "set up", "command", "disable",
        "delete",
    ] {
        waits(&pool, "waits@example.org", "aa").await;
        assert_eq!(browser.get(&link).await.status, 200, "{how}");
        match how {
            "cancel" => {
                let answer = browser.post("/account/email/cancel", &[]).await;
                assert_eq!(answer.location(), "/account?done=email_cancelled");
            }
            "same" => {
                let answer = ask(&mut browser, "Edi@example.org").await;
                assert_eq!(answer.location(), "/account?done=email");
                assert_eq!(address_of(&pool, "edi").await, "edi@example.org");
            }
            "replace" => {
                let answer = ask(&mut browser, &next).await;
                assert_eq!(answer.location(), "/account?done=email_asked");
                assert_eq!(texts(&pool, WAITING).await, [&*next]);
            }
            "none" => {
                let answer = ask(&mut browser, "").await;
                assert_eq!(answer.location(), "/account?done=email");
                assert_eq!(address_of(&pool, "edi").await, "-");
            }
            "expire" => {
                let sql = "UPDATE auth.pending_emails
                    SET created_at = now() - interval '1 hour', expires_at = now()";
                run(&pool, sql).await.unwrap();
                assert!(!browser.get("/account").await.text.contains("waits@"));
            }
            "admin" => {
                let message = UpdateUserRequest {
                    user_id: edi.clone(),
                    display_name: "Edi".into(),
                    email: "other@example.org".into(),
                };
                let request = request(&app, "olga", message).await;
                users.update_user(request).await.unwrap();
            }
            "set up" => {
                let setup = setup_link(&app, "edi").await;
                // To make one is no reason.
                assert_eq!(browser.get(&link).await.status, 200);
                choose(&mut browser, path(&setup.url), NEW).await.location();
                password = NEW;
            }
            "command" => {
                let new = RIGHT.to_owned();
                accounts::set_credentials(&pool, "edi", new).await.unwrap();
                password = RIGHT;
            }
            "disable" => {
                let user_id = edi.clone();
                let request = request(&app, "olga", DisableUserRequest { user_id }).await;
                users.disable_user(request).await.unwrap();
                // The session in front of the link ended with the account.
                for answer in [browser.get(&link).await, browser.post(&link, &[]).await] {
                    assert!(answer.location().starts_with("/sign-in?"));
                }
            }
            _ => {
                let user_id = edi.clone();
                let request = request(&app, "olga", DeleteUserRequest { user_id }).await;
                users.delete_user(request).await.unwrap();
            }
        }
        let waiting = texts(&pool, WAITING).await;
        assert!(how == "expire" || !waiting.contains(&"waits@example.org".into()));
        if how == "delete" {
            break;
        }
        if how == "disable" {
            let user_id = edi.clone();
            let request = request(&app, "olga", EnableUserRequest { user_id }).await;
            users.enable_user(request).await.unwrap();
        }
        browser.sign_in("edi", password).await.location();
        assert_eq!(browser.post(&link, &[]).await.status, 410, "{how}");
        assert_ne!(address_of(&pool, "edi").await, "waits@example.org");
        run(&pool, "DELETE FROM auth.pending_emails").await.unwrap();
    }
    db.drop().await;
}

/// Nobody floods a foreign mailbox, and an address that is taken says so at both ends.
#[tokio::test]
async fn a_request_for_an_address_has_limits() {
    let Some((smtp, mailpit)) = mail_server() else {
        return;
    };
    let Some((db, pool, _)) = start("flood").await else {
        return;
    };
    let app = app(&pool, &[("AUTH_SMTP_URL", &smtp)]);
    let mut browser = Browser::new(&auth::router(app));
    browser.sign_in("edi", RIGHT).await.location();
    let (first, second) = (fresh("first"), fresh("second"));
    // One that expired goes with the next request of anybody.
    let sql = "INSERT INTO auth.pending_emails (user_id, email, code_hash, created_at, expires_at)
        SELECT id, 'old@example.org', sha256('old'), now() - interval '2 hours', now() - interval '1 hour'
          FROM auth.users WHERE login = 'otto'";
    run(&pool, sql).await.unwrap();
    for email in [&first, &first, &second] {
        ask(&mut browser, email).await.location();
        assert_eq!(texts(&pool, WAITING).await, [&**email]);
    }
    let answer = ask(&mut browser, &first).await;
    assert!(answer.status == 429 && !answer.header("retry-after").is_empty());
    assert!(answer.text.contains("Terlalu banyak permintaan tautan"));
    assert_eq!(texts(&pool, WAITING).await, [&*second]);
    // The replaced link, the newest, and the one after its address went to somebody else.
    let first = messages(&mailpit, &first, 2).await;
    for message in &first {
        assert_eq!(
            browser.post(&link_in(message, CONFIRM), &[]).await.status,
            410
        );
    }
    let link = link_in(&messages(&mailpit, &second, 1).await[0], CONFIRM);
    let sql = format!("UPDATE auth.users SET email = '{second}' WHERE login = 'otto'");
    run(&pool, &sql).await.unwrap();
    let answer = browser.post(&link, &[]).await;
    assert!(
        answer.status == 409 && answer.text.contains("sudah dipakai"),
        "{}",
        answer.text
    );
    assert_eq!(address_of(&pool, "edi").await, "-");

    // Of many at the same moment one wins.
    run(
        &pool,
        "UPDATE auth.users SET email = NULL WHERE login = 'otto'",
    )
    .await
    .unwrap();
    let tries: Vec<_> = (0..4)
        .map(|_| {
            let (mut browser, link) = (browser.clone(), link.clone());
            tokio::spawn(async move { browser.post(&link, &[]).await.status })
        })
        .collect();
    let mut answers = Vec::new();
    for one in tries {
        answers.push(one.await.unwrap());
    }
    answers.sort();
    assert_eq!(answers, [303, 410, 410, 410]);
    assert_eq!(address_of(&pool, "edi").await, second);
    db.drop().await;
}

#[tokio::test]
async fn without_a_message_no_address_waits() {
    let Some((db, pool, _)) = start("unsent").await else {
        return;
    };
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = format!("smtp://{}", silent.local_addr().unwrap());
    for smtp in ["", "smtp://127.0.0.1:1", &*silent] {
        let app = app_with_patience(&pool, &[("AUTH_SMTP_URL", smtp)], 3);
        let mut browser = Browser::new(&auth::router(app));
        browser.sign_in("edi", RIGHT).await.location();
        waits(&pool, "waits@example.org", "aa").await;
        let start = Instant::now();
        let answer = ask(&mut browser, "new@example.org").await;
        assert!(start.elapsed() < Duration::from_secs(40));
        assert_eq!(answer.status, 503, "{smtp}");
        assert!(answer.text.contains("tidak dapat dikirim"), "{smtp}");
        assert!(answer.text.contains(r#"value="new@example.org""#));
        assert!(texts(&pool, WAITING).await.is_empty(), "{smtp}");
        assert_eq!(address_of(&pool, "edi").await, "-");
    }
    db.drop().await;
}
