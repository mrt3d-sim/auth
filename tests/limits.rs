//! Allowances of client addresses, on top of those that everybody shares.

mod common;

use axum::http::Method;
use common::{Answer, Browser, TestDb, router_with};

const SETTINGS: [(&str, &str); 4] = [
    ("AUTH_SMTP_URL", "smtp://127.0.0.1:1"),
    ("AUTH_GOOGLE_ISSUER", "http://127.0.0.1:1"),
    ("AUTH_GOOGLE_CLIENT_ID", "id"),
    ("AUTH_GOOGLE_CLIENT_KEY", "key"),
];

/// Each with another name, so that no allowance of a name ends first.
async fn ask(browser: &mut Browser, route: &str, number: usize) -> Answer {
    let (method, path) = route.split_once(' ').unwrap();
    let body = match path {
        "/google/start" => "intent=sign_in".to_owned(),
        "/forgot" | "/sign-in" => format!("login=nobody{number}&password=wrong"),
        _ => "password=a&again=b".into(),
    };
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let (method, body) = match method {
        "POST" => (Method::POST, body),
        _ => (Method::GET, String::new()),
    };
    browser.send(method, path, &form, body).await
}

/// How many requests are let through, and the first answer after that.
async fn use_up(browser: &mut Browser, route: &str) -> (usize, Answer) {
    for number in 0..100 {
        let answer = ask(browser, route, number).await;
        if answer.status == 429 {
            return (number, answer);
        }
    }
    panic!("{route}: no limit");
}

/// Two addresses share an allowance with a chance of 1 in 1024, so it asks for three.
async fn another_gets_through(browser: &Browser, route: &str) -> bool {
    for last in 101..=103 {
        let mut other = browser.clone();
        other.peer = ([198, 51, 100, last], 50_000).into();
        if ask(&mut other, route, 200).await.status != 429 {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn one_address_uses_up_its_allowance_and_another_gets_through() {
    let Some((db, pool)) = TestDb::with_accounts("clients").await else {
        return;
    };
    for (route, own, every) in [
        ("POST /sign-in", 15, 10),
        ("POST /forgot", 10, 120),
        ("POST /google/start", 20, 10),
        ("GET /google/callback", 20, 10),
        ("GET /invitations/unknown", 30, 5),
        ("POST /invitations/unknown", 30, 5),
        ("GET /setup/unknown", 30, 5),
        ("POST /setup/unknown", 30, 5),
    ] {
        let mut browser = Browser::new(&router_with(&pool, &SETTINGS));
        let (taken, refused) = use_up(&mut browser, route).await;
        // More only when the test is so slow that some came back.
        assert!(taken >= own, "{route}: {taken}");
        let wait: u64 = refused.header("retry-after").parse().unwrap();
        assert!((1..=every).contains(&wait), "{route}: {wait}");
        for text in ["Terlalu banyak", "Too many"] {
            assert!(refused.text.contains(text), "{route}: {}", refused.text);
        }
        assert!(another_gets_through(&browser, route).await, "{route}");
    }
    db.drop().await;
}

#[tokio::test]
async fn the_proxy_names_the_address_and_the_client_cannot() {
    let Some((db, pool)) = TestDb::with_accounts("proxy").await else {
        return;
    };
    const ROUTE: &str = "/setup/unknown";
    let header = ("AUTH_CLIENT_ADDRESS_HEADER", "X-Forwarded-For");
    for (used_up, same, other) in [
        (
            "203.0.113.1",
            &["192.0.2.77, 203.0.113.1", "::ffff:203.0.113.1"][..],
            "203.0.113.1, 203.0.113.2",
        ),
        (
            "2001:db8:1:2::1",
            &["2001:db8:1:2:ffff::9"],
            "2001:db8:1:3::1",
        ),
        // No address: the peer counts.
        (
            "",
            &["unknown", "203.0.113.1:80", "203.0.113.1,"],
            "203.0.113.2",
        ),
    ] {
        let mut browser = Browser::new(&router_with(&pool, &[header]));
        let mut from = async |value: &str| {
            let named = [("x-forwarded-for", value)];
            let answer = browser.send(Method::GET, ROUTE, &named, String::new());
            answer.await.status
        };
        while from(used_up).await != 429 {}
        for value in same {
            assert_eq!(from(value).await, 429, "{value}");
        }
        assert_eq!(from(other).await, 404, "{other}");
    }
    // Without the setting nobody believes it.
    let mut browser = Browser::new(&router_with(&pool, &[]));
    use_up(&mut browser, "GET /setup/unknown").await;
    let named = [("x-forwarded-for", "203.0.113.2")];
    let answer = browser.send(Method::GET, ROUTE, &named, String::new());
    assert_eq!(answer.await.status, 429);
    db.drop().await;
}
