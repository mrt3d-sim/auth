//! The messages of this service: an invitation, a set-up link, a link that confirms a new address, and word to the old
//! address of an account. Plain text, Indonesian and then English. A link of an administrator that could not be mailed is
//! handed over in another way, so a mail server in trouble never fails a call.

use std::time::Duration;

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, SinglePart},
    transport::smtp::AsyncSmtpTransportBuilder,
};
use time::{OffsetDateTime, UtcOffset};
use tokio::time::timeout;
use url::Url;

use crate::{
    google,
    i18n::{Lang, t},
};

/// For an answer that says whether the message went out. `cms` waits 12 s for such a call, and the database may take 2 s
/// of them.
pub const IN_A_CALL: Duration = Duration::from_secs(8);
pub const IN_THE_BACKGROUND: Duration = Duration::from_secs(10);

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

pub struct Letter<'a> {
    /// `invitation`, `setup`, `confirm`, `address` or `asked`, a part of the keys of the catalogs.
    pub kind: &'static str,
    /// `None` when the address may belong to a stranger.
    pub login: Option<&'a str>,
    /// With its end. `None` in a message that only tells something.
    pub link: Option<(&'a str, OffsetDateTime)>,
}

impl Letter<'_> {
    fn subject(&self) -> String {
        let key = format!("mail.{}.subject", self.kind);
        format!("{} / {}", t(&key, Lang::Id), t(&key, Lang::En))
    }

    fn body(&self) -> String {
        let intro = format!("mail.{}.intro", self.kind);
        let in_one = |lang| {
            let t = |key| t(key, lang).to_owned();
            let mut parts = vec![t(&intro)];
            if let Some(login) = self.login {
                parts.push(format!("{}: {login}", t("sign_in.login")));
            }
            let open = match self.kind {
                "confirm" => "mail.confirm.open",
                _ => "mail.open",
            };
            match self.link {
                Some((link, expires_at)) => parts.extend([
                    format!("{}\n{link}", t(open)),
                    format!("{} {}.", t("mail.until"), jakarta(expires_at)),
                    t("mail.ignore"),
                ]),
                None => parts.push(t("mail.address.act")),
            }
            parts.push(t("disclaimer"));
            parts.join("\n\n")
        };
        format!("{}\n\n----\n\n{}\n", in_one(Lang::Id), in_one(Lang::En))
    }
}

/// The station and the people are in Jakarta, which has no summer time.
pub fn jakarta(at: OffsetDateTime) -> String {
    let at = at.to_offset(UtcOffset::from_hms(7, 0, 0).expect("a valid offset"));
    let date = at.date();
    format!("{date} {:02}:{:02} WIB", at.hour(), at.minute())
}

/// The way to the mail server: `smtp://host:port`, with TLS `smtps://` or STARTTLS as `?tls=required`, and with TLS also a
/// login, percent-encoded.
fn connection(url: &str, https: bool) -> Result<AsyncSmtpTransportBuilder, &'static str> {
    const FORM: &str = "AUTH_SMTP_URL must be like smtp://mailpit:1025, smtps://<user>:<key>@<host>:465 \
                        or smtp://<user>:<key>@<host>:587?tls=required";
    let parts = Url::parse(url).map_err(|_| FORM)?;
    let query = parts.query().unwrap_or_default();
    let tls = match (parts.scheme(), query) {
        // Without the word TLS would be used when the server offers it, and anybody on the way can take the offer out.
        ("smtps", "" | "tls=required") | ("smtp", "tls=required") => true,
        ("smtp", "") => false,
        _ => return Err(FORM),
    };
    let (user, key) = (!parts.username().is_empty(), parts.password().is_some());
    if user != key {
        return Err(FORM);
    }
    if !tls && user {
        return Err(
            "AUTH_SMTP_URL has a login, which needs TLS: smtps://, or ?tls=required at the end",
        );
    }
    if !tls && https && !parts.host_str().is_some_and(is_near) {
        return Err(
            "AUTH_SMTP_URL goes to another machine, which needs TLS: smtps://, or ?tls=required at the end",
        );
    }
    let connection = AsyncSmtpTransport::<Tokio1Executor>::from_url(url).map_err(|_| FORM)?;
    Ok(connection.timeout(Some(IN_THE_BACKGROUND)))
}

/// This machine, or a name without a dot, which only a network of containers knows.
fn is_near(host: &str) -> bool {
    !host.contains(['.', ':'])
        || Url::parse(&format!("http://{host}")).is_ok_and(|url| google::is_safe(&url))
}

impl Mailer {
    /// `https`: the pages are for everybody, so a message must not cross a network in the clear.
    pub fn new(url: &str, from: Mailbox, https: bool) -> Result<Self, &'static str> {
        let transport = connection(url, https)?.build();
        Ok(Self { transport, from })
    }

    /// Whether the mail server took the message.
    pub async fn send(&self, to: &str, letter: &Letter<'_>, limit: Duration) -> bool {
        // What went wrong can quote the address, so only its kind is logged.
        let failed = |why: &str| {
            tracing::warn!(kind = letter.kind, error = why, "a message was not sent");
            false
        };
        let Ok(to) = to.parse() else {
            return failed("not an address for mail");
        };
        let message = Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, to))
            .subject(letter.subject())
            .singlepart(SinglePart::plain(letter.body()));
        let Ok(message) = message else {
            return failed("cannot write the message");
        };
        match timeout(limit, self.transport.send(message)).await {
            Ok(Ok(_)) => true,
            Ok(Err(error)) if error.is_response() || error.status().is_some() => {
                failed("the mail server refused it")
            }
            Ok(Err(_)) => failed("the mail server is not there"),
            Err(_) => failed("the mail server is too slow"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        process::{Command, Stdio},
        sync::{Arc, Mutex},
    };

    use base64::{Engine, engine::general_purpose::STANDARD};
    use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
    use tokio::{
        io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ServerConfig,
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    };

    use super::*;

    const LOGIN: &str = "a@b:1";
    const KEY: &str = "k/y%#?";

    /// A key and a certificate for `localhost` that nobody trusts yet, as PEM.
    fn certificate() -> Vec<u8> {
        let mut openssl = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            ])
            .args(["-subj", "/CN=localhost", "-config", "/dev/stdin"])
            .args(["-keyout", "/dev/stdout", "-out", "/dev/stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let settings = b"[req]\ndistinguished_name=d\nx509_extensions=e\n[d]\n[e]\n\
            subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n";
        openssl.stdin.take().unwrap().write_all(settings).unwrap();
        openssl.wait_with_output().unwrap().stdout
    }

    trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
    impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

    /// When the connection of a server becomes a safe one.
    #[derive(Clone, Copy, PartialEq)]
    enum Safe {
        AtOnce,
        WhenAsked,
        Never,
        Already,
    }

    /// A mail server for one message at a time, which wants a login. Returns its port and all that it was told.
    async fn server(pem: &[u8], safe: Safe) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("localhost:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = CertificateDer::pem_slice_iter(pem).map(Result::unwrap);
        let key = PrivateKeyDer::from_pem_slice(pem).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.collect(), key);
        let acceptor = TlsAcceptor::from(Arc::new(config.unwrap()));
        let told = Arc::new(Mutex::new(Vec::new()));
        let all = told.clone();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                // Somebody who does not trust the certificate hangs up, which is no error here.
                let _ = talk(Box::new(socket), &acceptor, safe, &all).await;
            }
        });
        (port, told)
    }

    async fn talk(
        mut stream: Box<dyn Stream>,
        acceptor: &TlsAcceptor,
        safe: Safe,
        told: &Mutex<Vec<String>>,
    ) -> std::io::Result<()> {
        if safe == Safe::AtOnce {
            stream = Box::new(acceptor.accept(stream).await?);
        }
        if safe != Safe::Already {
            stream.write_all(b"220 hello\r\n").await?;
        }
        let mut lines = BufReader::new(stream);
        let mut in_message = false;
        loop {
            let mut line = String::new();
            if lines.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let line = line.trim_end();
            told.lock().unwrap().push(line.into());
            in_message &= line != ".";
            let answer = match line.split(' ').next().unwrap() {
                _ if in_message => continue,
                "EHLO" if safe == Safe::WhenAsked => "250-localhost\r\n250 STARTTLS",
                "EHLO" => "250-localhost\r\n250 AUTH PLAIN",
                "STARTTLS" => {
                    lines.write_all(b"220 go\r\n").await?;
                    let stream = Box::new(acceptor.accept(lines.into_inner()).await?);
                    let rest = talk(stream, acceptor, Safe::Already, told);
                    return Box::pin(rest).await;
                }
                "AUTH" => "235 ok",
                "DATA" => {
                    in_message = true;
                    "354 go on"
                }
                _ => "250 ok",
            };
            lines.write_all(format!("{answer}\r\n").as_bytes()).await?;
        }
    }

    const FOR_TEST: Letter = Letter {
        kind: "setup",
        login: Some("edi"),
        link: None,
    };

    #[tokio::test]
    async fn a_login_goes_only_to_a_server_with_a_good_certificate() {
        let pem = certificate();
        let from: Mailbox = "a@example.org".parse().unwrap();
        let send = async |mailer: Mailer| {
            let limit = Duration::from_secs(20);
            mailer.send("b@example.org", &FOR_TEST, limit).await
        };
        for (safe, scheme, end) in [
            (Safe::AtOnce, "smtps", ""),
            (Safe::WhenAsked, "smtp", "?tls=required"),
            (Safe::Never, "smtp", "?tls=required"),
        ] {
            let (port, told) = server(&pem, safe).await;
            let url = format!("{scheme}://a%40b%3A1:k%2Fy%25%23%3F@localhost:{port}{end}");
            // Nobody has signed this certificate, so the service as it runs does not say who it is.
            assert!(!send(Mailer::new(&url, from.clone(), true).unwrap()).await);
            let before = std::mem::take(&mut *told.lock().unwrap());
            assert!(before.iter().all(|line| !line.starts_with("AUTH")));

            let root = Certificate::from_pem(&pem).unwrap();
            let trusts = TlsParameters::builder("localhost".into()).add_root_certificate(root);
            let trusts = trusts.build().unwrap();
            let tls = match safe {
                Safe::AtOnce => Tls::Wrapper(trusts),
                _ => Tls::Required(trusts),
            };
            let transport = connection(&url, true).unwrap().tls(tls).build();
            let from = from.clone();
            let sent = send(Mailer { transport, from }).await;
            let told = told.lock().unwrap().join("\n");
            let login = STANDARD.encode(format!("\0{LOGIN}\0{KEY}"));
            let logged_in = told.contains(&format!("AUTH PLAIN {login}"));
            // A server that offers no TLS, or somebody on the way who took the offer out, gets nothing.
            assert_eq!(sent, safe != Safe::Never, "{told}");
            assert_eq!(logged_in, sent, "{told}");
            assert_eq!(told.contains("RCPT TO:<b@example.org>"), sent, "{told}");
        }
    }

    #[test]
    fn a_login_or_another_machine_needs_tls() {
        let new = |url, https| Mailer::new(url, "a@example.org".parse().unwrap(), https).err();
        for url in [
            "smtps://u:k@mail.example.org:465",
            "smtps://mail.example.org",
            "smtp://u:k@mail.example.org:587?tls=required",
            "smtp://mailpit:1025",
            "smtp://localhost:1025",
            "smtp://127.0.0.1:1025",
            "smtp://[::1]:1025",
        ] {
            assert_eq!(new(url, true), None, "{url}");
        }
        for (url, https, why) in [
            ("smtp://u:k@mailpit:1025", false, "has a login"),
            (
                "smtp://mail.example.org:25",
                true,
                "goes to another machine",
            ),
            ("smtp://192.0.2.1:25", true, "goes to another machine"),
            ("smtp://[2001:db8::1]:25", true, "goes to another machine"),
            ("smtps://u@mail.example.org", true, "must be like"),
            (
                "smtp://u:k@mail.example.org?tls=opportunistic",
                true,
                "must be like",
            ),
            ("smtps://mail.example.org?ssl=no", true, "must be like"),
            ("http://mailpit", false, "must be like"),
            ("mailpit:1025", false, "must be like"),
        ] {
            let error = new(url, https).unwrap();
            assert!(
                error.starts_with("AUTH_SMTP_URL") && error.contains(why),
                "{url}: {error}"
            );
        }
        assert_eq!(new("smtp://mail.example.org:25", false), None);
    }

    #[test]
    fn a_letter_has_both_languages_and_everything_to_act_on() {
        const LINK: &str = "http://localhost:8083/invitations/abc";
        let letter = Letter {
            kind: "invitation",
            login: Some("sample"),
            link: Some((LINK, OffsetDateTime::UNIX_EPOCH)),
        };
        let body = letter.body();
        assert_eq!(body.matches(LINK).count(), 2);
        assert_eq!(body.matches("1970-01-01 07:00 WIB").count(), 2);
        for text in [
            "Nama pengguna: sample",
            "Username: sample",
            "bukan produk resmi",
            "not an official",
        ] {
            assert!(body.contains(text), "{body}");
        }
        for (kind, link) in [
            ("invitation", letter.link),
            ("setup", letter.link),
            ("confirm", letter.link),
            ("address", None),
            ("asked", None),
        ] {
            let letter = Letter {
                kind,
                link,
                ..letter
            };
            assert!(!letter.subject().contains("mail."), "{}", letter.subject());
            assert!(!letter.body().contains("mail."), "{}", letter.body());
        }
    }
}
