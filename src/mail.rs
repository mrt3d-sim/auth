//! The two messages of this service: an invitation and a set-up link. Plain text, Indonesian and then English. A link
//! that could not be mailed is handed over in another way, so a mail server in trouble never fails a call.

use std::time::Duration;

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, SinglePart},
};
use time::{OffsetDateTime, UtcOffset};
use tokio::time::timeout;
use url::Url;

use crate::i18n::{Lang, t};

/// Part of a call that has 2 s in all.
pub const IN_A_CALL: Duration = Duration::from_secs(1);
pub const IN_THE_BACKGROUND: Duration = Duration::from_secs(10);

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

pub struct Letter<'a> {
    /// `invitation` or `setup`, a part of the keys of the catalogs.
    pub kind: &'static str,
    pub login: &'a str,
    pub link: &'a str,
    pub expires_at: OffsetDateTime,
}

impl Letter<'_> {
    fn subject(&self) -> String {
        let key = format!("mail.{}.subject", self.kind);
        format!("{} / {}", t(&key, Lang::Id), t(&key, Lang::En))
    }

    fn body(&self) -> String {
        let intro = format!("mail.{}.intro", self.kind);
        let until = jakarta(self.expires_at);
        let in_one = |lang| {
            [
                t(&intro, lang),
                &format!("{}: {}", t("sign_in.login", lang), self.login),
                &format!("{}\n{}", t("mail.open", lang), self.link),
                &format!("{} {until}.", t("mail.until", lang)),
                t("mail.ignore", lang),
                t("disclaimer", lang),
            ]
            .join("\n\n")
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

impl Mailer {
    /// Only `smtp://host:port`. shortcut: no TLS, so no credentials either; a TLS feature of `lettre` adds both.
    pub fn new(url: &str, from: Mailbox) -> Option<Self> {
        let url = Url::parse(url).ok().filter(|url| {
            url.scheme() == "smtp" && url.username().is_empty() && url.password().is_none()
        })?;
        let transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(url.host_str()?)
            .port(url.port().unwrap_or(25))
            .timeout(Some(IN_THE_BACKGROUND))
            .build();
        Some(Self { transport, from })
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
    use super::*;

    #[test]
    fn a_letter_has_both_languages_and_everything_to_act_on() {
        let letter = Letter {
            kind: "invitation",
            login: "dida",
            link: "http://localhost:8083/invitations/abc",
            expires_at: OffsetDateTime::UNIX_EPOCH,
        };
        let body = letter.body();
        assert_eq!(body.matches(letter.link).count(), 2);
        assert_eq!(body.matches("1970-01-01 07:00 WIB").count(), 2);
        for text in [
            "Nama pengguna: dida",
            "Username: dida",
            "bukan produk resmi",
            "not an official",
        ] {
            assert!(body.contains(text), "{body}");
        }
        for kind in ["invitation", "setup"] {
            let letter = Letter { kind, ..letter };
            assert!(!letter.subject().contains("mail."), "{}", letter.subject());
            assert!(!letter.body().contains("mail."), "{}", letter.body());
        }
    }
}
