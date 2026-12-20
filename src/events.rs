//! Tells the other services at once that the rights of an account changed (asyncapi.yaml of the contract). Best effort
//! and after the commit: without RabbitMQ an event is lost, and the 10 minutes of an access token are the limit.
//! Anything that raises `security_version` while a token of before may still count has an event.

use std::time::Duration;

use lapin::{
    BasicProperties, Channel, Connection, ConnectionProperties, ExchangeKind,
    options::{BasicPublishOptions, ConfirmSelectOptions, ExchangeDeclareOptions},
    types::FieldTable,
    uri::AMQPUri,
};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    select,
    sync::mpsc,
    time::{MissedTickBehavior, interval, timeout},
};
use uuid::Uuid;

use crate::log::{current_request_id, new_request_id};

const EXCHANGE: &str = "mrt3d.auth";
const RETRY: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(2);
/// More than these wait only while RabbitMQ hangs.
const WAITING: usize = 1024;

/// What happened to one account.
pub struct Event {
    /// Also the routing key.
    kind: &'static str,
    user: Uuid,
    security_version: i32,
}

impl Event {
    pub fn new(kind: &'static str, user: Uuid, security_version: i32) -> Self {
        Self {
            kind,
            user,
            security_version,
        }
    }

    fn payload(&self) -> Value {
        let now = OffsetDateTime::now_utc().format(&Rfc3339);
        json!({
            "event_id": Uuid::new_v4(),
            "type": self.kind,
            "occurred_at": now.expect("a year of four digits"),
            "user_id": self.user,
            "security_version": self.security_version,
            "request_id": current_request_id().unwrap_or_else(new_request_id),
        })
    }
}

/// The way to the task that publishes. `None`: events are off.
#[derive(Clone)]
pub struct Events(Option<mpsc::Sender<(&'static str, Value)>>);

impl Events {
    /// Needs a Tokio runtime when there is an address.
    pub fn start(address: Option<AMQPUri>, patience: u32) -> Self {
        Self(address.map(|address| {
            let (sender, waiting) = mpsc::channel(WAITING);
            tokio::spawn(publish_all(address, waiting, PATIENCE * patience));
            sender
        }))
    }

    /// Never waits.
    pub fn send(&self, events: &[Event]) {
        let Some(sender) = &self.0 else { return };
        for event in events {
            let _ = sender.try_send((event.kind, event.payload()));
        }
    }
}

/// For the command line, which ends before a task in the background could publish. `false`: RabbitMQ did not take it.
pub async fn send_now(address: &AMQPUri, event: &Event) -> bool {
    let send = async {
        let (_connection, channel) = connect(address).await?;
        publish(&channel, event.kind, &event.payload()).await
    };
    timeout(2 * PATIENCE, send)
        .await
        .is_ok_and(|sent| sent.is_ok())
}

/// `amqp://user@host:5672/` means the first virtual host here, as in the other services; `lapin` reads it as none.
pub fn address(text: &str) -> Option<AMQPUri> {
    let mut address: AMQPUri = text.starts_with("amqp://").then(|| text.parse().ok())??;
    if address.vhost.is_empty() {
        address.vhost = "/".into();
    }
    Some(address)
}

/// Both stay together: the connection closes when it is dropped.
type Link = (Connection, Channel);

async fn publish_all(
    address: AMQPUri,
    mut waiting: mpsc::Receiver<(&'static str, Value)>,
    patience: Duration,
) {
    let mut link: Option<Link> = None;
    let mut told = false;
    let mut lost = 0;
    let mut tick = interval(RETRY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let event = select! {
            // At the start the connection comes before the first event.
            biased;
            _ = tick.tick() => None,
            event = waiting.recv() => match event {
                Some(event) => Some(event),
                None => return,
            },
        };
        let up = link
            .as_ref()
            .is_some_and(|(_, channel)| channel.status().connected());
        // At once when it was just lost, and else at every tick.
        if !up && (event.is_none() || link.is_some()) {
            // The address can hold credentials, and an error can quote it.
            link = timeout(patience, connect(&address))
                .await
                .ok()
                .and_then(Result::ok);
            if link.is_some() {
                tracing::info!(lost, "connected to RabbitMQ");
                (told, lost) = (false, 0);
            } else if !told {
                tracing::warn!("RabbitMQ is not there; events are lost until it is");
                told = true;
            }
        }
        let Some((kind, payload)) = event else {
            continue;
        };
        let sent = match &link {
            Some((_, channel)) => {
                let sent = timeout(patience, publish(channel, kind, &payload)).await;
                sent.is_ok_and(|sent| sent.is_ok())
            }
            None => false,
        };
        if !sent {
            lost += 1;
        }
    }
}

async fn connect(address: &AMQPUri) -> lapin::Result<Link> {
    let connection =
        Connection::connect_uri(address.clone(), ConnectionProperties::default()).await?;
    let channel = connection.create_channel().await?;
    channel
        .confirm_select(ConfirmSelectOptions::default())
        .await?;
    let options = ExchangeDeclareOptions {
        durable: true,
        ..Default::default()
    };
    channel
        .exchange_declare(
            EXCHANGE.into(),
            ExchangeKind::Topic,
            options,
            FieldTable::default(),
        )
        .await?;
    Ok((connection, channel))
}

async fn publish(channel: &Channel, kind: &str, payload: &Value) -> lapin::Result<()> {
    let properties = BasicProperties::default().with_content_type("application/json".into());
    let body = payload.to_string();
    let options = BasicPublishOptions::default();
    let sent = channel.basic_publish(
        EXCHANGE.into(),
        kind.into(),
        options,
        body.as_bytes(),
        properties,
    );
    sent.await?.await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for (text, vhost) in [
            ("amqp://guest@mq:5672/", "/"),
            ("amqp://guest@mq:5672", "/"),
            ("amqp://guest@mq:5672/%2f", "/"),
            ("amqp://guest@mq:5672/sim", "sim"),
        ] {
            assert_eq!(address(text).unwrap().vhost, vhost, "{text}");
        }
        for text in ["", "amqps://mq", "http://mq", "mq:5672", "amqp://mq:port"] {
            assert!(address(text).is_none(), "{text}");
        }
    }
}
