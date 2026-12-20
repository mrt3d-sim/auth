//! The address that a request came from. It is only a key for `limit.rs`: never logged, never stored (decision 234).

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts, rejection::ExtensionRejection},
    http::request::Parts,
};

use crate::App;

/// Not `Debug`, so that it gets into no log.
#[derive(Clone, Copy, Hash)]
pub struct Client(IpAddr);

impl From<IpAddr> for Client {
    fn from(address: IpAddr) -> Self {
        Self(match address.to_canonical() {
            // Whoever has one address of IPv6 has the whole /64.
            IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64).into(),
            v4 => v4,
        })
    }
}

impl FromRequestParts<App> for Client {
    type Rejection = ExtensionRejection;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        // Only the last address is from the proxy; the ones before it are what the client sent.
        let named = app.config.client_address_header.as_ref().and_then(|name| {
            let last = parts.headers.get_all(name).iter().next_back()?;
            last.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
        });
        if let Some(address) = named {
            return Ok(IpAddr::into(address));
        }
        match ConnectInfo::<SocketAddr>::from_request_parts(parts, app).await {
            Ok(ConnectInfo(peer)) => Ok(peer.ip().into()),
            Err(error) => {
                tracing::error!(%error, "the address of the client is missing");
                Err(error)
            }
        }
    }
}
