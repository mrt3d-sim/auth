//! Identity service of MRT3D Sim: accounts, sign-in, sessions and signed access tokens.
//! Concept/demo — not an official MRT Jakarta product. All operational data is simulated.

mod access;
mod account_page;
pub mod accounts;
mod assets;
mod audit;
pub mod config;
mod cookies;
pub mod events;
pub mod google;
mod google_pages;
mod grpc;
mod hash;
mod i18n;
mod icons;
pub mod keys;
mod limit;
mod link_pages;
pub mod log;
mod mail;
mod pages;
pub mod proto;
mod return_to;
mod server;
mod session;
mod session_api;

pub use server::{ANSWER_TIMEOUT, App, grpc, migrate, router};
use server::{answer, judged};
