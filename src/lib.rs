//! Identity service of MRT3D Sim: accounts, sign-in, sessions and signed access tokens.
//! Concept/demo — not an official MRT Jakarta product. All operational data is simulated.

pub mod accounts;
mod assets;
mod audit;
pub mod config;
mod cookies;
mod hash;
mod i18n;
mod icons;
pub mod keys;
mod limit;
pub mod log;
mod pages;
mod return_to;
mod server;
mod session;
mod session_api;

pub use server::{ANSWER_TIMEOUT, migrate, router};
use server::{App, answer};
