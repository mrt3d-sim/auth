//! The messages, servers and clients that `build.rs` makes from the copy of the contract in `proto/`.
#![allow(clippy::all, clippy::pedantic)]

tonic::include_proto!("mrt3d.auth.v1");
