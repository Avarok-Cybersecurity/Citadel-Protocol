//! A direct path over WebRTC: between two browsers, or a browser and a native node.
//!
//! The two ends agree what to open a path on ([`transports`]), exchange descriptions through the
//! server ([`signalling`]), and open the data channels an [`end`] gives them. Those are a candidate
//! until a probe sealed under the peers' own session has crossed it both ways, naming the
//! certificates each end sees ([`proof`]); then it carries the connection ([`prover`]).
//! [`attempt`] runs all of it. What differs between a browser and a native node is only its
//! [`end::WebRtcEnd`].

pub(crate) mod attempt;
mod candidate;
pub(crate) mod end;
pub(crate) mod proof;
mod prover;
mod signalling;
pub mod transports;
