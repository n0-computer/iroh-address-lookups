//! Unary RPC wire format compatible with irpc (span propagation disabled).
//!
//! Each bidirectional stream carries one request and one response, each encoded
//! as a Postcard `u64` length followed by a Postcard value. Both senders finish
//! their stream after the frame. Connections are persistent.
//!
//! The service enum is [`Request`]; both methods return [`Response`] over an
//! irpc oneshot channel. Variant order is part of the protocol. Endpoint IDs
//! encode as 32 bytes; signed packets encode as length-prefixed byte strings.
//! Larger future record formats require another ALPN version.
//!
//! A future post-quantum version should consider explicit, bounded padding in
//! lookup requests: larger public keys and signatures may make responses exceed
//! QUIC's pre-validation send budget of three times the bytes received. Padding
//! can span packets and should account for handshake and transport overhead as
//! well as the response. The server must read and discard it within defined
//! bounds. Version 1 has no application-level padding field.
use std::{io, time::Duration};

use iroh_base::EndpointId;
use iroh_dns::pkarr::SignedPacket;
use n0_error::{Result, StdResultExt};
use serde::{Deserialize, Serialize};

/// Protocol ALPN.
pub const ALPN: &[u8] = b"/iroh/address-lookup/1";
/// Maximum request frame: length prefix, variant, packet length and packet.
pub const MAX_REQUEST_SIZE: usize = 2 + 1 + 2 + SignedPacket::MAX_BYTES;
/// Maximum response frame, including both length prefixes and its variant.
pub const MAX_RESPONSE_SIZE: usize = MAX_REQUEST_SIZE;
const _: () = assert!(MAX_REQUEST_SIZE < 16_384);
/// Handshake and request deadline.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A publication request, serializable independently for irpc's channel traits.
#[derive(Debug, Serialize, Deserialize)]
pub struct Publish(#[serde(with = "signed_packet")] pub SignedPacket);
impl From<SignedPacket> for Publish {
    fn from(packet: SignedPacket) -> Self {
        Self(packet)
    }
}

// rpc_requests reads variant attributes before nested cfg_attr expands. Keep
// one schema, passing real rpc attributes only in the irpc-enabled build.
macro_rules! define_request {
    ($(#[$channel:meta])*) => {
        /// A request to a shared backend.
        #[cfg_attr(feature = "irpc", irpc::rpc_requests(message = RequestMessage))]
        #[derive(Debug, Serialize, Deserialize)]
        pub enum Request {
            /// Resolve an endpoint's signed record.
            $(#[$channel])*
            Resolve(EndpointId),
            /// Publish a signed record. Any peer may forward a valid signed record.
            $(#[$channel])*
            Publish(Publish),
        }
    };
}
#[cfg(feature = "irpc")]
define_request!(#[rpc(tx = irpc::channel::oneshot::Sender<Response>)]);
#[cfg(not(feature = "irpc"))]
define_request!();

impl Request {
    /// Encodes an irpc-compatible length-prefixed Postcard request.
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(self)
    }
    /// Decodes one bounded frame and verifies publication signatures.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_frame(bytes, MAX_REQUEST_SIZE)
    }
}

/// A response. Backend errors are distinct from missing records and acknowledgements.
#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    /// No record exists.
    Missing,
    /// A signed record. Clients must also check its identity against the request.
    Record(#[serde(with = "signed_packet")] SignedPacket),
    /// The backend accepted the publication (an existing newer record may remain).
    Published,
    /// The service is overloaded or the backend failed; retry with backoff.
    Unavailable,
}
impl Response {
    /// Encodes an irpc-compatible length-prefixed Postcard response.
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(self)
    }
    /// Decodes one bounded frame and verifies record signatures.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_frame(bytes, MAX_RESPONSE_SIZE)
    }
}
fn encode_frame(value: &impl Serialize) -> Vec<u8> {
    // These wire types contain only enums, IDs and bounded byte strings.
    let body = postcard::to_allocvec(value).expect("wire value is serializable");
    let mut frame = postcard::to_allocvec(&(body.len() as u64)).expect("length is serializable");
    frame.extend_from_slice(&body);
    frame
}
fn decode_frame<'a, T: Deserialize<'a>>(bytes: &'a [u8], max: usize) -> Result<T> {
    if bytes.len() > max {
        return invalid("oversized frame");
    }
    let (len, body) = postcard::take_from_bytes::<u64>(bytes).anyerr()?;
    if len != body.len() as u64 {
        return invalid("frame length mismatch");
    }
    let (value, trailing) = postcard::take_from_bytes(body).anyerr()?;
    if !trailing.is_empty() {
        return invalid("trailing frame data");
    }
    Ok(value)
}
mod signed_packet {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        packet: &SignedPacket,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(packet.as_bytes())
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<SignedPacket, D::Error> {
        // Borrow within the already bounded frame instead of allocating from an
        // untrusted inner length. SignedPacket validates size and signature.
        let bytes = <&[u8]>::deserialize(deserializer)?;
        SignedPacket::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}
fn invalid<T>(message: &'static str) -> Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, message).into())
}
#[cfg(test)]
mod tests;
