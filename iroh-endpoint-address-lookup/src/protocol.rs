//! Version 1: one FIN-delimited request and response per bidirectional stream.
//!
//! Connections are persistent. Request 0 contains a 32-byte endpoint ID; request
//! 1 contains a full signed pkarr record. Response 0 means missing, 1 precedes a
//! record, 2 acknowledges publication, and 3 reports backend unavailability.
//! Larger future record formats require another ALPN version.
use std::{io, time::Duration};

use iroh_base::EndpointId;
use iroh_dns::pkarr::SignedPacket;
use n0_error::Result;

/// Protocol ALPN.
pub const ALPN: &[u8] = b"/iroh/address-lookup/1";
/// Maximum request size, including its tag.
pub const MAX_REQUEST_SIZE: usize = 1 + SignedPacket::MAX_BYTES;
/// Maximum response size, including its tag.
pub const MAX_RESPONSE_SIZE: usize = 1 + SignedPacket::MAX_BYTES;
/// Handshake and request deadline.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A request to a shared backend.
#[derive(Debug)]
pub enum Request {
    /// Resolve an endpoint's signed record.
    Resolve(EndpointId),
    /// Publish a signed record belonging to the authenticated connection peer.
    Publish(SignedPacket),
}
impl Request {
    /// Encodes this request, without a length prefix (FIN supplies framing).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Resolve(id) => tagged(0, id.as_bytes()),
            Self::Publish(packet) => tagged(1, packet.as_bytes()),
        }
    }
    /// Decodes and validates a bounded request, including publication signatures.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_REQUEST_SIZE {
            return invalid("oversized request");
        }
        match bytes {
            [0, id @ ..] if id.len() == 32 => Ok(Self::Resolve(EndpointId::try_from(id)?)),
            [1, packet @ ..] => Ok(Self::Publish(SignedPacket::from_bytes(packet)?)),
            _ => invalid("invalid request"),
        }
    }
}

/// A response. Backend errors are distinct from missing records and acknowledgements.
#[derive(Debug)]
pub enum Response {
    /// No record exists.
    Missing,
    /// A signed record. Clients must also check its identity against the request.
    Record(SignedPacket),
    /// The backend accepted the publication (an existing newer record may remain).
    Published,
    /// The backend failed or timed out; the request may be retried.
    Unavailable,
}
impl Response {
    /// Encodes this response.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Missing => vec![0],
            Self::Record(packet) => tagged(1, packet.as_bytes()),
            Self::Published => vec![2],
            Self::Unavailable => vec![3],
        }
    }
    /// Decodes a bounded response and verifies record signatures.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESPONSE_SIZE {
            return invalid("oversized response");
        }
        match bytes {
            [0] => Ok(Self::Missing),
            [1, packet @ ..] => Ok(Self::Record(SignedPacket::from_bytes(packet)?)),
            [2] => Ok(Self::Published),
            [3] => Ok(Self::Unavailable),
            _ => invalid("invalid response"),
        }
    }
}
fn tagged(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.push(tag);
    out.extend_from_slice(bytes);
    out
}
fn invalid<T>(message: &'static str) -> Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, message).into())
}
#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;

    use super::*;
    #[test]
    fn codec_roundtrip_and_invalid_frames() -> Result<()> {
        let key = SecretKey::generate();
        let packet =
            SignedPacket::from_txt_strings(&key, "_iroh", ["relay=https://relay.example"], 30)?;
        assert!(
            matches!(Request::decode(&Request::Resolve(key.public()).encode())?, Request::Resolve(id) if id == key.public())
        );
        assert!(
            matches!(Request::decode(&Request::Publish(packet.clone()).encode())?, Request::Publish(p) if p.as_bytes() == packet.as_bytes())
        );
        assert!(
            matches!(Response::decode(&Response::Record(packet.clone()).encode())?, Response::Record(p) if p.as_bytes() == packet.as_bytes())
        );
        for response in [
            Response::Missing,
            Response::Published,
            Response::Unavailable,
        ] {
            Response::decode(&response.encode())?;
        }
        for bad in [
            vec![],
            vec![9],
            vec![0, 0],
            vec![1],
            vec![0; MAX_REQUEST_SIZE + 1],
        ] {
            assert!(Request::decode(&bad).is_err());
            assert!(Response::decode(&bad).is_err());
        }
        let mut bad = Request::Publish(packet).encode();
        bad[40] ^= 1;
        assert!(Request::decode(&bad).is_err());
        assert!(Response::decode(&bad).is_err());
        Ok(())
    }
}
