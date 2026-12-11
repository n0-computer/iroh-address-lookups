use iroh_base::SecretKey;

use super::*;
#[test]
fn fixed_wire_encoding_and_frame_bounds() -> Result<()> {
    let key = SecretKey::generate().public();
    let mut expected = vec![33, 0];
    expected.extend_from_slice(key.as_bytes());
    assert_eq!(Request::Resolve(key).encode(), expected);
    assert_eq!(Response::Missing.encode(), [1, 0]);
    assert_eq!(Response::Published.encode(), [1, 2]);
    assert_eq!(Response::Unavailable.encode(), [1, 3]);
    for bad in [vec![2, 0], vec![1, 0, 0], vec![2, 0, 0], vec![255; 10]] {
        assert!(Response::decode(&bad).is_err());
    }
    // A forged inner byte-string length must fail within the bounded frame.
    assert!(Response::decode(&[3, 1, 255, 127]).is_err());
    Ok(())
}

#[test]
fn codec_roundtrip_and_invalid_frames() -> Result<()> {
    let key = SecretKey::generate();
    let packet =
        SignedPacket::from_txt_strings(&key, "_iroh", ["relay=https://relay.example"], 30)?;
    assert!(
        matches!(Request::decode(&Request::Resolve(key.public()).encode())?, Request::Resolve(id) if id == key.public())
    );
    assert!(
        matches!(Request::decode(&Request::Publish(packet.clone().into()).encode())?, Request::Publish(p) if p.0.as_bytes() == packet.as_bytes())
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
    let mut bad = Request::Publish(packet.into()).encode();
    bad[40] ^= 1;
    assert!(Request::decode(&bad).is_err());
    assert!(Response::decode(&bad).is_err());
    Ok(())
}
