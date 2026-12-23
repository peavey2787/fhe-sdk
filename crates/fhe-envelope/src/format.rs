use crate::{EnvelopeError, Header, KeyId, Kind, Scheme};

/// Envelope magic bytes.
pub const MAGIC: [u8; 4] = *b"FHEv";
/// Envelope format version written by this build and the only one it reads.
pub const FORMAT_VERSION: u16 = 1;
/// Fixed header length in bytes.
pub const HEADER_LEN: usize = 36;

/// A decoded envelope borrowing its payload from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Validated header.
    pub header: Header,
    /// Opaque payload, exactly as long as declared.
    pub payload: &'a [u8],
}

/// Serializes a header and payload into a new buffer.
#[must_use]
pub fn encode(header: &Header, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&[header.scheme.id(), header.kind.id(), header.value_type, 0]);
    out.extend_from_slice(&header.profile.to_le_bytes());
    out.extend_from_slice(header.key_id.as_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses and validates an envelope. `max_payload` bounds the declared payload length
/// before any payload processing, so a hostile length cannot drive allocation.
///
/// # Errors
/// Any [`EnvelopeError`]; trailing bytes and truncation are both rejected.
pub fn decode(bytes: &[u8], max_payload: u64) -> Result<Envelope<'_>, EnvelopeError> {
    let (head, payload) = split_header(bytes)?;
    if head[..4] != MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    let version = u16::from_le_bytes([head[4], head[5]]);
    if version != FORMAT_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version));
    }
    let header = parse_fields(head)?;
    check_length(head, payload, max_payload)?;
    Ok(Envelope { header, payload })
}

fn split_header(bytes: &[u8]) -> Result<(&[u8; HEADER_LEN], &[u8]), EnvelopeError> {
    bytes
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(EnvelopeError::Truncated {
            len: bytes.len(),
            needed: HEADER_LEN,
        })
}

fn parse_fields(head: &[u8; HEADER_LEN]) -> Result<Header, EnvelopeError> {
    let scheme = Scheme::try_from(head[6])?;
    let kind = Kind::try_from(head[7])?;
    if head[9] != 0 {
        return Err(EnvelopeError::ReservedNonZero(head[9]));
    }
    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&head[12..28]);
    Ok(Header {
        scheme,
        kind,
        value_type: head[8],
        profile: u16::from_le_bytes([head[10], head[11]]),
        key_id: KeyId::from_bytes(key_id),
    })
}

fn check_length(head: &[u8; HEADER_LEN], payload: &[u8], limit: u64) -> Result<(), EnvelopeError> {
    let mut len = [0u8; 8];
    len.copy_from_slice(&head[28..36]);
    let declared = u64::from_le_bytes(len);
    if declared > limit {
        return Err(EnvelopeError::PayloadTooLarge { declared, limit });
    }
    let actual = payload.len() as u64;
    if declared != actual {
        return Err(EnvelopeError::LengthMismatch { declared, actual });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
