//! Length-prefixed JSON frames with a fixed allocation limit.

use std::io;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum payload allocation admitted before JSON decoding.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Reads one length-prefixed JSON message.
///
/// # Errors
/// Rejects oversized frames, incomplete transport reads and invalid JSON.
pub async fn read_frame<R, T>(reader: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let length = reader.read_u32().await? as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length {length}"),
        ));
    }
    let mut data = vec![0_u8; length];
    reader.read_exact(&mut data).await?;
    // Serde errors may embed attacker-controlled enum values or unknown field names.
    serde_json::from_slice(&data)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPC message"))
}

/// Serializes and flushes one bounded length-prefixed JSON message.
///
/// # Errors
/// Rejects oversized or unserializable messages and transport write failures.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let data = serde_json::to_vec(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if data.is_empty() || data.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length {}", data.len()),
        ));
    }
    let length = u32::try_from(data.len())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    writer.write_u32(length).await?;
    writer.write_all(&data).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_oversized_length_before_allocating() {
        let bytes = (u32::try_from(MAX_FRAME_BYTES).unwrap() + 1).to_be_bytes();
        let mut data = bytes.as_slice();
        let result = read_frame::<_, serde_json::Value>(&mut data).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn malformed_messages_are_bounded_and_redacted() {
        for data in [
            0_u32.to_be_bytes().to_vec(),
            vec![0, 0, 0, 4, b'{'],
            vec![0, 0, 0, 2, 0xff, 0xff],
        ] {
            assert!(
                read_frame::<_, serde_json::Value>(&mut data.as_slice())
                    .await
                    .is_err()
            );
        }
        let value = serde_json::json!({"type":"S3CR3T","private":"arguments"});
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &value).await.unwrap();
        let error = read_frame::<_, crate::protocol::AppToBroker>(&mut bytes.as_slice())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid IPC message");
    }
}
