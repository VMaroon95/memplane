/// MCP stdio transport — LSP-style framing:
///   "Content-Length: N\r\n\r\n" followed by N bytes of UTF-8 JSON.
///
/// Works as a zero-copy pass-through: messages are kept as raw
/// `serde_json::Value` so the proxy never needs to understand the schema.
use anyhow::Result;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Read one framed JSON-RPC message.  Returns `None` on clean EOF.
pub async fn read_message<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<Value>> {
    let mut content_length: Option<usize> = None;

    // Parse headers until blank line
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None); // clean EOF — host or server closed the pipe
        }
        let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            break;
        }
        if let Some(val) = trimmed.strip_prefix("Content-Length: ") {
            content_length = Some(val.trim().parse()?);
        }
    }

    let len = content_length
        .ok_or_else(|| anyhow::anyhow!("No Content-Length header in MCP message"))?;

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;

    Ok(Some(serde_json::from_slice(&buf)?))
}

/// Write one framed JSON-RPC message.
pub async fn write_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}
