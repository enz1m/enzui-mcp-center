//! Bounds MCP stdin before the SDK's newline accumulator allocates indefinitely.

use rmcp::{
    RoleServer,
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::{Transport, async_rw::AsyncRwTransport},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncWrite;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Semaphore, watch};

/// Maximum stdin JSON message size before the newline accumulator is refused.
pub const MAX_MCP_MESSAGE_BYTES: usize = crate::framing::MAX_FRAME_BYTES;
const MAX_PENDING_WRITES: usize = 64;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Close a non-reading or flooding client instead of accumulating SDK send tasks.
pub struct BoundedTransport<R: AsyncRead + Unpin, W: AsyncWrite> {
    inner: AsyncRwTransport<RoleServer, BoundedLines<R>, DeadlineWriter<W>>,
    writes: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    stopped: watch::Receiver<bool>,
}

impl<R, W> BoundedTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    /// Wraps MCP I/O with bounded messages, queued writes and write deadlines.
    pub fn new(reader: R, writer: W) -> Self {
        let (stop, stopped) = watch::channel(false);
        Self {
            inner: AsyncRwTransport::new_server(
                BoundedLines::new(reader),
                DeadlineWriter::new(writer),
            ),
            writes: Arc::new(Semaphore::new(MAX_PENDING_WRITES)),
            stop,
            stopped,
        }
    }

    /// Observe EOF or transport failure before the SDK finishes draining handlers.
    /// The adapter must cancel live broker calls as soon as its harness is gone.
    pub fn stopped(&self) -> watch::Receiver<bool> {
        self.stopped.clone()
    }
}

impl<R, W> Transport<RoleServer> for BoundedTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    type Error = io::Error;

    fn send(
        &mut self,
        message: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = io::Result<()>> + Send + 'static {
        let permit = Arc::clone(&self.writes).try_acquire_owned();
        if permit.is_err() {
            self.stop.send_replace(true);
        }
        let stop = self.stop.clone();
        let send = self.inner.send(message);
        async move {
            let _permit = permit.map_err(|_| {
                io::Error::new(io::ErrorKind::WouldBlock, "MCP output queue is full")
            })?;
            let result = tokio::time::timeout(WRITE_TIMEOUT, send)
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "MCP output timed out",
                    ))
                });
            if result.is_err() {
                stop.send_replace(true);
            }
            result
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        if *self.stopped.borrow() {
            return None;
        }
        let message = tokio::select! { biased; _ = self.stopped.changed() => None, message = self.inner.receive() => message };
        if message.is_none() {
            self.stop.send_replace(true);
        }
        message
    }

    async fn close(&mut self) -> io::Result<()> {
        self.stop.send_replace(true);
        tokio::time::timeout(WRITE_TIMEOUT, self.inner.close())
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MCP close timed out",
                ))
            })
    }
}

// AsyncRwTransport also writes Invalid Request responses directly from receive().
// Bound the underlying writer, not just Transport::send, so those responses
// cannot bypass the deadline. One budget spans all partial writes through flush;
// a slowly draining peer cannot restart it, and idle time between frames is free.
struct DeadlineWriter<W> {
    inner: Pin<Box<W>>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    failed: bool,
}

impl<W> DeadlineWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner: Box::pin(inner),
            deadline: None,
            failed: false,
        }
    }

    fn check_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "MCP output is closed",
            ));
        }
        let deadline = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_TIMEOUT)));
        if deadline.as_mut().poll(cx).is_ready() {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "MCP output timed out",
            ));
        }
        Ok(())
    }

    fn completed<T>(&mut self, result: Poll<io::Result<T>>, flushed: bool) -> Poll<io::Result<T>> {
        match &result {
            Poll::Ready(Ok(_)) if flushed => self.deadline = None,
            Poll::Ready(Err(_)) => self.failed = true,
            _ => {}
        }
        result
    }
}

impl<W: AsyncWrite> AsyncWrite for DeadlineWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_deadline(cx)?;
        let result = this.inner.as_mut().poll_write(cx, bytes);
        this.completed(result, false)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_deadline(cx)?;
        let result = this.inner.as_mut().poll_flush(cx);
        this.completed(result, true)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_deadline(cx)?;
        let result = this.inner.as_mut().poll_shutdown(cx);
        this.completed(result, true)
    }
}

/// Rejects overlong newline-delimited input before unbounded buffering.
pub struct BoundedLines<R> {
    inner: R,
    line_bytes: usize,
    failed: bool,
}

impl<R> BoundedLines<R> {
    /// Starts a bounded newline reader without allocating a message buffer.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            line_bytes: 0,
            failed: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for BoundedLines<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut bytes = [0; 8192];
        let limit = output.remaining().min(bytes.len());
        let mut buffer = ReadBuf::new(&mut bytes[..limit]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut buffer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                for byte in buffer.filled() {
                    if *byte == b'\n' {
                        this.line_bytes = 0;
                    } else {
                        this.line_bytes += 1;
                    }
                    if this.line_bytes > MAX_MCP_MESSAGE_BYTES {
                        this.failed = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "MCP message exceeds size limit",
                        )));
                    }
                }
                output.put_slice(buffer.filled());
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn caps_each_line_not_the_whole_session() {
        let line = vec![b'x'; MAX_MCP_MESSAGE_BYTES];
        let input = [line.as_slice(), b"\n", line.as_slice(), b"\n"].concat();
        let mut output = Vec::new();
        BoundedLines::new(input.as_slice())
            .read_to_end(&mut output)
            .await
            .unwrap();
        assert_eq!(output, input);
        let hostile = vec![b'x'; MAX_MCP_MESSAGE_BYTES + 1];
        let mut reader = BoundedLines::new(hostile.as_slice());
        output.clear();
        assert_eq!(
            reader.read_to_end(&mut output).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(output.len() <= MAX_MCP_MESSAGE_BYTES);
        assert_eq!(reader.read_to_end(&mut output).await.unwrap(), 0);
    }

    fn response() -> TxJsonRpcMessage<RoleServer> {
        serde_json::from_value(serde_json::json!({"jsonrpc":"2.0","id":1,"result":{}})).unwrap()
    }

    #[tokio::test]
    async fn eof_notifies_adapter_after_a_valid_message() {
        let input = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let mut transport = BoundedTransport::new(input.as_slice(), tokio::io::sink());
        let mut stopped = transport.stopped();
        assert!(transport.receive().await.is_some());
        assert!(!*stopped.borrow());
        assert!(transport.receive().await.is_none());
        tokio::time::timeout(
            Duration::from_millis(100),
            stopped.wait_for(|closed| *closed),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    async fn bounded_send_queue_closes_receive_and_releases_pending_messages() {
        let (stream, _peer) = tokio::io::duplex(128);
        let (reader, writer) = tokio::io::split(stream);
        let mut transport = BoundedTransport::new(reader, writer);
        transport.send(response()).await.unwrap();
        let mut pending = Vec::new();
        for _ in 0..MAX_PENDING_WRITES {
            pending.push(transport.send(response()));
        }
        assert_eq!(
            transport.send(response()).await.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(transport.receive().await.is_none());
        drop(pending);
        transport.close().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_message_responses_use_the_output_deadline() {
        let invalid = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":42}\n";
        let valid = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
        let input = [invalid.as_slice(), valid.as_slice()].concat();
        let (writer, mut peer) = tokio::io::duplex(512);
        let mut control = BoundedTransport::new(std::io::Cursor::new(input), writer);
        assert!(control.receive().await.is_some());
        let mut bytes = [0; 512];
        let count = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        let response: serde_json::Value = serde_json::from_slice(&bytes[..count]).unwrap();
        assert_eq!(response["error"]["code"], -32600);

        // SDK data-error replies are written inside receive(), not via send().
        // An unconsumed one-byte pipe forces that exact path to apply its bound.
        let (writer, _nonreading_peer) = tokio::io::duplex(1);
        let mut transport = BoundedTransport::new(invalid.as_slice(), writer);
        assert!(
            tokio::time::timeout(WRITE_TIMEOUT + Duration::from_secs(1), transport.receive())
                .await
                .expect("SDK validation response bypassed the output deadline")
                .is_none()
        );
    }

    #[tokio::test]
    async fn nonreading_output_has_a_deadline() {
        let (stream, _peer) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(stream);
        let mut transport = BoundedTransport::new(reader, writer);
        let error = tokio::time::timeout(
            WRITE_TIMEOUT + Duration::from_secs(1),
            transport.send(response()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(transport.receive().await.is_none());
    }
}
