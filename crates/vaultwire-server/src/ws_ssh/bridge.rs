// SPDX-License-Identifier: MPL-2.0

//! `AsyncRead` / `AsyncWrite` adapter piping WebSocket binary frames into `russh`.

use std::collections::VecDeque;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::ws::Message as AxumMessage;
use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Normalized WebSocket frame representation for [`WsStreamAdapter`].
pub enum WsFrameKind {
    /// Binary payload bytes to forward to the SSH stream.
    Binary(Vec<u8>),
    /// Control frame (Ping/Pong/Text) that should be skipped without closing.
    Ignore,
    /// WebSocket close frame.
    Close,
}

/// Abstraction over WebSocket message types (e.g. `axum::extract::ws::Message`).
pub trait WsFrame: Sized + Unpin {
    /// Wraps raw bytes as a binary WebSocket message.
    fn binary(data: Vec<u8>) -> Self;
    /// Classifies an incoming WebSocket message.
    fn into_kind(self) -> WsFrameKind;
}

impl WsFrame for AxumMessage {
    fn binary(data: Vec<u8>) -> Self {
        AxumMessage::Binary(data.into())
    }

    fn into_kind(self) -> WsFrameKind {
        match self {
            AxumMessage::Binary(bytes) => WsFrameKind::Binary(bytes.to_vec()),
            AxumMessage::Close(_) => WsFrameKind::Close,
            AxumMessage::Ping(_) | AxumMessage::Pong(_) | AxumMessage::Text(_) => {
                WsFrameKind::Ignore
            }
        }
    }
}

/// Adapts a WebSocket `Stream + Sink` into `tokio::io::AsyncRead + AsyncWrite`.
pub struct WsStreamAdapter<S, M> {
    inner: S,
    read_buf: VecDeque<u8>,
    eof: bool,
    pending_flush: bool,
    _marker: PhantomData<fn(M) -> M>,
}

impl<S, M> WsStreamAdapter<S, M> {
    /// Wraps a WebSocket stream/sink in a [`WsStreamAdapter`].
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: VecDeque::new(),
            eof: false,
            pending_flush: false,
            _marker: PhantomData,
        }
    }
}

impl<S, M, E> AsyncRead for WsStreamAdapter<S, M>
where
    S: Stream<Item = Result<M, E>> + Unpin,
    M: WsFrame,
    E: std::error::Error + Send + Sync + 'static,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_buf.is_empty() {
                let to_copy = self.read_buf.len().min(buf.remaining());
                for byte in self.read_buf.drain(..to_copy) {
                    buf.put_slice(&[byte]);
                }
                return Poll::Ready(Ok(()));
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                Poll::Ready(Some(Ok(msg))) => match msg.into_kind() {
                    WsFrameKind::Binary(data) => {
                        if !data.is_empty() {
                            self.read_buf.extend(data);
                        }
                    }
                    WsFrameKind::Close => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    WsFrameKind::Ignore => {}
                },
            }
        }
    }
}

impl<S, M, E> AsyncWrite for WsStreamAdapter<S, M>
where
    S: Sink<M, Error = E> + Unpin,
    M: WsFrame,
    E: std::error::Error + Send + Sync + 'static,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.pending_flush {
            match Pin::new(&mut self.inner).poll_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Ok(())) => {}
            }

            if let Err(err) = Pin::new(&mut self.inner).start_send(M::binary(buf.to_vec())) {
                return Poll::Ready(Err(io::Error::other(err)));
            }
            self.pending_flush = true;
        }

        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                self.pending_flush = false;
                Poll::Ready(Err(io::Error::other(err)))
            }
            Poll::Ready(Ok(())) => {
                self.pending_flush = false;
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
