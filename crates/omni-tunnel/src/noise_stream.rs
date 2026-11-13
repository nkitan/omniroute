use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use bytes::{Buf, BytesMut};
use omni_core::{AsyncStream, TransportError};
use snow::{Builder, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

#[derive(Debug, Clone)]
pub struct NoiseKeyset {
    pub local_private: [u8; 32],
    pub local_public: [u8; 32],
    pub remote_public: [u8; 32],
    pub psk: [u8; 32],
}

pub fn generate_noise_keypair() -> Result<([u8; 32], [u8; 32]), TransportError> {
    let builder = Builder::new(
        NOISE_PATTERN
            .parse()
            .map_err(|e: snow::Error| TransportError::HandshakeFailed(e.to_string()))?,
    );
    let kp = builder
        .generate_keypair()
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;
    let mut priv_key = [0u8; 32];
    let mut pub_key = [0u8; 32];
    priv_key.copy_from_slice(&kp.private);
    pub_key.copy_from_slice(&kp.public);
    Ok((priv_key, pub_key))
}

pub async fn client_noise_handshake<S: AsyncStream>(
    mut stream: S,
    keys: &NoiseKeyset,
    auth_payload: &[u8],
) -> Result<NoiseFramedStream<S>, TransportError> {
    let params = NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| TransportError::HandshakeFailed(e.to_string()))?;
    let mut handshake = Builder::new(params)
        .local_private_key(&keys.local_private)
        .remote_public_key(&keys.remote_public)
        .psk(2, &keys.psk)
        .build_initiator()
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    let mut msg_buf = vec![0u8; 4096];
    let len = handshake
        .write_message(auth_payload, &mut msg_buf)
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    stream.write_u16(len as u16).await?;
    stream.write_all(&msg_buf[..len]).await?;
    stream.flush().await?;

    let resp_len = stream.read_u16().await? as usize;
    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf).await?;

    let mut payload_out = vec![0u8; 4096];
    handshake
        .read_message(&resp_buf, &mut payload_out)
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    let transport = handshake
        .into_transport_mode()
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    Ok(NoiseFramedStream::new(stream, transport))
}

pub async fn server_noise_handshake<S: AsyncStream>(
    mut stream: S,
    server_private_key: &[u8; 32],
    psk: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32], NoiseFramedStream<S>), TransportError> {
    let params = NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| TransportError::HandshakeFailed(e.to_string()))?;
    let mut handshake = Builder::new(params)
        .local_private_key(server_private_key)
        .psk(2, psk)
        .build_responder()
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    let init_len = stream.read_u16().await? as usize;
    let mut init_buf = vec![0u8; init_len];
    stream.read_exact(&mut init_buf).await?;

    let mut payload_buf = vec![0u8; 4096];
    let payload_len = handshake
        .read_message(&init_buf, &mut payload_buf)
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;
    payload_buf.truncate(payload_len);

    let mut remote_pub = [0u8; 32];
    if let Some(rs) = handshake.get_remote_static() {
        remote_pub.copy_from_slice(&rs[..32]);
    }

    let mut resp_buf = vec![0u8; 4096];
    let resp_len = handshake
        .write_message(b"OK", &mut resp_buf)
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    stream.write_u16(resp_len as u16).await?;
    stream.write_all(&resp_buf[..resp_len]).await?;
    stream.flush().await?;

    let transport = handshake
        .into_transport_mode()
        .map_err(|e| TransportError::HandshakeFailed(e.to_string()))?;

    Ok((
        payload_buf,
        remote_pub,
        NoiseFramedStream::new(stream, transport),
    ))
}

pub struct NoiseFramedStream<S> {
    inner: S,
    transport: Mutex<TransportState>,
    read_raw: BytesMut,
    read_decrypted: BytesMut,
    write_encrypted: BytesMut,
}

impl<S: AsyncStream> NoiseFramedStream<S> {
    pub fn new(inner: S, transport: TransportState) -> Self {
        Self {
            inner,
            transport: Mutex::new(transport),
            read_raw: BytesMut::with_capacity(65536),
            read_decrypted: BytesMut::with_capacity(65536),
            write_encrypted: BytesMut::with_capacity(65536),
        }
    }
}

impl<S: AsyncStream> AsyncRead for NoiseFramedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        loop {
            if !this.read_decrypted.is_empty() {
                let to_copy = this.read_decrypted.len().min(buf.remaining());
                buf.put_slice(&this.read_decrypted.split_to(to_copy));
                return Poll::Ready(Ok(()));
            }

            if this.read_raw.len() >= 2 {
                let frame_len = u16::from_be_bytes([this.read_raw[0], this.read_raw[1]]) as usize;
                if this.read_raw.len() >= 2 + frame_len {
                    this.read_raw.advance(2);
                    let ciphertext = this.read_raw.split_to(frame_len);
                    let mut plain = vec![0u8; frame_len];
                    let plain_len = this
                        .transport
                        .lock()
                        .unwrap()
                        .read_message(&ciphertext, &mut plain)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    this.read_decrypted.extend_from_slice(&plain[..plain_len]);
                    continue;
                }
            }

            let mut tmp = [0u8; 8192];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncStream> AsyncWrite for NoiseFramedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;

        while !this.write_encrypted.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_encrypted) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on inner stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_encrypted.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(32768);
        let mut cipher = vec![0u8; chunk_len + 64];
        let enc_len = this
            .transport
            .lock()
            .unwrap()
            .write_message(&buf[..chunk_len], &mut cipher)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        this.write_encrypted
            .extend_from_slice(&(enc_len as u16).to_be_bytes());
        this.write_encrypted.extend_from_slice(&cipher[..enc_len]);

        while !this.write_encrypted.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_encrypted) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    this.write_encrypted.advance(n);
                }
                Poll::Ready(Ok(_)) | Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_encrypted.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_encrypted) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_encrypted.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
