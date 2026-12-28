use crate::lfs::LfsByteStream;
use actix_web::web::{Bytes, Payload};
use async_compression::tokio::bufread::GzipDecoder;
use futures_util::{Stream, StreamExt};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::StreamReader;

/// Streaming body failure categories mapped to HTTP status codes by handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    /// Raw or decoded payload exceeded the configured limit.
    TooLarge,
    /// No payload chunk arrived within the idle timeout.
    Timeout,
    /// Client payload or gzip stream was malformed.
    Invalid,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("request body too large"),
            Self::Timeout => f.write_str("request body timed out"),
            Self::Invalid => f.write_str("invalid request body"),
        }
    }
}

impl std::error::Error for InputError {}

impl InputError {
    /// Wrap this category in an `io::Error` for stream adapters.
    pub fn to_io_error(self) -> io::Error {
        io::Error::other(self)
    }

    /// Recover a body error from an `io::Error` or its source chain.
    pub fn from_io_error(error: &io::Error) -> Option<Self> {
        let mut current: Option<&(dyn std::error::Error + 'static)> = error
            .get_ref()
            .map(|inner| inner as &(dyn std::error::Error + 'static));
        if current.is_none() {
            current = Some(error);
        }
        while let Some(err) = current {
            if let Some(found) = err.downcast_ref::<Self>() {
                return Some(*found);
            }
            current = err.source();
        }
        None
    }
}

/// Limits applied to a request body stream.
#[derive(Clone, Copy, Debug)]
pub struct BodyLimits {
    /// Maximum bytes for both the raw payload and decompressed bytes.
    pub max_bytes: u64,
    /// Maximum wait for each payload chunk.
    pub idle_timeout: Duration,
}

/// Incremental request body reader supporting identity and gzip encoding.
pub struct RequestBody {
    reader: Pin<Box<dyn AsyncRead>>,
    limits: BodyLimits,
    decoded_bytes: u64,
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBody")
            .field("limits", &self.limits)
            .field("decoded_bytes", &self.decoded_bytes)
            .field("reader", &"<stream>")
            .finish()
    }
}

impl RequestBody {
    /// Wrap a payload with raw and decoded size limits, idle timeout, and optional gzip decoding.
    pub fn open(payload: Payload, gzip: bool, limits: BodyLimits) -> Self {
        let limited: Pin<Box<dyn Stream<Item = Result<Bytes, io::Error>>>> =
            Box::pin(futures_util::stream::unfold(
                (payload, 0_u64),
                move |(mut payload, mut raw_bytes)| async move {
                    match tokio::time::timeout(limits.idle_timeout, payload.next()).await {
                        Ok(Some(Ok(chunk))) => {
                            raw_bytes = raw_bytes.saturating_add(chunk.len() as u64);
                            if raw_bytes > limits.max_bytes {
                                return Some((
                                    Err(InputError::TooLarge.to_io_error()),
                                    (payload, raw_bytes),
                                ));
                            }
                            Some((Ok(chunk), (payload, raw_bytes)))
                        }
                        Ok(Some(Err(_))) => {
                            Some((Err(InputError::Invalid.to_io_error()), (payload, raw_bytes)))
                        }
                        Ok(None) => None,
                        Err(_) => {
                            Some((Err(InputError::Timeout.to_io_error()), (payload, raw_bytes)))
                        }
                    }
                },
            ));
        let reader = StreamReader::new(limited);
        let boxed: Pin<Box<dyn AsyncRead>> = if gzip {
            let buffered = tokio::io::BufReader::new(reader);
            let mut decoder = GzipDecoder::new(buffered);
            decoder.multiple_members(true);
            Box::pin(decoder)
        } else {
            Box::pin(reader)
        };
        Self {
            reader: boxed,
            limits,
            decoded_bytes: 0,
        }
    }

    /// Read the next decoded chunk, or `None` at clean EOF.
    pub async fn next_chunk(&mut self) -> Option<Result<Bytes, InputError>> {
        let mut buffer = vec![0_u8; 16 * 1024];
        match self.reader.read(&mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                let next = self.decoded_bytes.saturating_add(read as u64);
                if next > self.limits.max_bytes {
                    self.decoded_bytes = next;
                    return Some(Err(InputError::TooLarge));
                }
                self.decoded_bytes = next;
                Some(Ok(Bytes::copy_from_slice(&buffer[..read])))
            }
            Err(error) => Some(Err(
                InputError::from_io_error(&error).unwrap_or(InputError::Invalid)
            )),
        }
    }

    /// Read the complete body into memory, applying the same configured limits.
    pub async fn read_all(mut self) -> Result<Bytes, InputError> {
        let mut output = Vec::new();
        while let Some(chunk) = self.next_chunk().await {
            let chunk = chunk?;
            output.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(output))
    }

    /// Convert this body into a Send LFS byte stream, preserving error categories in `io::Error`.
    pub fn into_byte_stream(self) -> LfsByteStream {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(16);
        actix_web::rt::spawn(async move {
            let mut body = self;
            while let Some(chunk) = body.next_chunk().await {
                match chunk {
                    Ok(chunk) => {
                        if sender.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error.to_io_error())).await;
                        break;
                    }
                }
            }
        });
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        Box::pin(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::error::PayloadError;
    use actix_web::FromRequest;
    use async_compression::tokio::bufread::GzipEncoder;
    use tokio::io::AsyncReadExt;

    async fn payload_with(
        stream: impl Stream<Item = Result<Bytes, PayloadError>> + 'static,
    ) -> Payload {
        let boxed: Pin<Box<dyn Stream<Item = Result<Bytes, PayloadError>>>> = Box::pin(stream);
        let mut dev_payload = actix_web::dev::Payload::from(boxed);
        let request = actix_web::test::TestRequest::default().to_http_request();
        Payload::from_request(&request, &mut dev_payload)
            .await
            .expect("extract payload")
    }

    async fn payload_from_chunks(chunks: Vec<Result<Bytes, PayloadError>>) -> Payload {
        payload_with(futures_util::stream::iter(chunks)).await
    }

    fn limits(max_bytes: u64, idle_timeout: Duration) -> BodyLimits {
        BodyLimits {
            max_bytes,
            idle_timeout,
        }
    }

    async fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzipEncoder::new(tokio::io::BufReader::new(data));
        let mut out = Vec::new();
        encoder.read_to_end(&mut out).await.unwrap();
        out
    }

    #[actix_web::test]
    async fn rejects_body_over_raw_and_decoded_limits() {
        let payload = payload_from_chunks(vec![
            Ok(Bytes::from_static(b"abc")),
            Ok(Bytes::from_static(b"def")),
        ])
        .await;
        let body = RequestBody::open(payload, false, limits(4, Duration::from_secs(5)));
        assert!(matches!(body.read_all().await, Err(InputError::TooLarge)));

        let compressed = gzip_bytes(&vec![b'x'; 1024]).await;
        assert!(compressed.len() < 1024);
        let payload = payload_from_chunks(vec![Ok(Bytes::from(compressed.clone()))]).await;
        let body = RequestBody::open(payload, true, limits(128, Duration::from_secs(5)));
        assert!(matches!(body.read_all().await, Err(InputError::TooLarge)));

        let payload = payload_from_chunks(vec![Ok(Bytes::from(compressed))]).await;
        let body = RequestBody::open(payload, true, limits(10, Duration::from_secs(5)));
        assert!(matches!(body.read_all().await, Err(InputError::TooLarge)));
    }

    #[actix_web::test]
    async fn decodes_gzip_single_and_multiple_members() {
        let mut compressed = gzip_bytes(b"hello").await;
        compressed.extend_from_slice(&gzip_bytes(b" world").await);
        let payload = payload_from_chunks(vec![Ok(Bytes::from(compressed))]).await;
        let body = RequestBody::open(payload, true, limits(1024, Duration::from_secs(5)));
        let decoded = body.read_all().await.unwrap();
        assert_eq!(&decoded[..], b"hello world");
    }

    #[actix_web::test]
    async fn maps_invalid_gzip_and_idle_timeout() {
        let payload = payload_from_chunks(vec![Ok(Bytes::from_static(b"not gzip"))]).await;
        let body = RequestBody::open(payload, true, limits(1024, Duration::from_secs(5)));
        assert!(matches!(body.read_all().await, Err(InputError::Invalid)));

        let stream = futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            Some((Ok::<Bytes, PayloadError>(Bytes::from_static(b"late")), ()))
        });
        let payload = payload_with(stream).await;
        let body = RequestBody::open(payload, false, limits(1024, Duration::from_millis(30)));
        assert!(matches!(body.read_all().await, Err(InputError::Timeout)));
    }

    #[actix_web::test]
    async fn payload_error_maps_to_invalid() {
        let payload = payload_from_chunks(vec![Err(PayloadError::Overflow)]).await;
        let body = RequestBody::open(payload, false, limits(1024, Duration::from_secs(5)));
        assert!(matches!(body.read_all().await, Err(InputError::Invalid)));
    }

    #[actix_web::test]
    async fn byte_stream_preserves_input_error_and_stops() {
        let payload = payload_from_chunks(vec![
            Ok(Bytes::from_static(b"ab")),
            Err(PayloadError::Overflow),
        ])
        .await;
        let body = RequestBody::open(payload, false, limits(1024, Duration::from_secs(5)));
        let mut stream = body.into_byte_stream();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"ab");
        let error = stream.next().await.unwrap().unwrap_err();
        assert!(matches!(
            InputError::from_io_error(&error),
            Some(InputError::Invalid)
        ));
        assert!(stream.next().await.is_none());
    }
}
