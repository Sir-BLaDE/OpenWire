use std::io::{Read, Write};
use std::sync::Mutex;

use super::{deserialize_message, serialize_message, IpcMessage};

pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Wraps a duplex byte stream (a named-pipe connection) and exchanges
/// length-prefixed UTF-8 JSON messages. Reads and writes are each internally
/// serialized (separate locks, like the C# write semaphore) so a channel may
/// be shared between a request/response loop and a background event pump
/// without a blocking read starving the writer. Port of `IpcChannel.cs`.
pub struct IpcChannel<S> {
    reader: Mutex<S>,
    writer: Mutex<S>,
}

impl<S: Read + Write> IpcChannel<S> {
    /// Build from two independent halves of the same duplex stream
    /// (e.g. a File and its try_clone for pipes).
    pub fn from_halves(reader: S, writer: S) -> Self {
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        }
    }

    /// Raw handle of the reader half when the stream is a file (for CancelIoEx).
    pub fn reader_stream(&self) -> std::sync::MutexGuard<'_, S> {
        self.reader.lock().unwrap()
    }

    pub fn writer_stream(&self) -> std::sync::MutexGuard<'_, S> {
        self.writer.lock().unwrap()
    }

    /// Serialize and send one message. Thread-safe against concurrent sends.
    pub fn send(&self, message: &IpcMessage) -> Result<(), String> {
        let payload = serialize_message(message).map_err(|e| e.to_string())?;
        let payload = payload.as_bytes();
        if payload.is_empty() || payload.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "IPC message is outside the 1..{MAX_MESSAGE_BYTES} byte limit."
            ));
        }
        let mut stream = self.writer.lock().unwrap();
        let prefix = (payload.len() as i32).to_le_bytes();
        stream.write_all(&prefix).map_err(|e| e.to_string())?;
        stream.write_all(payload).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())
    }

    /// Read the next framed message, or None on clean end-of-stream.
    pub fn receive(&self) -> Result<Option<IpcMessage>, String> {
        let mut stream = self.reader.lock().unwrap();
        let mut prefix = [0u8; 4];
        let mut offset = 0;
        while offset < 4 {
            let read = stream
                .read(&mut prefix[offset..4])
                .map_err(|e| e.to_string())?;
            if read == 0 {
                if offset == 0 {
                    return Ok(None);
                }
                return Err("IPC stream ended inside a frame prefix.".to_string());
            }
            offset += read;
        }
        let payload_bytes = i32::from_le_bytes(prefix);
        if payload_bytes <= 0 || payload_bytes as usize > MAX_MESSAGE_BYTES {
            return Err(format!(
                "IPC frame length {payload_bytes} is outside the allowed range."
            ));
        }
        let mut payload = vec![0u8; payload_bytes as usize];
        let mut read_total = 0;
        while read_total < payload.len() {
            let read = stream
                .read(&mut payload[read_total..])
                .map_err(|e| e.to_string())?;
            if read == 0 {
                return Err("IPC stream ended inside a message payload.".to_string());
            }
            read_total += read;
        }
        let message = deserialize_message(&payload).map_err(|e| e.to_string())?;
        Ok(Some(message))
    }
}

impl<S: Read + Write + Clone> IpcChannel<S> {
    pub fn new(stream: S) -> Self {
        let reader = stream.clone();
        Self::from_halves(reader, stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::HelloRequest;

    #[test]
    fn framed_cursor_roundtrip_and_errors() {
        use std::io::{self, Cursor};
        #[derive(Clone)]
        struct Duplex {
            state: std::sync::Arc<std::sync::Mutex<Cursor<Vec<u8>>>>,
        }
        impl Read for Duplex {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.state.lock().unwrap().read(buf)
            }
        }
        impl Write for Duplex {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.state.lock().unwrap().write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let shared = Duplex {
            state: std::sync::Arc::new(std::sync::Mutex::new(Cursor::new(Vec::new()))),
        };
        let writer_side = IpcChannel::new(Duplex { state: shared.state.clone() });
        let reader_side = IpcChannel::new(Duplex { state: shared.state.clone() });
        // Cursor reads and writes at the same position; seek reader writes to 0
        // by rewinding before receive.
        writer_side
            .send(&IpcMessage::HelloRequest(HelloRequest {
                correlation_id: Some("c1".into()),
                client_version: "1.0.1".into(),
            }))
            .unwrap();
        shared.state.lock().unwrap().set_position(0);
        let received = reader_side.receive().unwrap().unwrap();
        assert_eq!(received.type_name(), "hello");
        assert_eq!(received.correlation_id(), Some("c1"));
        // Clean EOF after frame.
        assert!(reader_side.receive().unwrap().is_none());

        // Truncated prefix.
        let truncated = IpcChannel::new(Cursor::new(vec![0x05, 0x00]));
        assert!(truncated
            .receive()
            .unwrap_err()
            .contains("ended inside a frame prefix"));
        // Bad length.
        let bad_len = IpcChannel::new(Cursor::new(vec![0xFF, 0xFF, 0xFF, 0xFF]));
        assert!(bad_len
            .receive()
            .unwrap_err()
            .contains("outside the allowed range"));
        // Length beyond payload.
        let short = IpcChannel::new(Cursor::new(vec![10, 0, 0, 0, 1, 2, 3]));
        assert!(short
            .receive()
            .unwrap_err()
            .contains("ended inside a message payload"));
    }
}
