use bytes::{Buf, BufMut, Bytes, BytesMut};
use prost::{
    Message,
    encoding::{DecodeContext, decode_key},
};
use xrustcore_proto::xray::transport::internet::grpc::encoding::{Hunk, MultiHunk};

use super::Mode;
use crate::TransportError;

const HEADER: usize = 5;
const MAX_MESSAGE: usize = 4 * 1024 * 1024; // grpc-go default receive limit
const CHUNK: usize = 8192; // common/buf.Size

impl Mode {
    pub(super) fn chunk_size(self) -> usize {
        if self == Self::Multi {
            8 * CHUNK
        } else {
            CHUNK
        }
    }

    pub(super) fn encode(self, input: &[u8]) -> Bytes {
        if self == Self::Multi {
            frame(MultiHunk {
                data: input.chunks(CHUNK).map(<[u8]>::to_vec).collect(),
            })
        } else {
            frame(Hunk {
                data: input.to_vec(),
            })
        }
    }

    fn decode(self, mut body: Bytes) -> Result<Bytes, prost::DecodeError> {
        if self == Self::Single {
            return Ok(Hunk::decode(body)?.data.into());
        }
        // Consume repeated fields one at a time. Even a 4 MiB message may
        // contain two million empty chunks; don't allocate a Vec for each.
        let mut hunk = MultiHunk::default();
        let mut bytes = Vec::new();
        while body.has_remaining() {
            let (tag, wire) = decode_key(&mut body)?;
            hunk.merge_field(tag, wire, &mut body, DecodeContext::default())?;
            if let Some(chunk) = hunk.data.pop() {
                if bytes.is_empty() {
                    bytes = chunk;
                } else {
                    bytes.extend_from_slice(&chunk);
                }
            }
        }
        Ok(bytes.into())
    }

    /// DATA boundaries need not match either gRPC headers or protobuf messages.
    pub(super) fn next(self, input: &mut BytesMut) -> Result<Option<Bytes>, TransportError> {
        if input.len() < HEADER {
            return Ok(None);
        }
        if input[0] != 0 {
            return Err(TransportError::Grpc("invalid or compressed message"));
        }
        let len = (&input[1..]).get_u32() as usize;
        if len > MAX_MESSAGE {
            return Err(TransportError::GrpcStatus {
                code: 8,
                message: "message exceeds 4 MiB".into(),
            });
        }
        if input.len() < HEADER + len {
            return Ok(None);
        }
        input.advance(HEADER);
        let body = input.split_to(len).freeze();
        self.decode(body)
            .map(Some)
            .map_err(|_| TransportError::Grpc("malformed protobuf message"))
    }
}

fn frame(message: impl Message) -> Bytes {
    let len = message.encoded_len();
    let mut bytes = BytesMut::with_capacity(HEADER + len);
    bytes.put_u8(0);
    bytes.put_u32(len as u32);
    message.encode_raw(&mut bytes);
    bytes.freeze()
}
