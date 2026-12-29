//! VLESS wire encoding and decoding.

mod encoding;
mod uuid;

pub use encoding::{
    Addons, MAX_ADDONS_LEN, MAX_UDP_PAYLOAD, RequestCommand, RequestHeader, ResponseHeader,
    VLESS_VERSION, VlessError, XRV_FLOW, decode_request_header, decode_response_header,
    decode_udp_packet, encode_request_header, encode_response_header, encode_udp_packet,
};
pub use uuid::{Uuid, UuidError};
