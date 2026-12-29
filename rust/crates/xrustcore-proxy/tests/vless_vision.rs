use xrustcore_proxy::vless::{
    Uuid,
    vision::{
        BUFFER_SIZE, DEFAULT_TEST_SEED, Flow, FlowError, MAX_PADDING_CONTENT_LEN,
        NUMBER_OF_PACKET_TO_FILTER, PADDING_OVERHEAD, PaddingCommand, RandomSource, TestSeed,
        TlsFilter, TrafficState, UnpadEvent, VisionConfig, VisionError, VisionWriter, WriterPlan,
        finish_unpadding, random_below, reshape_multi_buffer, tls_record_end,
        tls13_cipher_suite_name, xtls_filter_tls, xtls_padding, xtls_unpadding,
    },
};

const UUID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

fn load_hex(text: &str) -> Vec<u8> {
    hex(text)
}

fn tls12_client() -> Vec<u8> {
    load_hex(include_str!("vectors/vision/tls12_client_go.hex"))
}

fn tls13_client() -> Vec<u8> {
    load_hex(include_str!("vectors/vision/tls13_client_go.hex"))
}

fn tls13_server_aes() -> Vec<u8> {
    load_hex(include_str!("vectors/vision/tls13_server_go_aes128.hex"))
}

fn tls13_server_chacha() -> Vec<u8> {
    load_hex(include_str!(
        "vectors/vision/tls13_server_ossl_chacha20.hex"
    ))
}

fn tls12_server_short() -> Vec<u8> {
    load_hex(include_str!("vectors/vision/tls12_server_go.hex"))
}

struct ScriptedRng {
    bytes: Vec<u8>,
    pos: usize,
    fail: bool,
}

impl ScriptedRng {
    fn repeating(byte: u8) -> Self {
        Self {
            bytes: vec![byte],
            pos: 0,
            fail: false,
        }
    }

    fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            pos: 0,
            fail: false,
        }
    }

    fn failing() -> Self {
        Self {
            bytes: Vec::new(),
            pos: 0,
            fail: true,
        }
    }
}

impl RandomSource for ScriptedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VisionError> {
        if self.fail {
            return Err(VisionError::RandomSource);
        }
        if self.bytes.is_empty() {
            return Err(VisionError::RandomSource);
        }
        for slot in dest {
            *slot = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
        Ok(())
    }
}

fn encode_block(
    content: &[u8],
    command: PaddingCommand,
    long_padding: bool,
    slot: &mut Option<[u8; 16]>,
    seed: &TestSeed,
    rng: &mut ScriptedRng,
) -> Vec<u8> {
    xtls_padding(content, command, Some(slot), long_padding, seed, rng).unwrap()
}

fn synth_server_hello(cipher: u16, tls13: bool, sid_len: usize) -> Vec<u8> {
    let mut body = vec![0x02, 0, 0, 0, 0x03, 0x03];
    body.extend(std::iter::repeat_n(0x42, 32));
    body.push(sid_len as u8);
    body.extend(std::iter::repeat_n(0x11, sid_len));
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0x00);
    let mut exts = Vec::new();
    if tls13 {
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    }
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x01]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let len = body.len() - 4;
    body[1] = (len >> 16) as u8;
    body[2] = (len >> 8) as u8;
    body[3] = len as u8;
    let mut record = vec![
        0x16,
        0x03,
        0x03,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ];
    record.extend_from_slice(&body);
    record
}

fn tls_record(typ: u8, n: usize, payload_seed: u8) -> Vec<u8> {
    let mut record = vec![typ, 3, 3, (n >> 8) as u8, n as u8];
    for i in 0..n {
        record.push(payload_seed.wrapping_add((i % 251) as u8));
    }
    record
}

#[test]
fn flow_parsing_matches_go_config_rules() {
    assert_eq!(Flow::parse_inbound("").unwrap(), Flow::None);
    assert_eq!(
        Flow::parse_inbound("xtls-rprx-vision").unwrap(),
        Flow::Vision
    );
    assert!(matches!(
        Flow::parse_inbound("xtls-rprx-vision-udp443"),
        Err(FlowError::Unsupported(_))
    ));
    assert!(matches!(
        Flow::parse_inbound("none"),
        Err(FlowError::Unsupported(_))
    ));
    assert!(matches!(
        Flow::parse_inbound("xtls-rprx-direct"),
        Err(FlowError::Unsupported(_))
    ));

    assert_eq!(
        Flow::parse_outbound("xtls-rprx-vision-udp443").unwrap(),
        Flow::VisionUdp443
    );
    assert_eq!(
        Flow::parse_outbound("xtls-rprx-vision").unwrap(),
        Flow::Vision
    );
    assert_eq!(Flow::parse_outbound("").unwrap(), Flow::None);
    assert!(matches!(
        Flow::parse_outbound("other"),
        Err(FlowError::Unsupported(_))
    ));

    assert_eq!(Flow::parse_wire("").unwrap(), Flow::None);
    assert_eq!(Flow::parse_wire("xtls-rprx-vision").unwrap(), Flow::Vision);
    assert!(Flow::parse_wire("xtls-rprx-vision-udp443").is_err());
    assert_eq!("xtls-rprx-vision".parse::<Flow>().unwrap(), Flow::Vision);

    assert_eq!(Flow::None.as_str(), "");
    assert_eq!(Flow::Vision.as_str(), "xtls-rprx-vision");
    assert_eq!(Flow::VisionUdp443.as_str(), "xtls-rprx-vision-udp443");
    assert_eq!(Flow::VisionUdp443.wire(), Flow::Vision);
    assert_eq!(Flow::Vision.wire(), Flow::Vision);
    assert!(Flow::Vision.is_vision());
    assert!(Flow::VisionUdp443.is_vision());
    assert!(!Flow::None.is_vision());
    assert!(Flow::VisionUdp443.is_udp443_alias());
    assert!(!Flow::Vision.is_udp443_alias());
    assert!(Flow::Vision.drops_udp443());
    assert!(!Flow::VisionUdp443.drops_udp443());
    assert_eq!(Flow::VisionUdp443.to_string(), "xtls-rprx-vision-udp443");
}

#[test]
fn testseed_defaults_and_slice_fallback() {
    assert_eq!(DEFAULT_TEST_SEED, [900, 500, 900, 256]);
    assert_eq!(TestSeed::default().values(), [900, 500, 900, 256]);
    assert_eq!(TestSeed::from_slice(&[]).values(), DEFAULT_TEST_SEED);
    assert_eq!(TestSeed::from_slice(&[1, 2, 3]).values(), DEFAULT_TEST_SEED);
    assert_eq!(TestSeed::from_slice(&[1, 2, 3, 4]).values(), [1, 2, 3, 4]);
    assert_eq!(
        TestSeed::from_slice(&[1, 2, 3, 4, 5, 6]).values(),
        [1, 2, 3, 4]
    );
    assert_eq!(
        TestSeed::resolve(&[1, 2], &[9, 8, 7, 6]).values(),
        [9, 8, 7, 6]
    );
    assert_eq!(
        TestSeed::resolve(&[1, 2, 3, 4], &[9, 8, 7, 6]).values(),
        [1, 2, 3, 4]
    );
    assert_eq!(
        TestSeed::resolve(&[1, 2], &[3, 4]).values(),
        DEFAULT_TEST_SEED
    );
    assert_eq!(TestSeed::new([7, 6, 5, 4]).as_slice(), &[7, 6, 5, 4]);
    assert_eq!(
        VisionConfig::from_testseed_slice(&[1, 2, 3, 4]).testseed,
        TestSeed::new([1, 2, 3, 4])
    );
    assert_eq!(VisionConfig::default().testseed, TestSeed::DEFAULT);
}

#[test]
fn random_below_matches_go_rejection_sampling() {
    let mut rng = ScriptedRng::from_bytes(vec![0x01, 0x01]);
    assert_eq!(random_below(&mut rng, 500).unwrap(), 257);
    assert_eq!(rng.pos, 2);

    let mut rng = ScriptedRng::from_bytes(vec![0x01]);
    assert_eq!(random_below(&mut rng, 256).unwrap(), 1);
    assert_eq!(rng.pos, 1);

    // max == 1 reads no bytes and returns 0, like crypto/rand.Int.
    let mut rng = ScriptedRng::failing();
    assert_eq!(random_below(&mut rng, 1).unwrap(), 0);
    assert_eq!(rng.pos, 0);

    // max == 3 masks top bits, rejects 3, accepts 2.
    let mut rng = ScriptedRng::from_bytes(vec![0x03, 0x02]);
    assert_eq!(random_below(&mut rng, 3).unwrap(), 2);
    assert_eq!(rng.pos, 2);

    let mut rng = ScriptedRng::failing();
    assert!(matches!(
        random_below(&mut rng, 0),
        Err(VisionError::InvalidTestSeed(0))
    ));
    assert!(matches!(
        random_below(&mut rng, 10),
        Err(VisionError::RandomSource)
    ));
}

#[test]
fn padding_roundtrip_header_and_bounds() {
    let seed = TestSeed::DEFAULT;
    for content_len in [0usize, 1, 5, 899, 900, 8171] {
        for long_padding in [false, true] {
            for command in [
                PaddingCommand::Continue,
                PaddingCommand::End,
                PaddingCommand::Direct,
            ] {
                let content: Vec<u8> = (0..content_len).map(|i| (i % 251) as u8).collect();
                let mut slot = Some(UUID);
                let mut rng = ScriptedRng::repeating(0x01);
                let block = xtls_padding(
                    &content,
                    command,
                    Some(&mut slot),
                    long_padding,
                    &seed,
                    &mut rng,
                )
                .unwrap();
                assert_eq!(slot, None);
                assert_eq!(&block[..16], &UUID);
                assert_eq!(block[16], command.as_u8());
                let encoded_content_len = u16::from_be_bytes([block[17], block[18]]);
                let padding_len = u16::from_be_bytes([block[19], block[20]]);
                assert_eq!(usize::from(encoded_content_len), content_len);
                assert!(usize::from(padding_len) <= 8171 - content_len);
                assert_eq!(block.len(), 21 + content_len + usize::from(padding_len));
                assert!(block.len() <= BUFFER_SIZE);
                assert_eq!(&block[21..21 + content_len], content.as_slice());
                assert!(block[21 + content_len..].iter().all(|&byte| byte == 0));
            }
        }
    }

    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let error = xtls_padding(
        &vec![0u8; MAX_PADDING_CONTENT_LEN + 1],
        PaddingCommand::Continue,
        Some(&mut slot),
        false,
        &seed,
        &mut rng,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        VisionError::ContentTooLarge {
            len: 8172,
            max: 8171
        }
    ));
    // Oversized content fails before consuming the write-once UUID.
    assert_eq!(slot, Some(UUID));
}

#[test]
fn padding_uuid_first_block_once_and_nil_pointer() {
    let seed = TestSeed::new([16, 8, 16, 8]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let first = encode_block(
        b"a",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    );
    assert_eq!(slot, None);
    assert_eq!(&first[..16], &UUID);
    let second = xtls_padding(
        b"b",
        PaddingCommand::End,
        Some(&mut slot),
        true,
        &seed,
        &mut rng,
    )
    .unwrap();
    assert_eq!(second[0], PaddingCommand::End.as_u8());
    assert_ne!(&second[..16], &UUID);

    // Passing None is Go's nil *[]byte pointer: no UUID is written.
    let mut rng = ScriptedRng::repeating(0x01);
    let block = xtls_padding(b"c", PaddingCommand::Continue, None, false, &seed, &mut rng).unwrap();
    assert_eq!(block[0], PaddingCommand::Continue.as_u8());

    // Some(&mut None) also writes no UUID.
    let mut empty: Option<[u8; 16]> = None;
    let block = xtls_padding(
        b"d",
        PaddingCommand::Continue,
        Some(&mut empty),
        false,
        &seed,
        &mut rng,
    )
    .unwrap();
    assert_eq!(block[0], PaddingCommand::Continue.as_u8());
    assert_eq!(empty, None);
}

#[test]
fn padding_exact_go_deterministic_vectors() {
    // Values checked against Go proxy.XtlsPadding with
    // crypto/rand.Reader = bytes.NewReader(bytes.Repeat([]byte{1}, 64)).
    let cases = [
        (
            "short5",
            5usize,
            true,
            PaddingCommand::Continue,
            DEFAULT_TEST_SEED,
            "000102030405060708090a0b0c0d0e0f0000050480",
            1178usize,
            1152usize,
        ),
        (
            "empty_long",
            0,
            true,
            PaddingCommand::Continue,
            DEFAULT_TEST_SEED,
            "000102030405060708090a0b0c0d0e0f0000000485",
            1178,
            1157,
        ),
        (
            "zero_short",
            0,
            false,
            PaddingCommand::End,
            DEFAULT_TEST_SEED,
            "000102030405060708090a0b0c0d0e0f0100000001",
            22,
            1,
        ),
        (
            "threshold899",
            899,
            true,
            PaddingCommand::Continue,
            DEFAULT_TEST_SEED,
            "000102030405060708090a0b0c0d0e0f0003830102",
            1178,
            258,
        ),
        (
            "threshold900",
            900,
            true,
            PaddingCommand::Continue,
            DEFAULT_TEST_SEED,
            "000102030405060708090a0b0c0d0e0f0003840001",
            922,
            1,
        ),
        (
            "max8171",
            8171,
            false,
            PaddingCommand::Direct,
            DEFAULT_TEST_SEED,
            "000102030405060708090a0b0c0d0e0f021feb0000",
            8192,
            0,
        ),
        (
            "custom_seed",
            5,
            true,
            PaddingCommand::Continue,
            [10, 4, 20, 3],
            "000102030405060708090a0b0c0d0e0f0000050010",
            42,
            16,
        ),
    ];
    for (name, content_len, long_padding, command, seed, prefix, total, padding_len) in cases {
        let mut slot = Some(UUID);
        let mut rng = ScriptedRng::repeating(0x01);
        let content = vec![b'A'; content_len];
        let block = xtls_padding(
            &content,
            command,
            Some(&mut slot),
            long_padding,
            &TestSeed::new(seed),
            &mut rng,
        )
        .unwrap();
        assert_eq!(&block[..21], hex(prefix).as_slice(), "{name} header");
        assert_eq!(block.len(), total, "{name} total");
        assert_eq!(
            usize::from(u16::from_be_bytes([block[19], block[20]])),
            padding_len,
            "{name} padding"
        );
        assert_eq!(
            u8::from_str_radix(&prefix[32..34], 16).unwrap(),
            command.as_u8()
        );
        assert!(block[21..21 + content_len].iter().all(|&byte| byte == b'A'));
        assert!(block[21 + content_len..].iter().all(|&byte| byte == 0));
    }
}

#[test]
fn padding_invalid_testseed_and_rng_error_leave_uuid_intact() {
    let seed_zero_long = TestSeed::new([900, 0, 900, 256]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    assert!(matches!(
        xtls_padding(
            b"x",
            PaddingCommand::Continue,
            Some(&mut slot),
            true,
            &seed_zero_long,
            &mut rng
        ),
        Err(VisionError::InvalidTestSeed(1))
    ));
    assert_eq!(slot, Some(UUID));

    let seed_zero_short = TestSeed::new([2, 4, 4, 0]);
    let mut rng = ScriptedRng::repeating(0x01);
    assert!(matches!(
        xtls_padding(
            b"xxx",
            PaddingCommand::Continue,
            Some(&mut slot),
            true,
            &seed_zero_short,
            &mut rng
        ),
        Err(VisionError::InvalidTestSeed(3))
    ));
    assert_eq!(slot, Some(UUID));

    let mut rng = ScriptedRng::failing();
    assert!(matches!(
        xtls_padding(
            b"x",
            PaddingCommand::Continue,
            Some(&mut slot),
            true,
            &TestSeed::DEFAULT,
            &mut rng
        ),
        Err(VisionError::RandomSource)
    ));
    assert_eq!(slot, Some(UUID));
}

#[test]
fn padding_negative_custom_padding_clamps_to_zero() {
    // contentLen 50 < seed[0] 100, but seed[2]=10 makes the raw formula
    // negative (0 + 10 - 50). Go would panic in Extend; Rust clamps to 0.
    let seed = TestSeed::new([100, 1, 10, 1]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0);
    let block = xtls_padding(
        &[0u8; 50],
        PaddingCommand::Continue,
        Some(&mut slot),
        true,
        &seed,
        &mut rng,
    )
    .unwrap();
    assert_eq!(block.len(), 21 + 50);
    assert_eq!(&block[19..21], &[0, 0]);
}

#[test]
fn unpadding_roundtrip_all_chunk_sizes_and_boundaries() {
    let seed = TestSeed::new([16, 8, 16, 8]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let mut stream = Vec::new();
    stream.extend(encode_block(
        b"alpha",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"",
        PaddingCommand::Continue,
        false,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"omega",
        PaddingCommand::Direct,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    assert_eq!(slot, None);

    for chunk_size in 1..=stream.len() {
        let mut state = TrafficState::new(UUID);
        let mut content = Vec::new();
        let mut events = Vec::new();
        for chunk in stream.chunks(chunk_size) {
            let output = xtls_unpadding(&mut state, chunk, true);
            content.extend_from_slice(&output.content);
            events.extend(output.events);
        }
        assert_eq!(content, b"alphaomega", "chunk size {chunk_size}");
        assert_eq!(
            events,
            vec![
                UnpadEvent::Continue,
                UnpadEvent::Continue,
                UnpadEvent::SwitchToDirect
            ],
            "chunk size {chunk_size}"
        );
        assert!(!state.inbound.within_padding_buffers);
        assert!(state.inbound.uplink_reader_direct_copy);
        assert!(!state.outbound.downlink_reader_direct_copy);
        let finish = finish_unpadding(&mut state, true).unwrap();
        assert!(finish.content.is_empty());
        assert!(finish.events.is_empty());
    }
}

#[test]
fn unpadding_split_initial_uuid_and_header_one_byte_at_a_time() {
    let seed = TestSeed::new([8, 4, 8, 4]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let block = encode_block(
        b"hello",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    );
    assert_eq!(block.len(), 16 + 5 + 5 + 4); // padding = 1 + 8 - 5 = 4
    let mut state = TrafficState::new(UUID);
    let mut output = None;
    for (index, byte) in block.iter().enumerate() {
        let result = xtls_unpadding(&mut state, &[*byte], true);
        if index < 20 {
            assert!(result.content.is_empty(), "no output before header end");
            assert!(result.events.is_empty());
        }
        if index < 16 {
            assert_eq!(state.inbound.remaining_command, -1);
            assert!(state.inbound.within_padding_buffers);
        }
        output = Some(result);
    }
    let output = output.unwrap();
    // The 21st header byte completes the header; the remaining 9 bytes were
    // delivered in subsequent one-byte calls.
    assert_eq!(state.inbound.current_command, 0);
    assert_eq!(state.inbound.remaining_command, 5);
    assert_eq!(state.inbound.remaining_content, 0);
    assert_eq!(state.inbound.remaining_padding, 0);
    assert!(state.inbound.within_padding_buffers);
    let _ = output;
    // Re-run collecting content to verify the whole block decodes.
    let mut state = TrafficState::new(UUID);
    let mut content = Vec::new();
    let mut events = Vec::new();
    for byte in &block {
        let result = xtls_unpadding(&mut state, &[*byte], true);
        content.extend(result.content);
        events.extend(result.events);
    }
    assert_eq!(content, b"hello");
    assert_eq!(events, vec![UnpadEvent::Continue]);
}

#[test]
fn unpadding_multiple_blocks_in_one_chunk_continue_transitions() {
    let seed = TestSeed::new([4, 2, 4, 2]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let mut stream = Vec::new();
    stream.extend(encode_block(
        b"a",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"b",
        PaddingCommand::Continue,
        false,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"c",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"d",
        PaddingCommand::End,
        false,
        &mut slot,
        &seed,
        &mut rng,
    ));
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &stream, true);
    assert_eq!(output.content, b"abcd");
    assert_eq!(
        output.events,
        vec![
            UnpadEvent::Continue,
            UnpadEvent::Continue,
            UnpadEvent::Continue,
            UnpadEvent::End,
        ]
    );
    assert!(!state.inbound.within_padding_buffers);
    assert!(!state.inbound.uplink_reader_direct_copy);
    assert_eq!(
        state.inbound.current_command,
        i32::from(PaddingCommand::End.as_u8())
    );
}

#[test]
fn unpadding_direct_and_end_direction_flags_and_raw_tail() {
    let seed = TestSeed::new([4, 2, 4, 2]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let direct = encode_block(
        b"direct",
        PaddingCommand::Direct,
        true,
        &mut slot,
        &seed,
        &mut rng,
    );
    let mut stream = direct.clone();
    stream.extend_from_slice(b"TAIL");

    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &stream, true);
    assert_eq!(output.content, b"directTAIL");
    assert_eq!(output.events, vec![UnpadEvent::SwitchToDirect]);
    assert!(output.switched_to_direct());
    assert!(!state.inbound.within_padding_buffers);
    assert!(state.inbound.uplink_reader_direct_copy);
    assert!(!state.inbound.downlink_writer_direct_copy);
    assert!(state.outbound.within_padding_buffers);
    assert!(!state.outbound.downlink_reader_direct_copy);
    let raw = xtls_unpadding(&mut state, b"more", true);
    assert_eq!(raw.content, b"more");
    assert!(raw.events.is_empty());
    assert!(
        finish_unpadding(&mut state, true)
            .unwrap()
            .content
            .is_empty()
    );

    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let direct_down = encode_block(
        b"down",
        PaddingCommand::Direct,
        false,
        &mut slot,
        &seed,
        &mut rng,
    );
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &direct_down, false);
    assert_eq!(output.content, b"down");
    assert_eq!(output.events, vec![UnpadEvent::SwitchToDirect]);
    assert!(state.outbound.downlink_reader_direct_copy);
    assert!(!state.outbound.within_padding_buffers);
    assert!(!state.inbound.uplink_reader_direct_copy);
    assert!(state.inbound.within_padding_buffers);

    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let end = encode_block(
        b"end",
        PaddingCommand::End,
        true,
        &mut slot,
        &seed,
        &mut rng,
    );
    let mut state = TrafficState::new(UUID);
    let mut stream = end;
    stream.extend_from_slice(b"REST");
    let output = xtls_unpadding(&mut state, &stream, true);
    assert_eq!(output.content, b"endREST");
    assert_eq!(output.events, vec![UnpadEvent::End]);
    assert!(!state.inbound.within_padding_buffers);
    assert!(!state.inbound.uplink_reader_direct_copy);
    assert_eq!(xtls_unpadding(&mut state, b"raw", true).content, b"raw");
    assert!(
        finish_unpadding(&mut state, true)
            .unwrap()
            .content
            .is_empty()
    );
}

#[test]
fn unpadding_zero_length_blocks_and_unknown_command() {
    let seed = TestSeed::new([4, 2, 4, 2]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let mut stream = Vec::new();
    stream.extend(encode_block(
        b"",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"",
        PaddingCommand::End,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &stream, true);
    assert!(output.content.is_empty());
    assert_eq!(
        output.events,
        vec![UnpadEvent::Continue, UnpadEvent::Continue, UnpadEvent::End]
    );
    assert!(!state.inbound.within_padding_buffers);

    // Unknown command block: body is consumed, tail passes through raw, state
    // resets to initial and no panic occurs.
    let mut unknown = Vec::new();
    unknown.extend_from_slice(&UUID);
    unknown.extend_from_slice(&[0x03, 0x00, 0x02, 0x00, 0x01]);
    unknown.extend_from_slice(b"hi");
    unknown.push(0x00);
    unknown.extend_from_slice(b"TAIL");
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &unknown, true);
    assert_eq!(output.content, b"hiTAIL");
    assert_eq!(output.events, vec![UnpadEvent::UnknownCommand(3)]);
    assert!(state.inbound.within_padding_buffers);
    assert!(!state.inbound.uplink_reader_direct_copy);
    assert_eq!(state.inbound.remaining_command, -1);
    assert_eq!(state.inbound.remaining_content, -1);
    assert_eq!(state.inbound.remaining_padding, -1);
    assert_eq!(state.inbound.current_command, 3);
    assert_eq!(xtls_unpadding(&mut state, b"xyz", true).content, b"xyz");
}

#[test]
fn unpadding_mismatched_uuid_and_partial_prefix_emit_raw() {
    let seed = TestSeed::new([8, 4, 8, 4]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let block = encode_block(
        b"data",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    );

    let mut other = UUID;
    other[0] ^= 0xff;
    let mut state = TrafficState::new(other);
    let output = xtls_unpadding(&mut state, &block, true);
    assert_eq!(output.content, block);
    assert!(output.events.is_empty());
    assert_eq!(state.inbound.remaining_command, -1);

    // A partially matching prefix followed by a mismatch across chunks must
    // emit every raw byte exactly once.
    let mut other = UUID;
    other[5] ^= 0xff;
    let mut state = TrafficState::new(other);
    let mut content = Vec::new();
    let mut events = Vec::new();
    for chunk in block.chunks(3) {
        let output = xtls_unpadding(&mut state, chunk, true);
        content.extend(output.content);
        events.extend(output.events);
    }
    assert_eq!(content, block);
    assert!(events.is_empty());
    assert_eq!(state.inbound.remaining_command, -1);
    assert!(
        finish_unpadding(&mut state, true)
            .unwrap()
            .content
            .is_empty()
    );
}

#[test]
fn unpadding_truncated_and_short_initial_behavior() {
    let seed = TestSeed::new([8, 4, 8, 4]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let block = encode_block(
        b"hello",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    );

    // Full UUID + header, incomplete content/padding.
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &block[..21], true);
    assert!(output.content.is_empty());
    assert!(output.events.is_empty());
    assert_eq!(state.inbound.remaining_content, 5);
    assert_eq!(state.inbound.remaining_padding, 4);
    assert!(matches!(
        finish_unpadding(&mut state, true),
        Err(VisionError::Truncated)
    ));

    // Cut inside content/padding after some output.
    let mut state = TrafficState::new(UUID);
    let full = xtls_unpadding(&mut state, &block[..block.len() - 1], true);
    assert_eq!(full.content, b"hello");
    assert!(matches!(
        finish_unpadding(&mut state, true),
        Err(VisionError::Truncated)
    ));

    // A clean Continue block without a final End/Direct is truncated at EOF.
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &block, true);
    assert_eq!(output.content, b"hello");
    assert_eq!(output.events, vec![UnpadEvent::Continue]);
    assert!(matches!(
        finish_unpadding(&mut state, true),
        Err(VisionError::Truncated)
    ));

    // Short initial buffer (<21 bytes) stays raw at EOF, like Go passing a
    // short buffer through unchanged.
    for cut in [1usize, 15, 16, 20] {
        let mut state = TrafficState::new(UUID);
        let output = xtls_unpadding(&mut state, &block[..cut], true);
        assert!(output.content.is_empty());
        let finish = finish_unpadding(&mut state, true).unwrap();
        assert_eq!(finish.content, block[..cut]);
        assert_eq!(state.inbound.remaining_command, -1);
    }

    // Raw short stream that does not even match the UUID never buffers raw
    // data beyond matching prefixes.
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, b"GET /", true);
    assert_eq!(output.content, b"GET /");
    assert!(
        finish_unpadding(&mut state, true)
            .unwrap()
            .content
            .is_empty()
    );
}

#[test]
fn unpadding_declared_u16_max_lengths_are_bounded_and_truncated() {
    let mut header = Vec::from(UUID);
    header.extend_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff]);
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &header, true);
    assert!(output.content.is_empty());
    assert_eq!(state.inbound.remaining_content, i32::from(u16::MAX));
    assert_eq!(state.inbound.remaining_padding, i32::from(u16::MAX));
    assert!(matches!(
        finish_unpadding(&mut state, true),
        Err(VisionError::Truncated)
    ));
    let output = xtls_unpadding(&mut state, &[0x5a; 10], true);
    assert_eq!(output.content, [0x5a; 10]);
    assert_eq!(state.inbound.remaining_content, i32::from(u16::MAX) - 10);
    assert!(matches!(
        finish_unpadding(&mut state, true),
        Err(VisionError::Truncated)
    ));

    // Header-only padding case: content_len 0, padding_len 0xFFFF.
    let mut header = Vec::from(UUID);
    header.extend_from_slice(&[0x03, 0x00, 0x00, 0xff, 0xff]);
    let mut state = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut state, &header, true);
    assert!(output.content.is_empty());
    assert_eq!(state.inbound.remaining_padding, i32::from(u16::MAX));
    let output = xtls_unpadding(&mut state, &[0u8; 100], true);
    assert!(output.content.is_empty());
    assert_eq!(state.inbound.remaining_padding, i32::from(u16::MAX) - 100);
}

#[test]
fn unpadding_fuzz_prefixes_mutations_and_random_streams_no_panic() {
    let seed = TestSeed::new([8, 4, 8, 4]);
    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x01);
    let mut stream = Vec::new();
    stream.extend(encode_block(
        b"hello",
        PaddingCommand::Continue,
        true,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend(encode_block(
        b"world",
        PaddingCommand::Direct,
        false,
        &mut slot,
        &seed,
        &mut rng,
    ));
    stream.extend_from_slice(b"raw-tail");

    // Every prefix, both raw and split in two.
    for cut in 0..=stream.len() {
        for is_uplink in [true, false] {
            let mut state = TrafficState::new(UUID);
            let _ = xtls_unpadding(&mut state, &stream[..cut], is_uplink);
            let _ = finish_unpadding(&mut state, is_uplink);
            let mut state = TrafficState::new(UUID);
            let mid = cut / 2;
            let _ = xtls_unpadding(&mut state, &stream[..mid], is_uplink);
            let _ = xtls_unpadding(&mut state, &stream[mid..cut], is_uplink);
            let _ = finish_unpadding(&mut state, is_uplink);
        }
    }

    // Every single-byte mutation of the stream with several replacement
    // values, fed as one chunk and byte-by-byte.
    for index in 0..stream.len() {
        for value in [0u8, 1, 2, 3, 0x16, 0x80, 0xff] {
            let mut mutated = stream.clone();
            mutated[index] = value;
            let mut state = TrafficState::new(UUID);
            let _ = xtls_unpadding(&mut state, &mutated, true);
            let _ = finish_unpadding(&mut state, true);
            let mut state = TrafficState::new(UUID);
            for chunk in mutated.chunks(2) {
                let _ = xtls_unpadding(&mut state, chunk, true);
            }
            let _ = finish_unpadding(&mut state, true);
        }
    }

    // Deterministic pseudo-random streams with arbitrary chunking.
    let mut lcg = 0x1234_5678_9abc_def0u64;
    for _ in 0..256 {
        let len = (lcg as usize % 80) + 1;
        let mut data = Vec::with_capacity(len);
        for _ in 0..len {
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            data.push((lcg >> 33) as u8);
        }
        let mut state = TrafficState::new(UUID);
        for chunk in data.chunks((lcg as usize % 11) + 1) {
            let _ = xtls_unpadding(&mut state, chunk, true);
        }
        let _ = finish_unpadding(&mut state, true);
    }
}

#[test]
fn filter_go_exact_real_vectors() {
    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[tls12_client().as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(state.is_tls);
    assert!(!state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    assert_eq!(state.cipher, 0);
    assert_eq!(state.remaining_server_hello, -1);

    xtls_filter_tls(&mut state, &[tls13_server_aes().as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert_eq!(state.cipher, 0x1301);
    assert_eq!(state.remaining_server_hello, 0);

    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[tls13_server_chacha().as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert_eq!(state.cipher, 0x1303);
    assert_eq!(
        tls13_cipher_suite_name(state.cipher),
        Some("TLS_CHACHA20_POLY1305_SHA256")
    );

    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[tls12_server_short().as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    // Real Go TLS 1.2 ServerHello is 64 bytes (<79), so Go does not extract
    // the cipher suite.
    assert_eq!(state.cipher, 0);
    assert_eq!(state.remaining_server_hello, 0);

    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[tls13_client().as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(state.is_tls);
    assert!(!state.is_tls12_or_above);
    assert!(!state.enable_xtls);
}

#[test]
fn filter_synthetic_tls13_cipher_matrix_and_tls12_large() {
    assert_eq!(
        tls13_cipher_suite_name(0x1301),
        Some("TLS_AES_128_GCM_SHA256")
    );
    assert_eq!(
        tls13_cipher_suite_name(0x1305),
        Some("TLS_AES_128_CCM_8_SHA256")
    );
    assert_eq!(tls13_cipher_suite_name(0xc02f), None);

    for cipher in [0x1301u16, 0x1302, 0x1303, 0x1304, 0x1305, 0xc02f] {
        let record = synth_server_hello(cipher, true, 32);
        assert!(record.len() >= 79);
        let mut state = TrafficState::new(UUID);
        xtls_filter_tls(&mut state, &[record.as_slice()]);
        assert_eq!(state.number_of_packet_to_filter, 0, "cipher {cipher:#06x}");
        assert!(state.is_tls);
        assert!(state.is_tls12_or_above);
        assert_eq!(state.cipher, cipher);
        assert_eq!(state.remaining_server_hello, 0);
        let expected_enable = matches!(cipher, 0x1301..=0x1304);
        assert_eq!(state.enable_xtls, expected_enable, "cipher {cipher:#06x}");
    }

    let record = synth_server_hello(0xc02f, false, 32);
    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[record.as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    assert_eq!(state.cipher, 0xc02f);

    // Short TLS 1.3 ServerHello with marker but below Go's 79-byte cipher
    // extraction threshold: cipher stays 0 and XTLS is not enabled.
    let record = synth_server_hello(0x1301, true, 0);
    assert!(record.len() < 79);
    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[record.as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert_eq!(state.cipher, 0);
    assert!(!state.enable_xtls);
}

#[test]
fn filter_non_tls_truncated_and_packet_limit() {
    let mut state = TrafficState::new(UUID);
    for _ in 0..NUMBER_OF_PACKET_TO_FILTER {
        xtls_filter_tls(&mut state, &[b"GET / HTTP/1.1\r\n\r\n"]);
    }
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(!state.is_tls);
    assert!(!state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    assert_eq!(state.cipher, 0);
    assert_eq!(state.remaining_server_hello, -1);
    // Calls after the budget is exhausted are ignored without changes.
    xtls_filter_tls(&mut state, &[tls13_server_aes().as_slice()]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(!state.is_tls);
    assert!(!state.enable_xtls);

    // Non-TLS with a malformed short ServerHello-looking prefix does not
    // panic or set flags.
    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[&[0x16, 0x03, 0x03, 0x00, 0x01]]);
    assert!(!state.is_tls);
    assert_eq!(state.number_of_packet_to_filter, 7);

    // Truncated 6-byte ServerHello header sets TLS flags and countdown.
    let real = tls13_server_aes();
    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[&real[..6]]);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    assert_eq!(state.cipher, 0);
    assert_eq!(state.remaining_server_hello, 1209);

    // A single call with several non-TLS packets decrements per packet, like
    // Go's loop over MultiBuffer.
    let mut state = TrafficState::new(UUID);
    let packet = b"hello";
    xtls_filter_tls(
        &mut state,
        &[packet.as_slice(), packet.as_slice(), packet.as_slice()],
    );
    assert_eq!(state.number_of_packet_to_filter, 5);
    assert!(!state.is_tls);
}

#[test]
fn filter_fragmented_packet_mode_matches_go() {
    let real = tls13_server_aes();

    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[&real[..40]]);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert_eq!(state.cipher, 0);
    assert!(!state.enable_xtls);
    assert_eq!(state.remaining_server_hello, 1175);
    xtls_filter_tls(&mut state, &[&real[40..]]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert_eq!(state.cipher, 0);
    assert!(!state.enable_xtls);
    assert_eq!(state.remaining_server_hello, 0);

    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[&real[..80]]);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert_eq!(state.cipher, 0x1301);
    assert!(!state.enable_xtls);
    assert_eq!(state.remaining_server_hello, 1135);
    xtls_filter_tls(&mut state, &[&real[80..]]);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert_eq!(state.cipher, 0x1301);
    assert!(state.enable_xtls);
    assert_eq!(state.remaining_server_hello, 0);

    let mut state = TrafficState::new(UUID);
    xtls_filter_tls(&mut state, &[&real[..6]]);
    assert_eq!(state.remaining_server_hello, 1209);
    assert_eq!(state.number_of_packet_to_filter, 7);
    xtls_filter_tls(&mut state, &[&real[6..40]]);
    assert_eq!(state.remaining_server_hello, 1175);
    assert_eq!(state.number_of_packet_to_filter, 6);
    assert_eq!(state.cipher, 0);
    assert!(!state.enable_xtls);
}

#[test]
fn tls_filter_stream_reassembles_fragmented_records_and_multiple_records() {
    let real = tls13_server_aes();
    for chunk_size in [1usize, 2, 3, 5, 7, 41, 256, real.len()] {
        let mut state = TrafficState::new(UUID);
        let mut filter = TlsFilter::new();
        for chunk in real.chunks(chunk_size) {
            filter.feed(&mut state, chunk);
        }
        filter.finish(&mut state);
        assert_eq!(filter.buffered_len(), 0);
        assert_eq!(state.number_of_packet_to_filter, 0, "chunk {chunk_size}");
        assert!(state.is_tls);
        assert!(state.is_tls12_or_above);
        assert!(state.enable_xtls);
        assert_eq!(state.cipher, 0x1301);
        assert_eq!(state.remaining_server_hello, 0);
    }

    // Flags wait for a complete record, then the reassembled ServerHello has
    // both its cipher and TLS 1.3 marker intact.
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    filter.feed(&mut state, &real[..20]);
    assert_eq!(filter.buffered_len(), 20);
    assert!(!state.is_tls);
    assert_eq!(state.number_of_packet_to_filter, 8);
    filter.feed(&mut state, &real[20..100]);
    assert_eq!(filter.buffered_len(), 100);
    assert!(!state.is_tls);
    filter.feed(&mut state, &real[100..]);
    assert_eq!(filter.buffered_len(), 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert_eq!(state.cipher, 0x1301);
    assert_eq!(state.number_of_packet_to_filter, 0);

    // Two records in one chunk: ClientHello then ServerHello.
    let mut stream = tls13_client();
    stream.extend_from_slice(&tls13_server_aes());
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    filter.feed(&mut state, &stream);
    assert_eq!(filter.buffered_len(), 0);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert_eq!(state.cipher, 0x1301);

    // Three non-ClientHello/ServerHello handshake records before ServerHello
    // consume budget but do not set flags; ServerHello is still detected.
    let mut stream = Vec::new();
    for fill in [0x0cu8, 0x0d, 0x0e] {
        stream.extend_from_slice(&tls_record(0x16, 20, fill));
    }
    stream.extend_from_slice(&tls13_server_chacha());
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    filter.feed(&mut state, &stream);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert_eq!(state.cipher, 0x1303);
}

#[test]
fn tls_filter_stream_non_tls_limit_finish_and_oversized_header() {
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    for _ in 0..8 {
        filter.feed(&mut state, b"GET / HTTP/1.1\r\n\r\n");
    }
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert!(!state.is_tls);
    filter.feed(&mut state, &tls13_server_aes());
    assert!(!state.is_tls);
    assert!(!state.enable_xtls);
    filter.finish(&mut state);
    assert!(!state.is_tls);

    // Truncated ServerHello flushed at EOF: one short packet is inspected,
    // matching Go's handling of a short final buffer.
    let real = tls13_server_aes();
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    filter.feed(&mut state, &real[..40]);
    assert!(!state.is_tls);
    assert_eq!(filter.buffered_len(), 40);
    filter.finish(&mut state);
    assert_eq!(filter.buffered_len(), 0);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    assert_eq!(state.cipher, 0);
    assert_eq!(state.remaining_server_hello, 1175);

    // Single-byte prefix buffering and non-TLS mismatch.
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    filter.feed(&mut state, &[0x16]);
    assert_eq!(filter.buffered_len(), 1);
    assert_eq!(state.number_of_packet_to_filter, 8);
    filter.feed(&mut state, b"ET / HTTP/1.1");
    assert_eq!(filter.buffered_len(), 0);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert!(!state.is_tls);

    // Oversized declared record: bounded header classification, no panic.
    let mut state = TrafficState::new(UUID);
    let mut filter = TlsFilter::new();
    filter.feed(&mut state, &[0x16, 0x03, 0x03, 0xff, 0xff, 0x02]);
    assert_eq!(filter.buffered_len(), 0);
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    // Go sets remaining = 65535 + 5 and immediately subtracts the 6-byte
    // packet it scanned.
    assert_eq!(state.remaining_server_hello, 65_534);
    // Subsequent feeds stay safe and bounded.
    filter.feed(&mut state, &[0u8; 64]);
    assert!(filter.buffered_len() <= 16_645);
}

#[test]
fn filter_fuzz_prefixes_mutations_and_random_records_no_panic() {
    let record = synth_server_hello(0x1301, true, 32);
    for cut in 0..=record.len() {
        let mut state = TrafficState::new(UUID);
        xtls_filter_tls(&mut state, &[&record[..cut]]);
        let mut state = TrafficState::new(UUID);
        let mut filter = TlsFilter::new();
        for chunk in record[..cut].chunks(3) {
            filter.feed(&mut state, chunk);
        }
        filter.finish(&mut state);
        assert!(filter.buffered_len() <= 16_645);
    }
    for index in 0..record.len() {
        for value in [0u8, 1, 2, 3, 0x16, 0x17, 0xff] {
            let mut mutated = record.clone();
            mutated[index] = value;
            let mut state = TrafficState::new(UUID);
            xtls_filter_tls(&mut state, &[mutated.as_slice()]);
            let mut state = TrafficState::new(UUID);
            let mut filter = TlsFilter::new();
            for chunk in mutated.chunks(5) {
                filter.feed(&mut state, chunk);
            }
            filter.finish(&mut state);
            assert!(filter.buffered_len() <= 16_645);
        }
    }

    let mut lcg = 0xfeed_face_cafe_beefu64;
    for _ in 0..256 {
        lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = (lcg as usize % 96) + 1;
        let mut data = Vec::with_capacity(len);
        for _ in 0..len {
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            data.push((lcg >> 32) as u8);
        }
        let mut state = TrafficState::new(UUID);
        let mut filter = TlsFilter::new();
        for chunk in data.chunks((lcg as usize % 9) + 1) {
            filter.feed(&mut state, chunk);
            assert!(filter.buffered_len() <= 16_645);
        }
        filter.finish(&mut state);
    }
}

#[test]
fn tls_record_end_matches_go_table() {
    let hs = tls_record(0x16, 100, 0x31);
    let ad = tls_record(0x17, 100, 0x42);
    let join = |parts: &[&[u8]]| -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(part);
        }
        out
    };
    type RecordCase = (&'static str, Vec<u8>, i32, u8, (i32, i32, u8));
    let cases: Vec<RecordCase> = vec![
        ("aligned", join(&[&ad, &ad]), 0, 0, (210, 0, 0x17)),
        ("cut", join(&[&ad, &ad[..50]]), 0, 0, (105, 55, 0x17)),
        (
            "carried data",
            join(&[&ad[60..], &ad]),
            45,
            0x17,
            (150, 0, 0x17),
        ),
        (
            "carried data, cut",
            join(&[&ad[60..], &ad[..50]]),
            45,
            0x17,
            (45, 55, 0x17),
        ),
        (
            "carried handshake",
            join(&[&hs[60..], &ad]),
            45,
            0x16,
            (0, 0, 0x17),
        ),
        (
            "inside a record",
            ad[..50].to_vec(),
            80,
            0x17,
            (0, 30, 0x17),
        ),
        ("handshake", join(&[&hs, &ad]), 0, 0, (0, 0, 0x17)),
        ("cut header", join(&[&ad, &ad[..3]]), 0, 0, (105, -1, 0)),
        (
            "not tls",
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            0,
            0,
            (0, -1, 0),
        ),
        ("empty", Vec::new(), 0, 0, (0, 0, 0)),
        ("empty skip", Vec::new(), 7, 0x17, (0, 7, 0x17)),
    ];
    for (name, data, skip, typ, expected) in cases {
        let buffers = data
            .chunks(BUFFER_SIZE)
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>();
        assert_eq!(tls_record_end(&buffers, skip, typ), expected, "case {name}");
        let refs: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
        assert_eq!(tls_record_end(&refs, skip, typ), expected, "refs {name}");
    }
}

#[test]
fn reshape_multi_buffer_matches_go() {
    let small = vec![vec![1u8; 100], vec![2u8; 8170]];
    assert_eq!(reshape_multi_buffer(small.clone()), small);

    let mut no_marker = vec![0u8; 8192];
    no_marker[0] = 0x16;
    let reshaped = reshape_multi_buffer(vec![no_marker.clone()]);
    assert_eq!(reshaped.len(), 2);
    assert_eq!(reshaped[0].len(), BUFFER_SIZE / 2);
    assert_eq!(reshaped[1].len(), BUFFER_SIZE - BUFFER_SIZE / 2);
    assert_eq!(reshaped.concat(), no_marker);

    let mut marker_100 = vec![0u8; 8192];
    marker_100[100..103].copy_from_slice(&[0x17, 0x03, 0x03]);
    let reshaped = reshape_multi_buffer(vec![marker_100.clone()]);
    assert_eq!(
        reshaped.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![100, 8092]
    );
    assert_eq!(reshaped.concat(), marker_100);

    let mut marker_10 = vec![0u8; 8192];
    marker_10[10..13].copy_from_slice(&[0x17, 0x03, 0x03]);
    let reshaped = reshape_multi_buffer(vec![marker_10]);
    assert_eq!(
        reshaped.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![4096, 4096]
    );

    // Last occurrence wins when several markers are present.
    let mut two_markers = vec![0u8; 8192];
    two_markers[100..103].copy_from_slice(&[0x17, 0x03, 0x03]);
    two_markers[500..503].copy_from_slice(&[0x17, 0x03, 0x03]);
    let reshaped = reshape_multi_buffer(vec![two_markers]);
    assert_eq!(
        reshaped.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![500, 7692]
    );

    let threshold = vec![0u8; BUFFER_SIZE - PADDING_OVERHEAD];
    let reshaped = reshape_multi_buffer(vec![threshold]);
    assert_eq!(
        reshaped.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![4096, 4075]
    );

    let multi = vec![vec![0xaa; 10], vec![0xbb; 8192], vec![0xcc; 10]];
    let reshaped = reshape_multi_buffer(multi.clone());
    assert_eq!(reshaped.len(), 4);
    assert_eq!(reshaped[0], multi[0]);
    assert_eq!(reshaped[3], multi[2]);
}

#[test]
fn vision_writer_matches_go_back_to_back_records() {
    let up = {
        let mut stream = tls_record(0x14, 1, 0x10);
        stream.extend(tls_record(0x17, 53, 0x20));
        for i in 0u8..8 {
            stream.extend(tls_record(0x17, 16401, i));
        }
        stream
    };
    let down = {
        let mut stream = tls_record(0x16, 1679, 0x30);
        for i in 0u8..8 {
            stream.extend(tls_record(0x17, 16401, i.wrapping_add(10)));
        }
        stream
    };
    let cases: Vec<(&str, &[u8], Vec<usize>, usize)> = vec![
        ("upload, first batch ends on boundary", &up, vec![64], 64),
        ("upload, 8 KiB first batch", &up, vec![8192], 64),
        ("upload, boundary inside short batch", &up, vec![100], 64),
        (
            "download, records cut by every batch",
            &down,
            vec![1684, 8192, 16384],
            1684 + 16406,
        ),
        (
            "download, 64 KiB batches",
            &down,
            vec![1684],
            1684 + 3 * 16406,
        ),
    ];
    for (name, stream, batches, want) in cases {
        let mut state = TrafficState::new(UUID);
        state.number_of_packet_to_filter = 0;
        state.is_tls = true;
        state.is_tls12_or_above = true;
        state.enable_xtls = true;
        let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
        let mut rng = ScriptedRng::repeating(0x01);
        let mut padded_blocks: Vec<Vec<u8>> = Vec::new();
        let mut raw_written: Vec<u8> = Vec::new();
        let mut direct_mode = false;
        let mut offset = 0usize;
        let mut batch_index = 0usize;
        while offset < stream.len() {
            let n = batches
                .get(batch_index)
                .copied()
                .unwrap_or(65536)
                .min(stream.len() - offset);
            let chunk = &stream[offset..offset + n];
            let buffers: Vec<Vec<u8>> = chunk.chunks(BUFFER_SIZE).map(<[u8]>::to_vec).collect();
            let plan: WriterPlan = writer
                .plan_write(&mut state, true, &buffers, &mut rng)
                .unwrap();
            if plan.switch_before_blocks {
                direct_mode = true;
            }
            for block in &plan.blocks {
                if direct_mode {
                    raw_written.extend_from_slice(block);
                } else {
                    padded_blocks.push(block.clone());
                }
            }
            if !plan.raw_tail.is_empty() {
                direct_mode = true;
                for block in &plan.raw_tail {
                    raw_written.extend_from_slice(block);
                }
            }
            if plan.direct_copy {
                direct_mode = true;
            }
            offset += n;
            batch_index += 1;
        }

        let mut reader = TrafficState::new(UUID);
        let mut content = Vec::new();
        for block in &padded_blocks {
            let output = xtls_unpadding(&mut reader, block, true);
            content.extend_from_slice(&output.content);
        }
        assert_eq!(
            reader.inbound.current_command,
            i32::from(PaddingCommand::Direct.as_u8()),
            "{name}: padding did not end with Direct"
        );
        assert_eq!(content.len(), want, "{name}: padding end position");
        let mut combined = content.clone();
        combined.extend_from_slice(&raw_written);
        assert_eq!(combined, stream, "{name}: bytes do not match stream");
        assert!(
            finish_unpadding(&mut reader, true)
                .unwrap()
                .content
                .is_empty()
        );
    }
}

#[test]
fn vision_writer_empty_padding_marker_and_plain_non_tls_end() {
    let mut state = TrafficState::new(UUID);
    let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
    let mut rng = ScriptedRng::repeating(0x01);
    let empty_plan = writer
        .plan_empty_padding(&mut state, true, &mut rng)
        .unwrap();
    assert!(!empty_plan.switch_before_blocks);
    assert!(!empty_plan.direct_copy);
    assert_eq!(empty_plan.blocks.len(), 1);
    assert!(empty_plan.raw_tail.is_empty());
    assert_eq!(&empty_plan.blocks[0][..16], &UUID);
    assert_eq!(empty_plan.blocks[0][16], 0x00);
    assert_eq!(&empty_plan.blocks[0][17..21], &[0x00, 0x00, 0x04, 0x85]);
    assert_eq!(empty_plan.blocks[0].len(), 1178);
    assert!(state.outbound.is_padding);
    assert!(writer.write_once_user_uuid().is_none());
    assert!(!writer.direct_active());

    // Next write has no UUID prefix and still uses Continue because header
    // filtering has not finished; both blocks decode to "hello".
    let plan = writer
        .plan_write(&mut state, true, &[b"hello".to_vec()], &mut rng)
        .unwrap();
    assert_eq!(plan.blocks.len(), 1);
    assert_eq!(plan.blocks[0][0], PaddingCommand::Continue.as_u8());
    assert!(!plan.blocks[0].starts_with(&UUID));
    let mut reader = TrafficState::new(UUID);
    let first = xtls_unpadding(&mut reader, &empty_plan.blocks[0], true);
    assert!(first.content.is_empty());
    assert_eq!(first.events, vec![UnpadEvent::Continue]);
    let second = xtls_unpadding(&mut reader, &plan.blocks[0], true);
    assert_eq!(second.content, b"hello");
    assert_eq!(second.events, vec![UnpadEvent::Continue]);

    // Plain non-TLS data ends padding early once the filter budget drops to 1,
    // with Go's break leaving later buffers of the same batch raw.
    let mut state = TrafficState::new(UUID);
    state.number_of_packet_to_filter = 2;
    let mut writer = VisionWriter::new(&state, TestSeed::new([16, 8, 16, 8]));
    let plan = writer
        .plan_write(
            &mut state,
            true,
            &[b"hello".to_vec(), b"world".to_vec()],
            &mut rng,
        )
        .unwrap();
    assert_eq!(plan.blocks.len(), 2);
    assert_eq!(plan.blocks[0][0], 0x00); // UUID at start
    assert_eq!(plan.blocks[0][16], PaddingCommand::End.as_u8());
    assert_eq!(plan.blocks[1], b"world");
    assert!(!state.outbound.is_padding);
    assert!(!plan.direct_copy);
    assert!(!plan.switch_before_blocks);
    let mut reader = TrafficState::new(UUID);
    let mut decoded = Vec::new();
    for block in &plan.blocks {
        decoded.extend(xtls_unpadding(&mut reader, block, true).content);
    }
    assert_eq!(decoded, b"helloworld");
    let raw_plan = writer
        .plan_write(&mut state, true, &[b"more".to_vec()], &mut rng)
        .unwrap();
    assert_eq!(raw_plan.blocks, vec![b"more".to_vec()]);
    assert!(!raw_plan.direct_copy);
}

#[test]
fn vision_writer_tls13_sequence_continue_to_direct_and_direction_flags() {
    let mut state = TrafficState::new(UUID);
    let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
    let mut rng = ScriptedRng::repeating(0x01);

    let client_hello = tls12_client();
    let server_hello = tls13_server_aes();
    let app_data = tls_record(0x17, 40, 0x55);

    let plan1 = writer
        .plan_write(
            &mut state,
            true,
            std::slice::from_ref(&client_hello),
            &mut rng,
        )
        .unwrap();
    assert_eq!(plan1.blocks.len(), 1);
    assert_eq!(plan1.blocks[0][0], PaddingCommand::Continue.as_u8());
    assert_eq!(&plan1.blocks[0][..16], &UUID);
    assert!(state.outbound.is_padding);
    assert!(state.is_tls);
    assert!(!state.is_tls12_or_above);
    assert_eq!(state.number_of_packet_to_filter, 7);
    assert_eq!(writer.record_remaining(), 0);
    assert_eq!(writer.record_type(), 0x16);
    assert!(writer.write_once_user_uuid().is_none());

    let plan2 = writer
        .plan_write(
            &mut state,
            true,
            std::slice::from_ref(&server_hello),
            &mut rng,
        )
        .unwrap();
    assert_eq!(plan2.blocks.len(), 1);
    assert_eq!(plan2.blocks[0][0], PaddingCommand::Continue.as_u8());
    assert_ne!(&plan2.blocks[0][..16], &UUID);
    assert!(state.outbound.is_padding);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert_eq!(state.cipher, 0x1301);
    assert_eq!(state.number_of_packet_to_filter, 0);
    assert_eq!(writer.record_remaining(), 0);
    assert_eq!(writer.record_type(), 0x16);

    let plan3 = writer
        .plan_write(&mut state, true, std::slice::from_ref(&app_data), &mut rng)
        .unwrap();
    assert_eq!(plan3.blocks.len(), 1);
    assert_eq!(plan3.blocks[0][0], PaddingCommand::Direct.as_u8());
    // Go rewrites the first buffer at the record boundary and keeps the rest
    // for the raw writer.
    assert!(!state.outbound.is_padding);
    assert!(state.outbound.uplink_writer_direct_copy);
    assert!(plan3.direct_copy);
    assert!(!plan3.switch_before_blocks);
    assert!(plan3.raw_tail.is_empty());
    assert!(writer.direct_active());

    let plan4 = writer
        .plan_write(&mut state, true, &[b"direct".to_vec()], &mut rng)
        .unwrap();
    assert!(plan4.switch_before_blocks);
    assert!(plan4.direct_copy);
    assert_eq!(plan4.blocks, vec![b"direct".to_vec()]);
    assert!(plan4.raw_tail.is_empty());
    assert!(!state.outbound.uplink_writer_direct_copy);

    // The padded prefix decodes to the original three records and ends with
    // Direct.
    let mut reader = TrafficState::new(UUID);
    let mut decoded = Vec::new();
    let mut events = Vec::new();
    for plan in [&plan1, &plan2, &plan3] {
        for block in &plan.blocks {
            let output = xtls_unpadding(&mut reader, block, true);
            decoded.extend(output.content);
            events.extend(output.events);
        }
    }
    let mut expected = client_hello;
    expected.extend(server_hello);
    expected.extend(app_data);
    assert_eq!(decoded, expected);
    assert_eq!(
        events,
        vec![
            UnpadEvent::Continue,
            UnpadEvent::Continue,
            UnpadEvent::SwitchToDirect
        ]
    );
    assert!(reader.inbound.uplink_reader_direct_copy);
    assert!(
        finish_unpadding(&mut reader, true)
            .unwrap()
            .content
            .is_empty()
    );

    // is_uplink=false uses Inbound writer fields instead.
    let mut state = TrafficState::new(UUID);
    state.number_of_packet_to_filter = 0;
    state.is_tls = true;
    state.is_tls12_or_above = true;
    state.enable_xtls = true;
    let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
    let app_data = tls_record(0x17, 20, 0x11);
    let plan = writer
        .plan_write(&mut state, false, &[app_data], &mut rng)
        .unwrap();
    assert!(!state.inbound.is_padding);
    assert!(state.inbound.downlink_writer_direct_copy);
    assert!(plan.direct_copy);
    assert!(state.outbound.is_padding);
    assert!(!state.outbound.uplink_writer_direct_copy);
}

#[test]
fn vision_writer_tls12_end_keeps_writer_and_raw_tail_in_same_writer() {
    let mut state = TrafficState::new(UUID);
    let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
    let mut rng = ScriptedRng::repeating(0x01);
    let tls12_server = synth_server_hello(0xc02f, false, 32);
    let app = tls_record(0x17, 10, 0x77);
    let mut combined = app.clone();
    combined.extend_from_slice(b"TAIL");

    let plan1 = writer
        .plan_write(
            &mut state,
            true,
            std::slice::from_ref(&tls12_server),
            &mut rng,
        )
        .unwrap();
    assert_eq!(plan1.blocks.len(), 1);
    assert_eq!(plan1.blocks[0][0], PaddingCommand::Continue.as_u8());
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(!state.enable_xtls);
    assert_eq!(state.number_of_packet_to_filter, 0);

    let plan2 = writer
        .plan_write(&mut state, true, &[combined.clone()], &mut rng)
        .unwrap();
    assert_eq!(plan2.blocks.len(), 2);
    // First block carries the 15-byte application record with End; the
    // remaining TAIL stays raw and is written through the same writer.
    assert!(plan2.blocks[1] == b"TAIL");
    assert!(!plan2.direct_copy);
    assert!(plan2.raw_tail.is_empty());
    assert!(!state.outbound.is_padding);
    assert!(!state.outbound.uplink_writer_direct_copy);
    // Decode both padded writes: Continue, End, then raw tail.
    let mut reader = TrafficState::new(UUID);
    let mut decoded = Vec::new();
    let mut events = Vec::new();
    for block in [&plan1.blocks[0], &plan2.blocks[0], &plan2.blocks[1]] {
        let output = xtls_unpadding(&mut reader, block, true);
        decoded.extend(output.content);
        events.extend(output.events);
    }
    let mut expected = tls12_server;
    expected.extend_from_slice(&combined);
    assert_eq!(decoded, expected);
    assert_eq!(events, vec![UnpadEvent::Continue, UnpadEvent::End]);
    let _ = app;
}

#[test]
fn vision_writer_transactional_on_rng_error() {
    let mut state = TrafficState::new(UUID);
    let before = state.clone();
    let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
    let mut rng = ScriptedRng::failing();
    let result = writer.plan_write(&mut state, true, &[b"hello".to_vec()], &mut rng);
    assert!(matches!(result, Err(VisionError::RandomSource)));
    assert_eq!(state, before);
    assert_eq!(writer.write_once_user_uuid(), Some(UUID));
    assert_eq!(writer.record_remaining(), 0);
    assert!(!writer.direct_active());
}

#[test]
fn os_random_padding_smoke() {
    let mut slot = Some(UUID);
    let mut rng = xrustcore_proxy::vless::vision::OsRandom;
    let block = xtls_padding(
        b"smoke",
        PaddingCommand::Continue,
        Some(&mut slot),
        true,
        &TestSeed::DEFAULT,
        &mut rng,
    )
    .unwrap();
    assert_eq!(&block[..16], &UUID);
    assert_eq!(block[16], PaddingCommand::Continue.as_u8());
    assert_eq!(&block[17..19], &[0, 5]);
    let padding_len = usize::from(u16::from_be_bytes([block[19], block[20]]));
    assert!(padding_len <= 8171 - 5);
    assert_eq!(block.len(), 21 + 5 + padding_len);
    let mut reader = TrafficState::new(UUID);
    let output = xtls_unpadding(&mut reader, &block, true);
    assert_eq!(output.content, b"smoke");
    assert_eq!(output.events, vec![UnpadEvent::Continue]);
}

#[test]
fn traffic_state_from_uuid_and_defaults() {
    let uuid = Uuid::from_bytes(UUID);
    let state = TrafficState::from(uuid);
    assert_eq!(state.user_uuid, UUID);
    assert_eq!(state.number_of_packet_to_filter, NUMBER_OF_PACKET_TO_FILTER);
    assert_eq!(state.remaining_server_hello, -1);
    assert!(state.inbound.within_padding_buffers);
    assert!(state.outbound.within_padding_buffers);
    assert!(state.inbound.is_padding);
    assert!(state.outbound.is_padding);
    assert!(!state.reader_direct_copy(true));
    assert!(!state.writer_direct_copy(false));
    let default = TrafficState::default();
    assert_eq!(default.user_uuid, [0u8; 16]);
}
