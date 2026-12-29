use xrustcore_util::base64::{
    GZIP_PREFIX, STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD, XrayDecodeError,
    decode_xray, encode_xray,
};

#[test]
fn rfc4648_padding_and_alphabets() {
    for (data, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(STANDARD.encode(data.as_bytes()), encoded);
        assert_eq!(STANDARD.decode(encoded).unwrap(), data.as_bytes());
    }
    for (codec, encoded) in [
        (&STANDARD, "+/8="),
        (&STANDARD_NO_PAD, "+/8"),
        (&URL_SAFE, "-_8="),
        (&URL_SAFE_NO_PAD, "-_8"),
    ] {
        assert_eq!(codec.encode(&[0xfb, 0xff]), encoded);
        assert_eq!(codec.decode(encoded).unwrap(), [0xfb, 0xff]);
        assert_eq!(codec.decode("").unwrap(), []);
    }
}

#[test]
fn go_ignores_line_breaks_and_unused_bits_but_checks_alphabet_and_padding() {
    assert_eq!(STANDARD.decode("e\rB=\n=").unwrap(), b"x");
    for invalid in [
        "A", "A===", "A$==", "Zg=", "Zg", "Zg===", "Z g==", "-_8=", "é",
    ] {
        assert!(STANDARD.decode(invalid).is_err(), "{invalid}");
    }
    assert!(URL_SAFE.decode("+/8=").is_err());
    assert!(URL_SAFE_NO_PAD.decode("-_8=").is_err());
    assert!(STANDARD_NO_PAD.decode("Zg==").is_err());
    assert!(STANDARD_NO_PAD.decode("Z").is_err());
}

#[test]
fn xray_accepts_go_gzip_with_or_without_a_prefix_and_multiple_members() {
    // `printf x | xray base64 encode -gzip -`, without its prefix.
    let payload = "H4sIAAAAAAAC/6oADACDFtyMAQAAAA==";
    for (input, force) in [
        (payload, true),
        (&format!("base64:{payload}"), true),
        (&format!("{GZIP_PREFIX}{payload}"), false),
        (&format!("{GZIP_PREFIX}{payload}"), true),
    ] {
        assert_eq!(decode_xray(input, force, 1).unwrap(), b"x");
    }
    let mut bytes = STANDARD.decode(payload).unwrap().repeat(2);
    let two = STANDARD.encode(&bytes);
    assert_eq!(decode_xray(&two, true, 2).unwrap(), b"xx");
    assert!(matches!(
        decode_xray(&two, true, 1),
        Err(XrayDecodeError::TooLarge(1))
    ));
    bytes.pop();
    assert!(matches!(
        decode_xray(&STANDARD.encode(&bytes), true, 2),
        Err(XrayDecodeError::Gzip(_))
    ));
}

#[test]
fn xray_decode_rejects_bad_base64_gzip_and_oversized_data() {
    assert!(matches!(
        decode_xray("base64:!", false, 32),
        Err(XrayDecodeError::Base64(_))
    ));
    for value in [
        "base64+gzip:",
        "base64+gzip:eA==",
        "base64+gzip:SGVsbG8gd29ybGQ=",
    ] {
        assert!(matches!(
            decode_xray(value, false, 32),
            Err(XrayDecodeError::Gzip(_))
        ));
    }
    for gzip in [false, true] {
        let value = encode_xray(&[0; 8192], gzip).unwrap();
        assert!(matches!(
            decode_xray(&value, false, 32),
            Err(XrayDecodeError::TooLarge(32))
        ));
    }
}

#[test]
fn empty_and_large_binary_data_round_trip() {
    let large: Vec<_> = (0..=255u8).cycle().take((1 << 20) + 1).collect();
    for data in [&[][..], large.as_slice()] {
        for codec in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            assert_eq!(codec.decode(&codec.encode(data)).unwrap(), data);
        }
        for gzip in [false, true] {
            let encoded = encode_xray(data, gzip).unwrap();
            if gzip {
                let stream = STANDARD
                    .decode(encoded.strip_prefix(GZIP_PREFIX).unwrap())
                    .unwrap();
                assert_eq!(&stream[..3], &[0x1f, 0x8b, 8]);
                assert_eq!(stream[8], 2, "XFL must indicate highest compression");
            }
            assert_eq!(decode_xray(&encoded, false, data.len()).unwrap(), data);
        }
    }
}
