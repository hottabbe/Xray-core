use std::{io::ErrorKind, num::NonZeroUsize};

use xrustcore_buf::{MultiBuf, Pool};

#[test]
fn split_shares_payload_and_recycles_on_last_drop() {
    let pool = Pool::new(NonZeroUsize::new(16).unwrap(), 1);
    let mut buffer = pool.get_with_headroom(4).unwrap();
    buffer.extend_from_slice(b"world").unwrap();
    buffer.prepend(b"hey ").unwrap();
    let ptr = buffer.as_slice().as_ptr();
    let front = buffer.split_to(4);
    assert_eq!(front.as_slice(), b"hey ");
    assert_eq!(front.as_slice().as_ptr(), ptr);
    assert_eq!(buffer.as_slice().as_ptr(), ptr.wrapping_add(4));
    assert_eq!(
        buffer.extend_from_slice(b"!").unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert!(buffer.as_mut_slice().is_none());
    let frozen = front.freeze();
    assert_eq!(frozen.as_ref(), b"hey ");
    drop(buffer);

    let mut other = pool.get().unwrap();
    other.extend_from_slice(b"x").unwrap();
    assert_ne!(other.as_slice().as_ptr(), ptr);
    drop(frozen);

    let mut reused = pool.get().unwrap();
    assert!(reused.is_empty());
    reused.extend_from_slice(b"new").unwrap();
    assert_eq!(reused.as_slice(), b"new");
    assert_eq!(reused.as_slice().as_ptr(), ptr);
}

#[test]
fn split_off_bounds_the_windows() {
    let pool = Pool::new(NonZeroUsize::new(8).unwrap(), 1);
    assert!(pool.get_with_headroom(usize::MAX).is_err());
    let mut prefix = pool.get_with_headroom(2).unwrap();
    assert!(prefix.prepend(b"too long").is_err());
    assert!(prefix.extend_from_slice(b"too long").is_err());
    prefix.extend_from_slice(b"1234").unwrap();
    let suffix = prefix.split_off(2);
    assert_eq!(prefix.headroom(), 2);
    assert_eq!(prefix.tailroom(), 0);
    assert_eq!(suffix.headroom(), 0);
    assert_eq!(suffix.tailroom(), 2);
    drop(suffix);
    prefix.as_mut_slice().unwrap()[0] = b'x';
    assert!(prefix.split_off(usize::MAX).is_empty());
    assert!(prefix.split_to(0).is_empty());
    assert_eq!(prefix.split_to(usize::MAX).as_slice(), b"x2");
    prefix.advance(usize::MAX);
    assert!(prefix.is_empty());

    let oversized = Pool::new(NonZeroUsize::MAX, 0);
    assert!(oversized.get().is_err());
}

#[test]
fn multi_split_and_merge_at_every_boundary() {
    let pool = Pool::default();
    for (at, expected) in [
        (0, 0),
        (1, 1),
        (2, 2),
        (3, 3),
        (4, 4),
        (5, 5),
        (usize::MAX, 5),
    ] {
        let mut multi = MultiBuf::new();
        for bytes in [b"ab".as_slice(), b"", b"cde"] {
            let mut part = pool.get().unwrap();
            part.extend_from_slice(bytes).unwrap();
            multi.push(part);
        }
        assert_eq!(multi.len(), 5);
        assert_eq!(multi.iter().len(), 2);
        let (mut front, back) = multi.split_at(at);
        assert_eq!(front.len(), expected);
        assert_eq!(back.len(), 5 - expected);
        assert_eq!(
            front.iter().flatten().copied().collect::<Vec<_>>(),
            &b"abcde"[..expected]
        );
        front.merge(back);
        assert_eq!(front.len(), 5);
        assert_eq!(
            front.iter().flatten().copied().collect::<Vec<_>>(),
            b"abcde"
        );
    }
}
