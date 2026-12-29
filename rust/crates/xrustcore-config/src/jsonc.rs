//! JSONC comment stripping compatible with Go `infra/conf/json`.
//!
//! Supported comment forms:
//! - `// ...` to end of line (Java/JavaScript style);
//! - `/* ... */` block comments;
//! - `# ...` to end of line (Python style).
//!
//! Comments inside double- or single-quoted strings are preserved, including
//! escaped quotes and backslashes. `#` inside a string (for example a CSS
//! color such as `"#fff"`) is never treated as a comment. Unlike the Go
//! streaming reader, unterminated block comments and unterminated strings are
//! reported as errors instead of silently truncating the configuration.

use crate::error::{JsoncError, JsoncErrorKind, TextLocation};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Content,
    Escape,
    DoubleQuote,
    DoubleQuoteEscape,
    SingleQuote,
    SingleQuoteEscape,
    Comment,
    Slash,
    MultilineComment,
    MultilineCommentStar,
}

/// Removes `//`, `/* ... */` and `#` comments from JSONC input.
///
/// Newlines inside comments are kept so line numbers of the remaining JSON
/// stay aligned with the original file. Columns are reported as one-based byte
/// offsets, matching the Go comment reader's error arithmetic.
pub fn strip_comments(input: &[u8]) -> Result<Vec<u8>, JsoncError> {
    let mut output = Vec::with_capacity(input.len());
    let mut state = State::Content;
    let mut delimiter_start = TextLocation::NONE;
    let mut comment_start = TextLocation::NONE;
    let mut line = 1usize;
    let mut column = 1usize;

    for &byte in input {
        let here = TextLocation::new(line, column);
        match state {
            State::Content => match byte {
                b'"' => {
                    output.push(byte);
                    state = State::DoubleQuote;
                    delimiter_start = here;
                }
                b'\'' => {
                    output.push(byte);
                    state = State::SingleQuote;
                    delimiter_start = here;
                }
                b'\\' => {
                    // Go's reader buffers the backslash until the next byte.
                    state = State::Escape;
                }
                b'#' => {
                    state = State::Comment;
                }
                b'/' => {
                    state = State::Slash;
                    comment_start = here;
                }
                _ => output.push(byte),
            },
            State::Escape => {
                output.push(b'\\');
                output.push(byte);
                state = State::Content;
            }
            State::DoubleQuote => match byte {
                b'"' => {
                    output.push(byte);
                    state = State::Content;
                }
                b'\\' => state = State::DoubleQuoteEscape,
                _ => output.push(byte),
            },
            State::DoubleQuoteEscape => {
                output.push(b'\\');
                output.push(byte);
                state = State::DoubleQuote;
            }
            State::SingleQuote => match byte {
                b'\'' => {
                    output.push(byte);
                    state = State::Content;
                }
                b'\\' => state = State::SingleQuoteEscape,
                _ => output.push(byte),
            },
            State::SingleQuoteEscape => {
                output.push(b'\\');
                output.push(byte);
                state = State::SingleQuote;
            }
            State::Comment => {
                if byte == b'\n' {
                    output.push(byte);
                    state = State::Content;
                }
            }
            State::Slash => match byte {
                b'/' => state = State::Comment,
                b'*' => state = State::MultilineComment,
                _ => {
                    // Go appends the pending slash and the current byte for a
                    // non-comment slash; return to content state afterwards.
                    output.push(b'/');
                    output.push(byte);
                    state = State::Content;
                }
            },
            State::MultilineComment => match byte {
                b'*' => state = State::MultilineCommentStar,
                b'\n' => output.push(byte),
                _ => {}
            },
            State::MultilineCommentStar => match byte {
                b'/' => state = State::Content,
                b'*' => {}
                b'\n' => {
                    output.push(byte);
                    state = State::MultilineComment;
                }
                _ => state = State::MultilineComment,
            },
        }

        if byte == b'\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }

    match state {
        State::MultilineComment | State::MultilineCommentStar => Err(JsoncError {
            kind: JsoncErrorKind::UnterminatedBlockComment,
            location: comment_start,
        }),
        State::DoubleQuote | State::DoubleQuoteEscape => Err(JsoncError {
            kind: JsoncErrorKind::UnterminatedDoubleQuotedString,
            location: delimiter_start,
        }),
        State::SingleQuote | State::SingleQuoteEscape => Err(JsoncError {
            kind: JsoncErrorKind::UnterminatedSingleQuotedString,
            location: delimiter_start,
        }),
        // Match Go's reader for pending bytes at EOF: a lone slash or a
        // backslash outside a string is dropped. A freshline-less `#`/`//`
        // comment simply ends at EOF.
        State::Escape | State::Slash | State::Content | State::Comment => Ok(output),
    }
}

#[cfg(test)]
mod tests {
    use super::strip_comments;
    use crate::error::{JsoncError, JsoncErrorKind, TextLocation};

    fn strip(input: &str) -> Result<String, JsoncError> {
        strip_comments(input.as_bytes()).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    #[test]
    fn matches_go_reader_test_cases() {
        let cases = [
            (
                "\ncontent #comment 1\n#comment 2\ncontent 2",
                "\ncontent \n\ncontent 2",
            ),
            ("content", "content"),
            (" ", " "),
            ("con/*abcd*/tent", "content"),
            (
                "\ntext // adlkhdf /*\n//comment adfkj\ntext 2*/",
                "\ntext \n\ntext 2*",
            ),
            ("\"//\"content", "\"//\"content"),
            ("abcd'//'abcd", "abcd'//'abcd"),
            ("\"\\\"\"", "\"\\\"\""),
            ("\\\"/*abcd*/\\\"", "\\\"\\\""),
        ];
        for (input, expected) in cases {
            assert_eq!(strip(input).as_deref(), Ok(expected), "input={input:?}");
        }
    }

    #[test]
    fn matches_go_reader_multichunk_cases() {
        // From TestReader1: these inputs exercise escape sequences that used to
        // cross the Go reader's 8-byte buffer boundary.
        let cases = [
            (
                "loooooooooooooooooooooooooooooooooooooooog",
                "loooooooooooooooooooooooooooooooooooooooog",
            ),
            (
                "{\"t\": \"\\/testlooooooooooooooooooooooooooooong\"}",
                "{\"t\": \"\\/testlooooooooooooooooooooooooooooong\"}",
            ),
            ("{\"t\": \"\\/test\"}", "{\"t\": \"\\/test\"}"),
            ("\"\\// fake comment\"", "\"\\// fake comment\""),
            ("\"\\/\\/\\/\\/\\/\"", "\"\\/\\/\\/\\/\\/\""),
        ];
        for (input, expected) in cases {
            assert_eq!(strip(input).as_deref(), Ok(expected), "input={input:?}");
        }
    }

    #[test]
    fn preserves_comment_markers_inside_strings() {
        assert_eq!(
            strip(r##"{"color":"#ff00aa","url":"https://example.test/a//b","hash":"# not"}"##)
                .as_deref(),
            Ok(r##"{"color":"#ff00aa","url":"https://example.test/a//b","hash":"# not"}"##)
        );
        assert_eq!(
            strip(r#"{"path":"a/*b*/c","quoted":"\"// still string\""}"#).as_deref(),
            Ok(r#"{"path":"a/*b*/c","quoted":"\"// still string\""}"#)
        );
        assert_eq!(
            strip("'# not a comment // either'").as_deref(),
            Ok("'# not a comment // either'")
        );
    }

    #[test]
    fn handles_escaped_backslashes_before_closing_quote() {
        // "a\\" ends the string at the final quote, so the following comment
        // is stripped.
        let input = r#"{"a":"back\\\\"} // trailing"#;
        assert_eq!(strip(input).as_deref(), Ok(r#"{"a":"back\\\\"} "#));
        let input = "\"a\\\\\"#comment";
        assert_eq!(strip(input).as_deref(), Ok("\"a\\\\\""));
    }

    #[test]
    fn strips_all_comment_styles_and_keeps_newlines() {
        let input = "a # one\r\nb // two\nc /* three\nfour */ d";
        assert_eq!(strip(input).as_deref(), Ok("a \nb \nc \n d"));
        assert_eq!(strip("# no newline at eof").as_deref(), Ok(""));
        assert_eq!(strip("// no newline at eof").as_deref(), Ok(""));
        assert_eq!(strip("a/* * / ** * */b").as_deref(), Ok("ab"));
    }

    #[test]
    fn reports_unterminated_block_comment_with_start_location() {
        assert_eq!(
            strip("{\n  \"a\": 1, /* comment\nstill open"),
            Err(JsoncError {
                kind: JsoncErrorKind::UnterminatedBlockComment,
                location: TextLocation::new(2, 11),
            })
        );
        assert_eq!(
            strip("/**\n/"),
            Err(JsoncError {
                kind: JsoncErrorKind::UnterminatedBlockComment,
                location: TextLocation::new(1, 1),
            })
        );
    }

    #[test]
    fn reports_unterminated_strings_with_opening_quote_location() {
        assert_eq!(
            strip("{\n  \"a\": \"open\n"),
            Err(JsoncError {
                kind: JsoncErrorKind::UnterminatedDoubleQuotedString,
                location: TextLocation::new(2, 8),
            })
        );
        assert_eq!(
            strip("{\n  \"a\": \"open\\\""),
            Err(JsoncError {
                kind: JsoncErrorKind::UnterminatedDoubleQuotedString,
                location: TextLocation::new(2, 8),
            })
        );
        assert_eq!(
            strip("x = 'open"),
            Err(JsoncError {
                kind: JsoncErrorKind::UnterminatedSingleQuotedString,
                location: TextLocation::new(1, 5),
            })
        );
    }

    #[test]
    fn keeps_non_utf8_bytes_intact_while_stripping() {
        let input = b"\xff\xfe /*x*/ abc";
        assert_eq!(strip_comments(input).as_deref(), Ok(&b"\xff\xfe  abc"[..]));
    }

    #[test]
    fn handles_lone_slash_and_backslash_edges() {
        // A slash that does not start a comment is preserved. (The Go reader
        // has a state-machine bug where following bytes gain extra slashes;
        // the Rust implementation returns to content state.)
        assert_eq!(strip("a/b/c").as_deref(), Ok("a/b/c"));
        // Matches Go's reader for a pending slash/backslash at EOF.
        assert_eq!(strip("abc/").as_deref(), Ok("abc"));
        assert_eq!(strip("abc\\").as_deref(), Ok("abc"));
        assert!(strip("\"abc\\").is_err());
    }

    #[test]
    fn fuzz_like_inputs_never_panic() {
        let alphabet: &[u8] = b"/*#\"'\\\n\rabc123{}[],: ";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for case in 0..4000usize {
            let len = (next() as usize) % 80;
            let mut input = Vec::with_capacity(len);
            for _ in 0..len {
                let index = (next() as usize) % alphabet.len();
                input.push(alphabet[index]);
            }
            // Also exercise JSON parsing on whatever the stripper accepts.
            match strip_comments(&input) {
                Ok(stripped) => {
                    let _ = serde_json::from_slice::<serde_json::Value>(&stripped);
                }
                Err(error) => {
                    assert!(
                        !error.location.is_none(),
                        "case {case} error without location"
                    );
                }
            }
        }
    }
}
