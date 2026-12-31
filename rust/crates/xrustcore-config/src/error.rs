//! Error types for configuration loading, parsing, and merging.

use std::fmt;

use thiserror::Error;

use crate::format::ConfigFormat;

/// One-based text position (line and byte column) in a configuration input.
///
/// Columns count bytes, matching the Go Xray JSON comment reader error
/// reporting. A location with no coordinates prints as an empty string so it
/// can be embedded directly in error messages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextLocation {
    /// One-based line number.
    pub line: Option<usize>,
    /// One-based byte column.
    pub column: Option<usize>,
}

impl TextLocation {
    /// No location information available.
    pub const NONE: Self = Self {
        line: None,
        column: None,
    };

    /// Creates a location from one-based line and column numbers.
    pub const fn new(line: usize, column: usize) -> Self {
        Self {
            line: Some(line),
            column: Some(column),
        }
    }

    /// Returns `true` when neither line nor column is set.
    pub const fn is_none(&self) -> bool {
        self.line.is_none() && self.column.is_none()
    }
}

impl fmt::Display for TextLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(line), Some(column)) => write!(f, " at line {line} column {column}"),
            (Some(line), None) => write!(f, " at line {line}"),
            (None, Some(column)) => write!(f, " at column {column}"),
            (None, None) => Ok(()),
        }
    }
}

/// Why JSONC comment stripping rejected an input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsoncErrorKind {
    /// A `/* ... */` comment reached end of input without a closing `*/`.
    UnterminatedBlockComment,
    /// A double-quoted string reached end of input without a closing quote.
    UnterminatedDoubleQuotedString,
    /// A single-quoted string reached end of input without a closing quote.
    UnterminatedSingleQuotedString,
}

impl fmt::Display for JsoncErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnterminatedBlockComment => "unterminated block comment",
            Self::UnterminatedDoubleQuotedString => "unterminated double-quoted string",
            Self::UnterminatedSingleQuotedString => "unterminated single-quoted string",
        })
    }
}

/// Error returned by [`crate::strip_comments`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("{kind}{location}")]
pub struct JsoncError {
    /// What was left unterminated.
    pub kind: JsoncErrorKind,
    /// Location where the unterminated construct started.
    pub location: TextLocation,
}

/// Top-level error for all configuration operations.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read a configuration file or stream.
    #[error("failed to read config from {path}: {error}")]
    Read {
        /// File path or stream name.
        path: String,
        /// Underlying I/O error.
        #[source]
        error: std::io::Error,
    },

    /// Failed to fetch a remote HTTP(S) or Unix-socket configuration source.
    #[error("failed to fetch config from {origin}: {message}")]
    Remote {
        /// Original source spelling (URL or Unix-socket target).
        origin: String,
        /// Go-like remote loader error chain.
        message: String,
    },

    /// A regular configuration file has an extension Xray does not recognize.
    #[error("unsupported config file extension: {path}")]
    UnsupportedFileExtension {
        /// File path that failed validation.
        path: String,
    },

    /// Format auto-detection failed for a source.
    #[error("unable to determine config format for {origin}")]
    UnknownFormat {
        /// Source path or stream name.
        origin: String,
    },

    /// More than one protobuf configuration file was supplied to a single load.
    #[error("only one protobuf config file is allowed, got {count} config files")]
    MultipleProtobufFiles {
        /// Number of configuration sources supplied.
        count: usize,
    },

    /// A protobuf source was passed to the text merging entry point.
    #[error("unsupported config format for merging: {format} ({origin})")]
    UnsupportedFormatForMerging {
        /// Rejected format.
        format: ConfigFormat,
        /// Source name.
        origin: String,
    },

    /// JSONC comment stripping failed.
    #[error("failed to strip JSON comments from {origin}: {error}")]
    JsonComments {
        /// Source path or stream name.
        origin: String,
        /// Stripper error with location.
        #[source]
        error: JsoncError,
    },

    /// The selected format decoder rejected the input.
    #[error("failed to parse {format} config from {origin}{location}: {message}")]
    Parse {
        /// Format whose decoder produced the error.
        format: ConfigFormat,
        /// Source path or stream name.
        origin: String,
        /// Text location, when known.
        location: TextLocation,
        /// Position used by the Go decoder if different from the parser span.
        go_location: Option<TextLocation>,
        /// Decoder error message.
        message: String,
    },

    /// The typed text schema rejected the input or its YAML/TOML JSON conversion.
    #[error("failed to decode config from {origin}{location}: {message}")]
    JsonDecode {
        /// Name of the original source.
        origin: String,
        /// Position in the decoded JSON, if the Go decoder reports one.
        location: TextLocation,
        /// Underlying JSON decode diagnostic.
        message: String,
    },

    /// YAML input contained more than one document.
    #[error("expected a single YAML document in {origin}")]
    MultipleYamlDocuments {
        /// Source path or stream name.
        origin: String,
    },

    /// The parsed document root is not a configuration object.
    #[error("config root in {origin} must be an object, found {found}")]
    InvalidRoot {
        /// Format that produced the document.
        format: ConfigFormat,
        /// Source path or stream name.
        origin: String,
        /// JSON type name of the actual root.
        found: &'static str,
    },

    /// Raw configuration tree merging failed.
    #[error("failed to merge config from {origin}: {message}")]
    Merge {
        /// Source name passed to `Override`.
        origin: String,
        /// Human-readable explanation.
        message: String,
    },

    /// Protobuf trees cannot be merged as raw JSON documents.
    #[error("protobuf config from {origin} cannot be merged")]
    ProtobufNotMergeable {
        /// Source name.
        origin: String,
    },

    /// Schema validation failed, including nested Xray builder context.
    #[error("{0}")]
    Schema(String),

    /// A protobuf decoder rejected the raw payload.
    #[error("failed to decode protobuf config from {origin}: {message}")]
    ProtobufDecode {
        /// Source name.
        origin: String,
        /// Decoder error message.
        message: String,
    },
}

impl ConfigError {
    /// Text position associated with this error, when available.
    pub fn location(&self) -> Option<TextLocation> {
        match self {
            Self::Parse { location, .. } | Self::JsonDecode { location, .. }
                if !location.is_none() =>
            {
                Some(*location)
            }
            Self::JsonComments { error, .. } => Some(error.location),
            _ => None,
        }
    }

    /// Source name associated with this error, when available.
    pub fn origin(&self) -> Option<&str> {
        match self {
            Self::Read { path, .. } => Some(path),
            Self::Remote { origin, .. }
            | Self::UnknownFormat { origin }
            | Self::UnsupportedFormatForMerging { origin, .. }
            | Self::JsonComments { origin, .. }
            | Self::Parse { origin, .. }
            | Self::JsonDecode { origin, .. }
            | Self::MultipleYamlDocuments { origin }
            | Self::InvalidRoot { origin, .. }
            | Self::Merge { origin, .. }
            | Self::ProtobufNotMergeable { origin }
            | Self::ProtobufDecode { origin, .. } => Some(origin),
            Self::UnsupportedFileExtension { path } => Some(path),
            Self::MultipleProtobufFiles { .. } | Self::Schema(_) => None,
        }
    }
}
