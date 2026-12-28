//! ar: static libraries and Debian packages, read forward from any reader
//! with GNU's and BSD's long names, and written with either.

/// Reads an archive one member at a time.
pub const Reader = @import("ar/Reader.zig");
/// Writes an archive one member at a time.
pub const Writer = @import("ar/Writer.zig");
