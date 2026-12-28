//! zip: read through the central directory (`Archive`) or forward
//! (`Stream`), written by `Writer` and added to by `Append`; ZIP64, data
//! descriptors, Info-ZIP's fields, WinZip AES; methods through warp.

/// Reads an archive through its central directory.
pub const Archive = @import("zip/Archive.zig");
/// Reads an archive forward by its local headers.
pub const Stream = @import("zip/Stream.zig");
/// Writes an archive.
pub const Writer = @import("zip/Writer.zig");
/// Writes entries that are compressed side by side.
pub const Parallel = @import("zip/Parallel.zig");
/// Adds entries to an archive on disk.
pub const Append = @import("zip/Append.zig");
/// An entry as zip describes it.
pub const Record = @import("zip/Record.zig");
/// A compression method by zip's numbering.
pub const Method = @import("codec.zig").Method;
