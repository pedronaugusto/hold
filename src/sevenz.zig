//! 7z. Read: the start header, encoded headers, solid folders of chained
//! coders, empty streams and files, anti items, times and attributes,
//! CRCs; 7z AES with a password. Written: solid folders of one coder, the
//! header compressed. Coders through warp.

/// Reads an archive.
pub const Archive = @import("sevenz/Archive.zig");
/// One entry and where its contents are.
pub const Item = Archive.Item;
/// Writes an archive.
pub const Writer = @import("sevenz/Writer.zig");
