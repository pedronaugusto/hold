//! cpio: an initramfs or an RPM's payload, read forward from any reader in
//! every format it has had, and written in the new ASCII one or the portable
//! one.

/// Reads an archive one entry at a time.
pub const Reader = @import("cpio/Reader.zig");
/// Writes an archive one entry at a time.
pub const Writer = @import("cpio/Writer.zig");
