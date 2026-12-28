//! Archive formats, both ways: tar, zip, 7z, ar and cpio read and written.
//! Codecs come from warp, extraction's files from airlock.

/// One entry of an archive, as every format describes one.
pub const Entry = @import("Entry.zig");
/// What an archive may declare before it is refused.
pub const Limits = @import("Limits.zig");
/// Where an archive was refused, and why.
pub const Diagnostic = @import("Diagnostic.zig");
/// tar archives.
pub const tar = @import("tar.zig");
/// zip archives.
pub const zip = @import("zip.zig");
/// 7z archives.
pub const sevenz = @import("sevenz.zig");
/// ar archives: static libraries, Debian packages.
pub const ar = @import("ar.zig");
/// cpio archives: an initramfs, an RPM's payload.
pub const cpio = @import("cpio.zig");
/// The names extraction writes, and the links it makes.
pub const name = @import("name.zig");
/// An archive opened by what it holds, compressed or not.
pub const Any = @import("Any.zig");
/// What a file's first bytes say it is.
pub const detect = Any.detect;
/// An opened archive's entries one at a time, whatever its format.
pub const Walk = @import("Walk.zig");
/// Extraction into a directory, with the hostile-input rules on.
pub const extract = @import("extract.zig").extract;
/// Extraction of the entries a caller chooses, under the names it gives.
pub const extractChosen = @import("extract.zig").extractChosen;
/// A directory's tree written into an archive.
pub const pack = Pack.pack;
/// The same for the files a caller chooses, under the names it gives.
pub const packChosen = Pack.packChosen;
/// Packing's options, the archives it writes into, errors and summary.
pub const Pack = @import("pack.zig");
/// Extraction's options, sources, errors and summary.
pub const Extract = @import("extract.zig");
