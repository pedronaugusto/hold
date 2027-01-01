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

const std = @import("std");

/// What glint replaces in a program that imports hold: std's tar and zip, which cover part of each
/// format, by hold's readers, writer and extraction.
pub const lint_rules = .{
    .version = 2,
    .rules = .{
        .{ .id = .HD001, .name = "std archives", .kind = .ban, .reads = .replaces, .default = true, .purpose = "std's tar and zip cover part of each format and check less of what they read: hold reads every kind of entry under limits, and its extraction never writes through a link" },
    },
    .replaces = .{
        .{ .rule = .HD001, .decl = std.tar.Iterator, .with = tar.Reader, .why = "hold's reader gives every kind of entry, hard links, devices and sparse files among them, and applies global pax records; std's gives files, directories and symbolic links alone and passes over those records" },
        .{ .rule = .HD001, .decl = std.tar.Writer, .with = tar.Writer, .why = "hold's writer also writes hard links, devices and owners, and in pax and GNU archives any size; std's writes files, directories and symbolic links alone, and fails on a size past its octal field" },
        .{ .rule = .HD001, .decl = std.tar.extract, .with = .{ extract, extractChosen }, .why = "hold's extraction makes only links that stay inside the directory unless asked, and never writes through one; std's makes any link the archive holds and writes later entries through it" },
        .{ .rule = .HD001, .decl = std.zip.Iterator, .with = zip.Archive, .why = "hold's archive refuses entries that overlap and checks contents against their CRC-32; std's iterator does neither, and decodes stored and DEFLATE entries alone" },
        .{ .rule = .HD001, .decl = std.zip.extract, .with = .{ extract, extractChosen }, .why = "hold's extraction checks contents against their CRC-32 and keeps links, permissions and times; std's checks no CRC-32, writes a link as a file and keeps neither permissions nor times" },
    },
};

test "lint_rules names declarations that are there" {
    _ = lint_rules;
}
