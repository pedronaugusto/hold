//! Source layers, lowest first. Every production source has one place.
const gantry = @import("gantry");

pub const layers: []const gantry.rules.Layer = &.{
    .{ .name = "entries and bounds", .patterns = &.{
        "src/Entry.zig",
        "src/Limits.zig",
        "src/Diagnostic.zig",
        "src/text.zig",
        "src/time.zig",
        "src/name.zig",
    } },
    .{ .name = "streams and codecs", .patterns = &.{
        "src/source.zig",
        "src/Bounded.zig",
        "src/Checked.zig",
        "src/Exact.zig",
        "src/codec.zig",
        "src/platform.zig",
    } },
    .{ .name = "tar fields", .patterns = &.{
        "src/tar/header.zig",
        "src/tar/pax.zig",
    } },
    .{ .name = "ar and cpio fields", .patterns = &.{
        "src/ar/header.zig",
        "src/cpio/header.zig",
    } },
    .{ .name = "tar", .patterns = &.{
        "src/tar/Reader.zig",
        "src/tar/Writer.zig",
    } },
    .{ .name = "ar and cpio", .patterns = &.{
        "src/ar/Reader.zig",
        "src/ar/Writer.zig",
        "src/cpio/Reader.zig",
        "src/cpio/Writer.zig",
    } },
    .{ .name = "zip records", .patterns = &.{
        "src/zip/format.zig",
        "src/zip/aes.zig",
        "src/zip/zipcrypto.zig",
    } },
    .{ .name = "zip entries", .patterns = &.{"src/zip/Record.zig"} },
    .{ .name = "zip", .patterns = &.{
        "src/zip/Archive.zig",
        "src/zip/Stream.zig",
    } },
    .{ .name = "zip writing", .patterns = &.{"src/zip/Writer.zig"} },
    .{ .name = "zip on disk and side by side", .patterns = &.{
        "src/zip/Append.zig",
        "src/zip/Parallel.zig",
    } },
    .{ .name = "7z header", .patterns = &.{
        "src/sevenz/header.zig",
        "src/sevenz/aes.zig",
    } },
    .{ .name = "7z", .patterns = &.{"src/sevenz/Archive.zig"} },
    .{ .name = "7z writing", .patterns = &.{"src/sevenz/Writer.zig"} },
    .{ .name = "formats", .patterns = &.{
        "src/tar.zig",
        "src/zip.zig",
        "src/sevenz.zig",
        "src/ar.zig",
        "src/cpio.zig",
    } },
    .{ .name = "opening by content", .patterns = &.{"src/Any.zig"} },
    .{ .name = "entries of any archive", .patterns = &.{"src/Walk.zig"} },
    .{ .name = "extraction and packing", .patterns = &.{
        "src/extract.zig",
        "src/pack.zig",
    } },
    .{ .name = "public", .patterns = &.{"src/hold.zig"} },
};

pub const entries: []const []const u8 = &.{};

pub const modules: []const gantry.NamedModule = &.{};

const package_references = [_]gantry.rules.ReferenceRule{
    .{ .name = "named dependencies", .unresolved_only = true, .except_targets = &.{
        "std",
        "builtin",
        "aegis",
        "warp",
        "airlock",
        "xenoglyph",
        "shakedown",
        "testdata",
        "hold",
        "preflight_bench_options",
    } },
    .{ .name = "source siblings", .suffix = ".zig", .relative = true, .except_targets = &.{"src/**"} },
};

pub const references: []const gantry.rules.ReferenceRule = &package_references;
pub const owned: []const gantry.rules.TokenRule = &.{};

pub const required = [_][]const u8{
    "src/hold.zig",
    "src/tests.zig",
};
