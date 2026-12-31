//! An archive opened by what it holds: its format told from its first
//! bytes, a compressed one (.tar.gz and its like) decoded on the way. The
//! name of the file plays no part, and neither does the caller's guess.
const Any = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const aegis = @import("aegis");
const codec = @import("codec.zig");
const Source = @import("source.zig").Source;
const Limits = @import("Limits.zig");
const Diagnostic = @import("Diagnostic.zig");
const tar_header = @import("tar/header.zig");
const TarReader = @import("tar/Reader.zig");
const ZipArchive = @import("zip/Archive.zig");
const ZipStream = @import("zip/Stream.zig");
const SevenzArchive = @import("sevenz/Archive.zig");
const ArReader = @import("ar/Reader.zig");
const ar_header = @import("ar/header.zig");
const CpioReader = @import("cpio/Reader.zig");
const cpio_header = @import("cpio/header.zig");

/// The archive formats told apart.
pub const Kind = enum { tar, zip, sevenz, ar, cpio };

/// The compressed formats told apart. A .lzma file has no signature and is
/// not.
pub const Compression = enum { gzip, bzip2, xz, zstd, lz4 };

/// What a file's first bytes say it is.
pub const Found = union(enum) {
    archive: Kind,
    /// Compressed: what is inside is not known until it is decoded.
    compressed: Compression,
};

/// The bytes `detect` looks at: a tar header, whose checksum is the only
/// signature every tar has.
pub const head_len = tar_header.block_len;

/// What starts with `head`, its first `head_len` bytes or the whole of
/// it where it is shorter; null for anything else. A block of zeros is a
/// tar: one with no entries. A self-extracting archive starts with its
/// program and is told as nothing; `zip.Archive` and `sevenz.Archive` open
/// one.
pub fn detect(head: []const u8) ?Found {
    const starts = std.mem.startsWith;
    // RFC 1952, 2.3.1: the two ID bytes and CM = 8, DEFLATE.
    if (starts(u8, head, "\x1f\x8b\x08")) return .{ .compressed = .gzip };
    // The .xz file format 1.2.1, 2.1.1.1.
    if (starts(u8, head, "\xfd7zXZ\x00")) return .{ .compressed = .xz };
    // RFC 8878, 3.1.1: 0xFD2FB528, little-endian.
    if (starts(u8, head, "\x28\xb5\x2f\xfd")) return .{ .compressed = .zstd };
    // The LZ4 frame format 1.6.4: 0x184D2204, little-endian.
    if (starts(u8, head, "\x04\x22\x4d\x18")) return .{ .compressed = .lz4 };
    // "BZh", the block size, then a block's or the stream end's magic.
    if (head.len >= 10 and starts(u8, head, "BZh") and head[3] >= '1' and head[3] <= '9') {
        const magic = head[4..10];
        if (std.mem.eql(u8, magic, "\x31\x41\x59\x26\x53\x59") or std.mem.eql(u8, magic, "\x17\x72\x45\x38\x50\x90")) return .{ .compressed = .bzip2 };
    }
    // APPNOTE 4.3.7, 4.3.16: a local header, or the end record of an empty
    // archive.
    if (starts(u8, head, "PK\x03\x04") or starts(u8, head, "PK\x05\x06")) return .{ .archive = .zip };
    // 7zFormat.txt, SignatureHeader.
    if (starts(u8, head, "7z\xbc\xaf\x27\x1c")) return .{ .archive = .sevenz };
    if (head.len >= head_len) {
        const block = head[0..head_len];
        if (tar_header.isZero(block) or tar_header.checksumValid(block)) return .{ .archive = .tar };
    }
    // After the tar, whose first name may start as either does.
    if (starts(u8, head, ar_header.magic)) return .{ .archive = .ar };
    if (cpio_header.starts(head)) return .{ .archive = .cpio };
    return null;
}

/// Where the archive's bytes are.
pub const Input = union(enum) {
    /// A file, read from its start. It is the archive's while it is open.
    file: *Io.File.Reader,
    memory: []const u8,
    /// Bytes that come once (a pipe, a download): read forward, and past
    /// the archive's end where its buffer is shorter than `head_len`. A 7z
    /// cannot be read this way.
    stream: *Io.Reader,
};

pub const Options = struct {
    limits: Limits = .{},
    /// The most bytes a compressed archive may decode to, contents passed
    /// over included: listing one decodes them all. Null leaves it to
    /// whoever reads the contents.
    decoded: ?Limits.Bytes = null,
    /// A 7z archive's password, for its header and folders.
    password: ?*const aegis.SecretBytes = null,
    /// Tar archives written one after another are read as one
    /// (`tar.Reader.Options.concatenated`).
    concatenated: bool = false,
    diagnostic: ?*Diagnostic = null,
};

pub const OpenError = error{
    /// No archive hold reads, or something compressed that holds none.
    UnknownFormat,
} || ZipArchive.OpenError || SevenzArchive.OpenError || codec.DecodeError;

/// An archive of any format, opened, whoever opened it.
pub const Archive = union(enum) {
    tar: *TarReader,
    zip: *ZipArchive,
    /// A zip read forward, by its local headers.
    zip_stream: *ZipStream,
    sevenz: *SevenzArchive,
    ar: *ArReader,
    cpio: *CpioReader,
};

/// The archive's reader, whichever it is: the type of an `Any`'s private
/// `opened`.
pub const Opened = union(enum) {
    none,
    tar: TarReader,
    zip: ZipArchive,
    zip_stream: ZipStream,
    sevenz: SevenzArchive,
    ar: ArReader,
    cpio: CpioReader,
};

options: Options,
/// How the archive was compressed, whole; null where it was not.
compression: ?Compression,
/// Private: the archive's reader, over what is below.
opened: Opened,
/// Private: memory read as a stream.
view: Io.Reader,
/// Private: reads an input whose own buffer is too short to look ahead in.
ahead: Io.Reader.Limited,
ahead_buffer: [4096]u8,
/// Private: the compressed stream's decoder, and what it gives, counted.
decoder: codec.Decoder,
decoded: Decoded,
decoded_buffer: [4096]u8,

/// Opens the archive `input` holds into `a`, which must not move until
/// `deinit`; it is some 64 KiB. `io` is kept for a 7z, whose key
/// derivation is canceled through it.
pub fn open(a: *Any, io: Io, gpa: Allocator, input: Input, options: Options) OpenError!void {
    a.options = options;
    a.compression = null;
    a.opened = .none;
    const source: ?Source = switch (input) {
        .file => |f| .{ .file = f },
        .memory => |m| .{ .memory = m },
        .stream => null,
    };
    var first: *Io.Reader = if (source) |s| try s.readerAt(0, &a.view) else input.stream;
    if (first.buffer.len < head_len and input != .memory) {
        a.ahead = .init(first, .unlimited, &a.ahead_buffer);
        first = &a.ahead.interface;
    }
    switch (detect(try peekHead(first)) orelse return a.fail(.signature, error.UnknownFormat)) {
        .archive => |kind| switch (kind) {
            .tar => a.opened = .{ .tar = .init(gpa, first, &.{}, .{ .limits = options.limits, .diagnostic = options.diagnostic, .concatenated = options.concatenated }) },
            .zip => a.opened = if (source) |s|
                .{ .zip = try .open(gpa, s, .{ .limits = options.limits, .diagnostic = options.diagnostic }) }
            else
                .{ .zip_stream = .init(gpa, first, &.{}, .{ .limits = options.limits, .diagnostic = options.diagnostic }) },
            .sevenz => a.opened = .{ .sevenz = try .open(io, gpa, source orelse return a.fail(.unsupported_feature, error.Unsupported), .{
                .limits = options.limits,
                .diagnostic = options.diagnostic,
                .password = options.password,
            }) },
            .ar => a.opened = .{ .ar = .init(gpa, first, &.{}, .{ .limits = options.limits, .diagnostic = options.diagnostic }) },
            .cpio => a.opened = .{ .cpio = .init(gpa, first, &.{}, .{ .limits = options.limits, .diagnostic = options.diagnostic }) },
        },
        .compressed => |compression| try a.openCompressed(gpa, first, compression),
    }
}

/// Undoes one wrapper, and looks once for the archive inside: another
/// wrapper there, or an archive that must be seeked, is refused.
fn openCompressed(a: *Any, gpa: Allocator, input: *Io.Reader, compression: Compression) OpenError!void {
    const limits = a.options.limits;
    a.decoder.init(gpa, switch (compression) {
        .gzip => .gzip,
        .lz4 => .lz4,
        .bzip2 => .{ .method = .bzip2 },
        .xz => .{ .method = .xz },
        .zstd => .{ .method = .zstd },
    }, input, .{ .limits = limits }) catch |e| return switch (e) {
        error.LimitExceeded => a.fail(.window_limit, error.LimitExceeded),
        error.Invalid => a.fail(.codec, error.Invalid),
        else => |other| other,
    };
    errdefer a.decoder.deinit();
    a.decoded = .init(a.decoder.reader(), a.options.decoded, &a.decoded_buffer);
    const inner = &a.decoded.interface;
    const head = peekHead(inner) catch return switch (a.failureOf() orelse return error.ReadFailed) {
        error.CorruptStream => a.fail(.codec, error.Corrupt),
        error.LimitExceeded => a.fail(if (a.decoded.over) .entry_limit else .window_limit, error.LimitExceeded),
        error.OutOfMemory => error.OutOfMemory,
    };
    const kind = switch (detect(head) orelse return a.fail(.signature, error.UnknownFormat)) {
        .archive => |k| k,
        .compressed => return a.fail(.unsupported_feature, error.Unsupported),
    };
    switch (kind) {
        .tar => a.opened = .{ .tar = .init(gpa, inner, &.{}, .{ .limits = limits, .diagnostic = a.options.diagnostic, .concatenated = a.options.concatenated }) },
        .ar => a.opened = .{ .ar = .init(gpa, inner, &.{}, .{ .limits = limits, .diagnostic = a.options.diagnostic }) },
        .cpio => a.opened = .{ .cpio = .init(gpa, inner, &.{}, .{ .limits = limits, .diagnostic = a.options.diagnostic }) },
        .zip, .sevenz => return a.fail(.unsupported_feature, error.Unsupported),
    }
    a.compression = compression;
}

pub fn deinit(a: *Any) void {
    switch (a.opened) {
        .none => {},
        inline else => |*r| r.deinit(),
    }
    if (a.compression != null) a.decoder.deinit();
    a.* = undefined;
}

/// The archive, to read as its format's own reader does. `Walk` and the
/// extraction take the `Any` itself, which knows what a failed read of a
/// compressed archive means.
pub fn archive(a: *Any) Archive {
    return switch (a.opened) {
        .none => aegis.assert.never("Any: the archive is open once `open` returned"),
        inline else => |*r, tag| @unionInit(Archive, @tagName(tag), r),
    };
}

/// What a compressed archive's stream fails with, apart from the archive in
/// it.
pub const Failure = codec.Decoder.Failure;

/// The compressed stream's own failure behind an `error.ReadFailed` of the
/// archive in it: corrupt, past `Options.decoded` or a window past its
/// limit. Null where there is none, or the archive is not compressed.
pub fn failure(a: *const Any) ?Failure {
    return if (a.compression == null) null else a.failureOf();
}

fn failureOf(a: *const Any) ?Failure {
    return if (a.decoded.over) error.LimitExceeded else a.decoder.failure();
}

/// Reads a compressed archive on after its last entry, so that its stream's
/// checksum is compared too: to the stream's end, or `Limits.header` bytes
/// more, past which what follows is taken for no part of it. What fails is
/// `failure`'s to say.
pub fn finish(a: *Any) error{ReadFailed}!void {
    if (a.compression == null) return;
    var scratch: [4096]u8 = undefined;
    var passed: u64 = 0;
    while (Limits.left(a.options.limits.header, passed) != 0) {
        const n = try a.decoded.interface.readSliceShort(&scratch);
        if (n < scratch.len) return;
        passed += n;
    }
}

fn fail(a: *const Any, reason: Diagnostic.Reason, e: anytype) @TypeOf(e) {
    Diagnostic.set(a.options.diagnostic, 0, 0, reason);
    return e;
}

/// The next bytes of `r`, `head_len` of them or all there are.
fn peekHead(r: *Io.Reader) error{ReadFailed}![]const u8 {
    return r.peek(head_len) catch |e| switch (e) {
        error.ReadFailed => error.ReadFailed,
        error.EndOfStream => r.buffered(),
    };
}

/// A decoder's bytes, counted against the most there may be: the type of an
/// `Any`'s private `decoded`.
pub const Decoded = struct {
    interface: Io.Reader,
    inner: *Io.Reader,
    limit: ?Limits.Bytes,
    given: u64 = 0,
    /// The stream went on past the limit.
    over: bool = false,

    const vtable: Io.Reader.VTable = .{ .stream = stream };

    fn init(inner: *Io.Reader, limit: ?Limits.Bytes, buffer: []u8) Decoded {
        return .{ .interface = .{ .vtable = &vtable, .buffer = buffer, .seek = 0, .end = 0 }, .inner = inner, .limit = limit };
    }

    fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const d: *Decoded = @alignCast(@fieldParentPtr("interface", io_r)); // safe: the vtable is installed only on a Decoded's interface
        if (d.over) return error.ReadFailed;
        const room = if (d.limit) |l| Limits.left(l, d.given) else std.math.maxInt(u64);
        if (room == 0) {
            // A stream of exactly the limit ends here.
            _ = try d.inner.peekByte();
            d.over = true;
            return error.ReadFailed;
        }
        const n = try d.inner.readSliceShort(limit.min(.limited64(room)).slice(try w.writableSliceGreedy(1)));
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        d.given += n;
        return n;
    }
};

test detect {
    try std.testing.expectEqual(Found{ .compressed = .gzip }, detect("\x1f\x8b\x08\x00").?);
    try std.testing.expectEqual(Found{ .compressed = .bzip2 }, detect("BZh9\x31\x41\x59\x26\x53\x59").?);
    try std.testing.expectEqual(Found{ .compressed = .xz }, detect("\xfd7zXZ\x00\x00\x04").?);
    try std.testing.expectEqual(Found{ .compressed = .zstd }, detect("\x28\xb5\x2f\xfd").?);
    try std.testing.expectEqual(Found{ .compressed = .lz4 }, detect("\x04\x22\x4d\x18").?);
    try std.testing.expectEqual(Found{ .archive = .zip }, detect("PK\x05\x06").?);
    try std.testing.expectEqual(Found{ .archive = .sevenz }, detect("7z\xbc\xaf\x27\x1c").?);
    try std.testing.expectEqual(Found{ .archive = .ar }, detect("!<arch>\n").?);
    try std.testing.expectEqual(Found{ .archive = .cpio }, detect("070701" ++ @as([104]u8, @splat('0'))).?);
    // A binary cpio's two bytes are not enough: its mode and name must be some.
    try std.testing.expectEqual(@as(?Found, null), detect("\xc7\x71" ++ @as([24]u8, @splat(0))));
    try std.testing.expectEqual(Found{ .archive = .cpio }, detect("\xc7\x71\x00\x00\x01\x00\xa4\x81" ++ @as([12]u8, @splat(0)) ++ "\x02\x00\x00\x00\x00\x00").?);
    // Text that starts as a signature does, a header cut short, and nothing.
    for ([_][]const u8{ "BZh9 is a name", "PK", "7z", "", "\x1f\x8b" }) |no| try std.testing.expectEqual(@as(?Found, null), detect(no));
    // A tar is told by its checksum, whatever its magic says.
    var block: tar_header.Block = @splat(0);
    try std.testing.expectEqual(Found{ .archive = .tar }, detect(&block).?);
    block[0] = 'f';
    try std.testing.expectEqual(@as(?Found, null), detect(&block));
    tar_header.putChecksum(&block, .nul_space);
    try std.testing.expectEqual(Found{ .archive = .tar }, detect(&block).?);
}
