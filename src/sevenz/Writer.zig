//! Writes a 7z archive (7-Zip's `7zFormat.txt`): files packed together in
//! solid folders of one coder each, then the header that names them all,
//! compressed where that is shorter, and last the signature header at the
//! archive's start, which says where the header is. Until then the archive
//! starts with zeros and nothing opens it.
const Writer = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const aegis = @import("aegis");
const warp = @import("warp");
const header = @import("header.zig");
const coder = @import("Archive.zig").coder;
const codec = @import("../codec.zig");
const Entry = @import("../Entry.zig");
const Limits = @import("../Limits.zig");
const time = @import("../time.zig");

const id = header.id;

/// Where the archive goes: its start is written last, so not any
/// `Io.Writer` will do. The archive begins at the output's place, and may
/// follow other bytes.
pub const Output = union(enum) {
    /// A file that can be written at an offset; a pipe is
    /// `error.Unseekable`.
    file: *Io.File.Writer,
    memory: *Io.Writer.Allocating,

    fn writer(o: Output) *Io.Writer {
        return switch (o) {
            .file => |f| &f.interface,
            .memory => |m| &m.writer,
        };
    }

    fn position(o: Output) u64 {
        return switch (o) {
            .file => |f| f.logicalPos(),
            .memory => |m| m.written().len,
        };
    }
};

/// What a folder's bytes are compressed with. 7-Zip reads all but zstd, which
/// is an ID of 7-Zip ZS's that libarchive and hold read too: 7-Zip itself has
/// no zstd in a 7z.
pub const Method = enum { lzma2, lzma, zstd, deflate, bzip2, copy };

pub const Options = struct {
    method: Method = .lzma2,
    /// warp's level for the method: LZMA 0-9, zstd 1-22, DEFLATE 0-12, bzip2
    /// 1-9; null is its default. LZMA holds ten times or so of its dictionary while
    /// it compresses: 8 MiB at level 6.
    level: ?i32 = null,
    /// Files are packed together until a folder holds this many bytes. More
    /// compresses better, and costs a reader that wants one file the decoding
    /// of all before it in its folder. Zero gives each file a folder of its
    /// own.
    solid: Limits.Bytes = .literal("64MiB"),
};

pub const Header = struct {
    /// A file, a directory or a symbolic link, whose contents are its
    /// target. The format has no place for the owner or for a hard link.
    entry: Entry,
    /// The contents' length, when known before them.
    size: ?u64 = null,
    /// The attributes; null makes them from the kind and mode, as 7-Zip does
    /// on Unix.
    attributes: ?u32 = null,
};

/// Private: the allocator of the header and the encoder.
gpa: Allocator,
output: Output,
options: Options,
/// Private: where the archive begins in the output, once it does.
base: ?u64 = null,
/// Private: packed bytes written.
packed_len: u64 = 0,
files: std.ArrayList(File) = .empty,
/// Private: every file's name in UTF-16LE, each ended by a zero.
names: std.ArrayList(u8) = .empty,
folders: std.ArrayList(Folder) = .empty,
/// Private: the last folder's encoder, while it is open. It must not move
/// while its writer is used.
encoder: ?codec.Encoder = null,
/// Private: the entry being written.
current: ?Current = null,
/// Private: the packed bytes, counted on their way out, and where they are
/// staged (warp's encoders write into a writer's buffer).
counter: Io.Writer,
counter_buffer: [16 * 1024]u8 = undefined,
/// Private: the contents, hashed and counted on their way in, and where
/// they are staged: std's readers stream into a writer's buffer.
front: Io.Writer,
front_buffer: [16 * 1024]u8 = undefined,
failure: ?ContentsError = null,
finished: bool = false,

/// What the header says of an entry: the type of a writer's private
/// `files`.
pub const File = struct {
    size: u64 = 0,
    crc: u32 = 0,
    directory: bool,
    attributes: u32,
    mtime: ?u64,
    atime: ?u64,
    ctime: ?u64,
};

/// A folder written: the type of a writer's private `folders`.
pub const Folder = struct {
    size: u64 = 0,
    packed_len: u64 = 0,
    files: u64 = 0,
    /// LZMA's and LZMA2's.
    dictionary: u32 = 0,
};

/// The entry being written: the type of a writer's private `current`.
pub const Current = struct { file: File, declared: ?u64, crc: warp.Crc32 = .init };

pub const ContentsError = error{
    /// More contents than the header's `size`, or any for a directory.
    TooLong,
    /// No memory for the encoder of the folder the contents begin.
    OutOfMemory,
};

pub const BeginError = error{
    /// The previous entry is still open.
    EntryOpen,
    /// An entry the format has no kind for: a hard link, a device, a FIFO.
    UnsupportedEntry,
    /// A name that is not UTF-8 or holds a NUL, which ends a name in the
    /// format. A Windows name's unpaired surrogate may be given as WTF-8.
    InvalidName,
    /// The output is a file that cannot be written at an offset.
    Unseekable,
    WriteFailed,
    OutOfMemory,
};

pub const EndError = ContentsError || error{
    /// Fewer contents than the header's `size`.
    TooShort,
    WriteFailed,
};

pub const FinishError = error{ EntryOpen, Unseekable, WriteFailed, OutOfMemory };

/// The writer must not move once an entry is begun.
pub fn init(gpa: Allocator, output: Output, options: Options) Writer {
    return .{
        .gpa = gpa,
        .output = output,
        .options = options,
        .counter = .{ .vtable = &.{ .drain = drainCounter }, .buffer = &.{} },
        .front = .{ .vtable = &.{ .drain = drainFront }, .buffer = &.{} },
    };
}

pub fn deinit(w: *Writer) void {
    if (w.encoder) |*encoder| encoder.deinit();
    w.files.deinit(w.gpa);
    w.names.deinit(w.gpa);
    w.folders.deinit(w.gpa);
    w.* = undefined;
}

/// Begins an entry: its contents follow through the writer returned, then
/// `end`, which also tells what was wrong with the last of them. After an
/// error from the contents or `end` the archive is lost;
/// after one from `begin` that is about the entry, the next may be tried.
pub fn begin(w: *Writer, h: Header) BeginError!*Io.Writer {
    if (w.current != null) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "no entry begins after finish");
    const e = h.entry;
    switch (e.kind) {
        .file, .directory, .symlink => {},
        .hardlink, .character_device, .block_device, .fifo, .other => return error.UnsupportedEntry,
    }
    // A directory's name has no `/` at its end here: its kind says it.
    const name = if (e.kind == .directory) std.mem.trimEnd(u8, e.name, "/") else e.name;
    if (std.mem.findScalar(u8, name, 0) != null) return error.InvalidName;
    // Asked first: the count alone reads past a name that ends inside a character.
    if (!std.unicode.wtf8ValidateSlice(name)) return error.InvalidName;
    const units = std.unicode.calcWtf16LeLen(name) catch return error.InvalidName;
    // All the memory the entry needs of the header, before any of it is
    // written.
    try w.files.ensureUnusedCapacity(w.gpa, 1);
    const room = try w.names.addManyAsSlice(w.gpa, 2 * units + 2);
    errdefer w.names.shrinkRetainingCapacity(w.names.items.len - room.len);
    writeName(room, name);
    try w.start();
    w.current = .{
        .declared = if (e.kind == .directory) 0 else h.size,
        .file = .{
            .directory = e.kind == .directory,
            .attributes = h.attributes orelse attributesOf(e),
            .mtime = if (e.mtime) |t| time.toFiletime(t) else null,
            .atime = if (e.atime) |t| time.toFiletime(t) else null,
            .ctime = if (e.btime) |t| time.toFiletime(t) else null,
        },
    };
    w.front.buffer = &w.front_buffer;
    w.front.end = 0;
    return &w.front;
}

/// An entry whose contents are in memory. A symbolic link's are its target,
/// `entry.link` where `bytes` is empty.
pub fn add(w: *Writer, h: Header, bytes: []const u8) (BeginError || EndError)!void {
    var known = h;
    const contents = if (h.entry.kind == .symlink and bytes.len == 0) h.entry.link else bytes;
    known.size = contents.len;
    const out = try w.begin(known);
    out.writeAll(contents) catch return w.failure orelse error.WriteFailed;
    return w.end();
}

/// Ends the current entry.
pub fn end(w: *Writer) EndError!void {
    const cur = &(w.current orelse unreachable); // unreachable: begin opened one
    w.front.flush() catch return w.failure orelse error.WriteFailed;
    if (cur.declared) |n| if (n != cur.file.size) return error.TooShort;
    cur.file.crc = cur.crc.final();
    w.files.appendAssumeCapacity(cur.file);
    const had_contents = cur.file.size != 0;
    w.current = null;
    if (!had_contents) return;
    const folder = &w.folders.items[w.folders.items.len - 1];
    folder.files += 1;
    if (Limits.left(w.options.solid, folder.size) == 0) try w.closeFolder();
}

/// Ends the last folder, and writes the header and then the signature
/// header at the archive's start. The output is flushed and left at the
/// archive's end.
pub fn finish(w: *Writer) FinishError!void {
    if (w.current != null) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "an archive is finished once");
    try w.start();
    if (w.encoder != null) try w.closeFolder();
    var found: header.Start = .{ .offset = 0, .len = 0, .crc = 0 };
    if (w.files.items.len != 0) {
        var plain: Io.Writer.Allocating = .init(w.gpa);
        defer plain.deinit();
        w.writeHeader(&plain.writer) catch return error.OutOfMemory;
        found = try w.putHeader(plain.written());
    }
    try w.writeStart(found);
    w.finished = true;
}

//=========================================================================

/// The archive's first bytes: zeros until `finish` knows them. A file that
/// cannot be written at an offset is told here, and not when the archive is
/// all but done.
fn start(w: *Writer) error{ Unseekable, WriteFailed }!void {
    if (w.base != null) return;
    const base = w.output.position();
    try w.output.writer().writeAll(&@as([header.start_len]u8, @splat(0)));
    if (w.output == .file) try seek(w.output.file, w.output.file.logicalPos());
    w.base = base;
    w.counter.buffer = &w.counter_buffer;
}

fn seek(f: *Io.File.Writer, to: u64) error{ Unseekable, WriteFailed }!void {
    f.seekTo(to) catch |e| return if (e == error.Unseekable) error.Unseekable else error.WriteFailed;
}

fn writeStart(w: *Writer, found: header.Start) error{ Unseekable, WriteFailed }!void {
    var bytes: [header.start_len]u8 = undefined;
    @memcpy(bytes[0..6], header.signature);
    // Version 0.4, as 7-Zip has written since LZMA2.
    bytes[6..8].* = .{ 0, 4 };
    std.mem.writeInt(u64, bytes[12..20], found.offset, .little);
    std.mem.writeInt(u64, bytes[20..28], found.len, .little);
    std.mem.writeInt(u32, bytes[28..32], found.crc, .little);
    std.mem.writeInt(u32, bytes[8..12], warp.crc32(0, bytes[12..32]), .little);
    const base = w.base.?;
    switch (w.output) {
        .memory => |m| @memcpy(m.written()[@intCast(base)..][0..bytes.len], &bytes), // safe: the archive's base in memory it is all held in
        .file => |f| {
            const last = f.logicalPos();
            try seek(f, base);
            try f.interface.writeAll(&bytes);
            try seek(f, last);
        },
    }
}

/// `plain`, or where it is shorter an encoded header and `plain` packed by
/// LZMA before it, as 7-Zip writes it.
fn putHeader(w: *Writer, plain: []const u8) error{ WriteFailed, OutOfMemory }!header.Start {
    const out = w.output.writer();
    const options = codec.lzmaOptions(null, plain.len);
    var squeezed: Io.Writer.Allocating = .init(w.gpa);
    defer squeezed.deinit();
    {
        var enc: codec.Encoder = undefined;
        enc.init(w.gpa, .{ .lzma = .{ .properties = options.properties, .dictionary = options.dictionary } }, &squeezed.writer, .{ .size = plain.len }) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.UnsupportedMethod => aegis.assert.never("warp encodes LZMA"),
        };
        defer enc.deinit();
        enc.writer().writeAll(plain) catch return error.OutOfMemory;
        enc.finish() catch return error.OutOfMemory;
    }
    var encoded: Io.Writer.Allocating = .init(w.gpa);
    defer encoded.deinit();
    const folder: Folder = .{ .size = plain.len, .packed_len = squeezed.written().len, .files = 1, .dictionary = options.dictionary };
    encodedHeader(&encoded.writer, w.packed_len, folder, warp.crc32(0, plain)) catch return error.OutOfMemory;
    if (squeezed.written().len + encoded.written().len >= plain.len) {
        try out.writeAll(plain);
        return .{ .offset = w.packed_len, .len = plain.len, .crc = warp.crc32(0, plain) };
    }
    try out.writeAll(squeezed.written());
    try out.writeAll(encoded.written());
    return .{ .offset = w.packed_len + squeezed.written().len, .len = encoded.written().len, .crc = warp.crc32(0, encoded.written()) };
}

fn encodedHeader(out: *Io.Writer, at: u64, folder: Folder, crc: u32) Io.Writer.Error!void {
    try number(out, id.encoded_header);
    try packInfo(out, at, &.{folder});
    try number(out, id.unpack_info);
    try number(out, id.folder);
    try number(out, 1);
    try number(out, 0);
    try writeFolder(out, .lzma, null, folder);
    try number(out, id.coders_unpack_size);
    try number(out, folder.size);
    try number(out, id.crc);
    try number(out, 1);
    try out.writeInt(u32, crc, .little);
    try number(out, id.end);
    try number(out, id.end);
}

fn writeHeader(w: *const Writer, out: *Io.Writer) Io.Writer.Error!void {
    try number(out, id.header);
    if (w.folders.items.len != 0) {
        try number(out, id.main_streams);
        try packInfo(out, 0, w.folders.items);
        try number(out, id.unpack_info);
        try number(out, id.folder);
        try number(out, w.folders.items.len);
        try number(out, 0);
        for (w.folders.items) |f| try writeFolder(out, w.options.method, w.options.level, f);
        try number(out, id.coders_unpack_size);
        for (w.folders.items) |f| try number(out, f.size);
        try number(out, id.end);
        try w.substreams(out);
        try number(out, id.end);
    }
    try w.filesInfo(out);
    try number(out, id.end);
}

fn packInfo(out: *Io.Writer, at: u64, folders: []const Folder) Io.Writer.Error!void {
    try number(out, id.pack_info);
    try number(out, at);
    try number(out, folders.len);
    try number(out, id.size);
    for (folders) |f| try number(out, f.packed_len);
    try number(out, id.end);
}

/// A folder of one coder: its ID's length and whether it has properties, the
/// ID, and those.
fn writeFolder(out: *Io.Writer, method: Method, level: ?i32, folder: Folder) Io.Writer.Error!void {
    try number(out, 1);
    const method_id: u32 = switch (method) {
        .copy => coder.copy,
        .lzma2 => coder.lzma2,
        .lzma => coder.lzma,
        .zstd => coder.zstd,
        .deflate => coder.deflate,
        .bzip2 => coder.bzip2,
    };
    var id_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &id_bytes, method_id, .big);
    const lead: u8 = @min(@clz(method_id) / 8, 3);
    var properties: [5]u8 = undefined;
    const properties_len: u8 = switch (method) {
        .copy, .deflate, .bzip2 => 0,
        .lzma2 => blk: {
            properties[0] = dictionaryByte(folder.dictionary);
            break :blk 1;
        },
        .lzma => blk: {
            properties[0] = codec.lzmaOptions(level, null).properties.encode();
            std.mem.writeInt(u32, properties[1..5], folder.dictionary, .little);
            break :blk 5;
        },
        // As 7-Zip ZS, which gave zstd its ID in 7z, lays them out and
        // libarchive writes them: the version of zstd, 1.5, the level, and two
        // bytes reserved. No decoder needs them, and some refuse a folder
        // whose properties are not three or five bytes.
        .zstd => blk: {
            const written = std.math.clamp(level orelse warp.zstd.default_level, 1, warp.zstd.max_level);
            properties = .{ 1, 5, @intCast(written), 0, 0 }; // safe: at most 22
            break :blk 5;
        },
    };
    try out.writeByte((4 - lead) | (if (properties_len != 0) @as(u8, 0x20) else 0));
    try out.writeAll(id_bytes[lead..]);
    if (properties_len == 0) return;
    try number(out, properties_len);
    try out.writeAll(properties[0..properties_len]);
}

/// LZMA2's dictionary size in a byte: 2^n or 3 * 2^n, from 4 KiB.
/// `codec.lzmaOptions` gives no other.
fn dictionaryByte(dictionary: u32) u8 {
    var p: u6 = 0;
    while (p < 39) : (p += 1) {
        if ((@as(u32, 2 | (p & 1)) << @intCast(p / 2 + 11)) >= dictionary) break;
    }
    return p;
}

/// How many entries each folder holds, their sizes but a folder's last, and
/// their CRCs.
fn substreams(w: *const Writer, out: *Io.Writer) Io.Writer.Error!void {
    try number(out, id.substreams_info);
    try number(out, id.num_unpack_stream);
    var several = false;
    for (w.folders.items) |f| {
        try number(out, f.files);
        if (f.files > 1) several = true;
    }
    if (several) {
        try number(out, id.size);
        var folder: usize = 0;
        var within: u64 = 0;
        for (w.files.items) |f| {
            if (f.size == 0) continue;
            within += 1;
            if (within == w.folders.items[folder].files) {
                folder += 1;
                within = 0;
            } else try number(out, f.size);
        }
    }
    try number(out, id.crc);
    try number(out, 1);
    for (w.files.items) |f| if (f.size != 0) try out.writeInt(u32, f.crc, .little);
    try number(out, id.end);
}

fn filesInfo(w: *const Writer, out: *Io.Writer) Io.Writer.Error!void {
    const files = w.files.items;
    try number(out, id.files_info);
    try number(out, files.len);
    var empty: u64 = 0;
    var empty_files: u64 = 0;
    for (files) |f| {
        if (f.size != 0) continue;
        empty += 1;
        if (!f.directory) empty_files += 1;
    }
    if (empty != 0) {
        try number(out, id.empty_stream);
        try number(out, std.math.divCeil(u64, files.len, 8) catch aegis.assert.never("eight is not zero"));
        var bits: Bits = .{ .out = out };
        for (files) |f| try bits.put(f.size == 0);
        try bits.finish();
    }
    if (empty_files != 0) {
        try number(out, id.empty_file);
        try number(out, std.math.divCeil(u64, empty, 8) catch aegis.assert.never("eight is not zero"));
        var bits: Bits = .{ .out = out };
        for (files) |f| if (f.size == 0) try bits.put(!f.directory);
        try bits.finish();
    }
    try number(out, id.name);
    try number(out, 1 + w.names.items.len);
    try number(out, 0);
    try out.writeAll(w.names.items);
    inline for (.{ .{ id.ctime, "ctime" }, .{ id.atime, "atime" }, .{ id.mtime, "mtime" } }) |t| try w.times(out, t[0], t[1]);
    try number(out, id.attributes);
    try number(out, 2 + 4 * files.len);
    try number(out, 1);
    try number(out, 0);
    for (files) |f| try out.writeInt(u32, f.attributes, .little);
    try number(out, id.end);
}

/// One of the times, for the entries that have it.
fn times(w: *const Writer, out: *Io.Writer, property: u64, comptime field: []const u8) Io.Writer.Error!void {
    const files = w.files.items;
    var have: u64 = 0;
    for (files) |f| {
        if (@field(f, field) != null) have += 1;
    }
    if (have == 0) return;
    const all = have == files.len;
    const vector: u64 = if (all) 0 else std.math.divCeil(u64, files.len, 8) catch aegis.assert.never("eight is not zero");
    try number(out, property);
    try number(out, 2 + vector + 8 * have);
    try number(out, @intFromBool(all));
    if (!all) {
        var bits: Bits = .{ .out = out };
        for (files) |f| try bits.put(@field(f, field) != null);
        try bits.finish();
    }
    try number(out, 0);
    for (files) |f| {
        if (@field(f, field)) |t| try out.writeInt(u64, t, .little);
    }
}

/// A vector of bits, the first the highest of its byte.
const Bits = struct {
    out: *Io.Writer,
    byte: u8 = 0,
    n: u4 = 0,

    fn put(b: *Bits, bit: bool) Io.Writer.Error!void {
        if (bit) b.byte |= @as(u8, 0x80) >> @intCast(b.n); // safe: `n` is below eight here
        b.n += 1;
        if (b.n == 8) try b.finish();
    }

    fn finish(b: *Bits) Io.Writer.Error!void {
        if (b.n == 0) return;
        try b.out.writeByte(b.byte);
        b.byte = 0;
        b.n = 0;
    }
};

/// 7z's number: as many leading ones in the first byte as bytes follow it,
/// little-endian, its bits below them the number's highest.
fn number(out: *Io.Writer, value: u64) Io.Writer.Error!void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    var follow: u4 = 0;
    while (follow < 8 and (value >> (7 * (@as(u6, follow) + 1))) != 0) : (follow += 1) {}
    const ones: u8 = @truncate(@as(u16, 0xff00) >> follow);
    try out.writeByte(if (follow < 8) ones | bytes[follow] else ones);
    try out.writeAll(bytes[0..follow]);
}

/// `name` in UTF-16LE and the zero after it, into just their room. `begin`
/// has checked it.
fn writeName(out: []u8, name: []const u8) void {
    const view = std.unicode.Wtf8View.init(name) catch aegis.assert.never("the name's length in UTF-16 was worked out");
    var it = view.iterator();
    var at: usize = 0;
    while (it.nextCodepoint()) |c| {
        if (c < 0x10000) {
            std.mem.writeInt(u16, out[at..][0..2], @intCast(c), .little); // safe: below 0x10000
            at += 2;
        } else {
            const above: u20 = @intCast(c - 0x10000); // safe: a code point is at most 0x10ffff
            std.mem.writeInt(u16, out[at..][0..2], 0xd800 | @as(u16, @intCast(above >> 10)), .little); // safe: the ten high bits
            std.mem.writeInt(u16, out[at + 2 ..][0..2], 0xdc00 | @as(u16, @intCast(above & 0x3ff)), .little); // safe: the ten low bits
            at += 4;
        }
    }
    @memset(out[at..], 0);
}

/// Windows' attributes, and with 0x8000 a Unix mode in the high 16 bits, as
/// 7-Zip writes them on Unix.
fn attributesOf(e: Entry) u32 {
    const directory = 0x10;
    const archive = 0x20;
    const read_only = 0x01;
    const unix_extension = 0x8000;
    var attributes: u32 = if (e.kind == .directory) directory else archive;
    // Without a mode there is none to tell, but for a link, which only a mode
    // says it is.
    const mode = (e.mode orelse if (e.kind == .symlink) 0o777 else return attributes) & 0o7777;
    if (mode & 0o222 == 0) attributes |= read_only;
    const kind: u32 = switch (e.kind) {
        .directory => 0o040000,
        .symlink => 0o120000,
        else => 0o100000,
    };
    return attributes | unix_extension | ((kind | mode) << 16);
}

//=========================================================================
// Folders, and the two writers an entry's bytes pass through

/// The folder the current entry's first bytes go into: the open one, or a
/// new one where there is none or the entry's length would take it past
/// `Options.solid`.
fn openFolder(w: *Writer, declared: ?u64) error{ OutOfMemory, WriteFailed }!void {
    if (w.encoder != null) {
        const held = w.folders.items[w.folders.items.len - 1].size;
        if ((declared orelse 0) <= Limits.left(w.options.solid, held)) return;
        try w.closeFolder();
    }
    try w.folders.ensureUnusedCapacity(w.gpa, 1);
    // The most the folder can hold, where that is known: no dictionary need
    // reach further.
    const options = codec.lzmaOptions(w.options.level, if (declared) |n| @max(n, Limits.left(w.options.solid, 0)) else null);
    w.encoder = @as(codec.Encoder, undefined);
    w.encoder.?.init(w.gpa, switch (w.options.method) {
        .copy => .{ .method = .stored },
        .deflate => .{ .method = .deflate },
        .bzip2 => .{ .method = .bzip2 },
        .zstd => .{ .method = .zstd },
        .lzma => .{ .lzma = .{ .properties = options.properties, .dictionary = options.dictionary } },
        .lzma2 => .{ .lzma2 = .{ .dictionary = options.dictionary } },
    }, &w.counter, .{ .level = w.options.level }) catch |e| {
        w.encoder = null;
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.UnsupportedMethod => aegis.assert.never("warp encodes each of `Method`"),
        };
    };
    w.folders.appendAssumeCapacity(.{ .dictionary = options.dictionary });
}

fn closeFolder(w: *Writer) error{WriteFailed}!void {
    const encoder = &w.encoder.?;
    try encoder.finish();
    try w.counter.flush();
    encoder.deinit();
    w.encoder = null;
}

/// Packed bytes to the archive, counted.
fn drainCounter(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const w: *Writer = @alignCast(@fieldParentPtr("counter", io_w)); // safe: the vtable is installed only on a Writer's counter
    try w.counted(io_w.buffered());
    io_w.end = 0;
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        try w.counted(bytes);
        n += bytes.len;
    }
    const last = data[data.len - 1];
    for (0..splat) |_| try w.counted(last);
    return n + last.len * splat;
}

fn counted(w: *Writer, bytes: []const u8) Io.Writer.Error!void {
    try w.output.writer().writeAll(bytes);
    w.packed_len += bytes.len;
    w.folders.items[w.folders.items.len - 1].packed_len += bytes.len;
}

/// Contents from the caller, hashed and counted, to the folder's encoder.
fn drainFront(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const w: *Writer = @alignCast(@fieldParentPtr("front", io_w)); // safe: the vtable is installed only on a Writer's front
    try w.hashed(io_w.buffered());
    io_w.end = 0;
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        try w.hashed(bytes);
        n += bytes.len;
    }
    const last = data[data.len - 1];
    for (0..splat) |_| try w.hashed(last);
    return n + last.len * splat;
}

fn hashed(w: *Writer, bytes: []const u8) Io.Writer.Error!void {
    if (bytes.len == 0) return;
    const cur = &w.current.?;
    if (cur.declared) |declared| if (bytes.len > declared - cur.file.size) {
        w.failure = error.TooLong;
        return error.WriteFailed;
    };
    if (cur.file.size == 0) w.openFolder(cur.declared) catch |e| switch (e) {
        error.WriteFailed => return error.WriteFailed,
        error.OutOfMemory => {
            w.failure = error.OutOfMemory;
            return error.WriteFailed;
        },
    };
    cur.crc.update(bytes);
    cur.file.size += bytes.len;
    w.folders.items[w.folders.items.len - 1].size += bytes.len;
    try w.encoder.?.writer().writeAll(bytes);
}

test "a number is what the header's parser reads, in the fewest bytes" {
    for ([_]struct { u64, []const u8 }{
        .{ 0, &.{0} },
        .{ 0x7f, &.{0x7f} },
        .{ 0x80, &.{ 0x80, 0x80 } },
        .{ 0x3fff, &.{ 0xbf, 0xff } },
        .{ 0x4000, &.{ 0xc0, 0x00, 0x40 } },
        .{ (1 << 56) - 1, &.{ 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
        .{ 1 << 56, &.{ 0xff, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ std.math.maxInt(u64), &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
    }) |c| {
        var buffer: [9]u8 = undefined;
        var out: Io.Writer = .fixed(&buffer);
        try number(&out, c[0]);
        try std.testing.expectEqualSlices(u8, c[1], out.buffered());
        var p: header.Parser = .{ .arena = std.testing.allocator, .bytes = c[1], .limits = .{} };
        try std.testing.expectEqual(c[0], try p.number());
    }
}

test "an LZMA2 dictionary's byte is the format's" {
    for ([_]struct { u32, u8 }{ .{ 4096, 0 }, .{ 6144, 1 }, .{ 8192, 2 }, .{ 8 << 20, 22 }, .{ 64 << 20, 28 }, .{ 3 << 29, 37 } }) |c|
        try std.testing.expectEqual(c[1], dictionaryByte(c[0]));
}
