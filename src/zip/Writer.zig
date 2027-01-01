//! Writes a zip archive to any `std.Io.Writer`: an entry's local header,
//! its contents compressed through warp, a data descriptor when the header
//! could not know its sizes, and at `finish` the central directory and the
//! end records, ZIP64's where a count or an offset needs them.
//!
//! The values the format defines (CRC-32, sizes, offsets, the ZIP64
//! records) are the writer's. The values it leaves to the writer can be
//! set (`Header`): versions, attributes, raw extra fields, the DOS time,
//! when ZIP64 is used, so a caller can reproduce another writer's bytes
//! exactly (git's, for one).
const Writer = @This();

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const warp = @import("warp");
const format = @import("format.zig");
const Archive = @import("Archive.zig");
const Record = @import("Record.zig");
const aes = @import("aes.zig");
const codec = @import("../codec.zig");
const Entry = @import("../Entry.zig");
const text = @import("../text.zig");
const time = @import("../time.zig");

pub const Method = codec.Method;

pub const Options = struct {
    /// The "version made by" every entry gets unless its header names
    /// one: Unix (3), APPNOTE 6.3.
    made_by: u16 = (3 << 8) | 63,
};

/// When an entry's sizes and offset take ZIP64's extra field.
pub const Zip64 = enum {
    /// Where a value does not fit 32 bits; for contents of unknown size,
    /// in the data descriptor only.
    auto,
    /// Always in the local header (sizes written as known, else zero),
    /// as a writer does that may stream past 4 GiB.
    always,
    /// Never: an entry that needs it is refused.
    never,
};

pub const Header = struct {
    entry: Entry,
    /// Stored, DEFLATE, zstd, LZMA, xz or bzip2: warp encodes no other.
    /// DEFLATE is what every reader has.
    method: Method = .deflate,
    /// warp's level for the method: DEFLATE 0-12, zstd 1-22, LZMA and xz
    /// 0-9, bzip2 1-9; null is its default, 6, or for zstd 3 and for bzip2
    /// 9. LZMA and xz hold ten times or so of their dictionary while they
    /// compress: 8 MiB at level 6, or `size` where that is less. bzip2 holds
    /// 0.9 MB for each level.
    level: ?i32 = null,
    /// The contents' length, when known before them.
    size: ?u64 = null,
    zip64: Zip64 = .auto,
    /// `add` only: store the contents when compressing makes them no
    /// smaller, as Info-ZIP and git do.
    store_if_larger: bool = false,
    /// A data descriptor after the contents even when the header knows
    /// everything (git's streamed entries).
    descriptor: bool = false,
    made_by: ?u16 = null,
    /// The "version needed to extract"; null computes it from the method,
    /// the kind and ZIP64.
    needed: ?u16 = null,
    internal: u16 = 0,
    /// The external attributes; null makes them from the kind and mode
    /// (a Unix mode in the high 16 bits, the DOS directory bit).
    external: ?u32 = null,
    /// The DOS time; null makes it from `entry.mtime`, in UTC.
    dos: ?Dos = null,
    /// Info-ZIP's extended timestamp (0x5455) with `entry.mtime`.
    extended_time: bool = true,
    /// Extra fields for the local header and the central record, after
    /// the writer's own.
    extra: []const u8 = "",
    /// The central record's extra fields when they differ from the local
    /// header's.
    central_extra: ?[]const u8 = null,
    comment: []const u8 = "",
    /// The UTF-8 flag (bit 11); null sets it for a name that is not ASCII
    /// and is well-formed UTF-8.
    utf8: ?bool = null,
    /// Encrypts a file's contents, or a symbolic link's target; other
    /// entries have none. Not for `beginRaw`, whose bytes are written as
    /// they are.
    encryption: ?Encryption = null,
};

/// WinZip AES, version AE-2: what 7-Zip, WinZip and libarchive open with
/// the password. It hides and authenticates the contents, and nothing
/// else: names, sizes, times and comments stay readable, and an entry can
/// be taken out, moved or put in by anyone. The format fixes how the
/// password becomes a key, at 1,000 rounds of PBKDF2-HMAC-SHA1, which is
/// quick to guess against: only a long random password protects much.
pub const Encryption = struct {
    /// Borrowed until the entry's first byte is written.
    password: *const aegis.SecretBytes,
    strength: aes.Strength = .aes256,
    /// Each entry's salt is drawn from its `randomSecure`.
    io: Io,
};

pub const Dos = struct { date: u16, time: u16 };

/// What a raw entry declares of the compressed bytes the caller copies.
pub const Raw = struct {
    crc: u32,
    size: u64,
    compressed: u64,
};

/// Private: the allocator of the directory and the encoders.
gpa: Allocator,
/// Private: the archive.
output: *Io.Writer,
options: Options,
/// Private: bytes written.
offset: u64 = 0,
directory: std.ArrayList(u8) = .empty,
count: u64 = 0,
/// Private: the entry being written.
current: ?Current = null,
/// Private: the current entry's encoder, from `begin` until `end` ends its
/// stream. It must not move while its writer is used.
encoder: ?codec.Encoder = null,
/// Private: what encrypts the current entry, between the encoder and
/// `counter`; allocated for an encrypted entry only.
sealer: ?*aes.Writer = null,
/// Private: the compressed bytes, counted on their way out, and where they
/// are staged (warp's encoders write into a writer's buffer).
counter: Io.Writer,
counter_buffer: [16 * 1024]u8 = undefined,
/// Private: the contents, hashed and counted on their way in, and where
/// they are staged: std's readers stream into a writer's buffer.
front: Io.Writer,
front_buffer: [16 * 1024]u8 = undefined,
failure: ?ContentsError = null,
finished: bool = false,

/// The entry being written: the type of a writer's private `current`.
pub const Current = struct {
    header: Header,
    method: Method,
    flags: u16,
    needed: u16,
    local_offset: u64,
    local_zip64: bool,
    descriptor: bool,
    crc: warp.Crc32 = .init,
    size: u64 = 0,
    compressed: u64 = 0,
    raw: ?Raw = null,
    dos: Dos,
    /// The strength it is encrypted with.
    sealed: ?aes.Strength = null,
};

pub const ContentsError = error{
    /// More contents than the header's `size`, or than a raw entry's
    /// `compressed`.
    TooLong,
};

pub const BeginError = error{
    /// The previous entry is still open.
    EntryOpen,
    /// A name or comment past 65,535 bytes, an extra block past them with
    /// the most the writer adds of its own, or ZIP64 needed where the header
    /// says `never`.
    TooLarge,
    /// warp has no encoder for the method.
    UnsupportedMethod,
    /// No random bytes for an encrypted entry's salt.
    EntropyUnavailable,
    /// While they were asked for.
    Canceled,
    WriteFailed,
    OutOfMemory,
};

pub const EndError = error{
    /// Fewer contents than the header's `size`, or than a raw entry's
    /// `compressed`.
    TooShort,
    /// More contents than the header's `size`.
    TooLong,
    TooLarge,
    WriteFailed,
};

/// What an entry's header is refused with before a byte of it is written, and
/// a failed output.
const StartError = error{ EntryOpen, TooLarge, WriteFailed, OutOfMemory };

pub const CopyOptions = struct {
    /// The entry's name in this archive; null keeps the old one's bytes.
    name: ?[]const u8 = null,
};

pub const CopyError = error{
    /// The previous entry is still open.
    EntryOpen,
    /// The new name is past 65,535 bytes, or the extra fields are with the
    /// most the writer adds of its own.
    TooLarge,
    /// The entry's local header disagrees with its record, or its extra
    /// fields are malformed.
    Invalid,
    /// Its extra fields are past the archive's `Limits.header`.
    LimitExceeded,
    Truncated,
    ReadFailed,
    WriteFailed,
    OutOfMemory,
};

pub fn init(gpa: Allocator, output: *Io.Writer, options: Options) Writer {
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
    w.releaseSealer();
    w.directory.deinit(w.gpa);
    w.* = undefined;
}

/// Writes the entry's local header; its contents follow through the
/// writer returned, then `end`, which also tells what was wrong with the
/// last of them. A symbolic link's contents are its target.
pub fn begin(w: *Writer, h: Header) BeginError!*Io.Writer {
    if (w.current != null) return error.EntryOpen;
    w.counter.buffer = &w.counter_buffer;
    w.counter.end = 0;
    // Before the header: a method warp has no encoder for, or a salt there is
    // no randomness for, writes nothing.
    const sealed = try w.makeSealer(h);
    errdefer w.releaseSealer();
    w.encoder = @as(codec.Encoder, undefined);
    w.encoder.?.init(w.gpa, .{ .method = methodOf(h, null) }, if (sealed) &w.sealer.?.interface else &w.counter, .{ .level = h.level, .size = h.size }) catch |e| {
        w.encoder = null;
        return e;
    };
    errdefer w.releaseEncoder();
    try w.start(h, null, null, null);
    if (w.sealer) |sealer| try sealer.start();
    try w.encoder.?.start();
    w.front.buffer = &w.front_buffer;
    w.front.end = 0;
    return &w.front;
}

/// An entry whose compressed bytes the caller already has (copied from
/// another archive): the header's method names them, `raw` declares them,
/// and they follow through the writer returned, then `end`.
pub fn beginRaw(w: *Writer, h: Header, declared: Raw) BeginError!*Io.Writer {
    aegis.assert.invariant(h.encryption == null, "zip.Writer.beginRaw: the bytes are written as they are");
    try w.start(h, declared, null, null);
    w.counter.buffer = &w.counter_buffer;
    w.counter.end = 0;
    return &w.counter;
}

/// Copies `record`, as `archive`'s `iterate` or `find` gives it, as it is:
/// its bytes neither decoded nor encoded, so a method hold has no codec for
/// and an encrypted entry copy too, the password not needed. The versions, flags, times, attributes,
/// comment and extra fields are the old entry's, its local header's own among
/// them; ZIP64's field is made anew for this archive. The contents are not
/// read, so a corrupt entry stays one. An error that is not about the old
/// entry's header or the new name's length may leave the entry half written,
/// and then this archive is lost.
pub fn copy(w: *Writer, archive: *Archive, record: Record, options: CopyOptions) CopyError!void {
    if (w.current != null) return error.EntryOpen;
    const renamed = options.name != null;
    var local: std.ArrayList(u8) = .empty;
    defer local.deinit(archive.gpa);
    _ = try archive.local(record, &local);
    local.shrinkRetainingCapacity(keptExtra(local.items, renamed));
    const central_extra = try w.gpa.dupe(u8, record.extra);
    defer w.gpa.free(central_extra);
    // After the local header is read: the archive's file has one position.
    var raw: Archive.Raw = undefined;
    try archive.raw(&raw, record, &.{});

    const name = options.name orelse record.raw_name;
    var flags = record.flags;
    if (renamed) {
        flags &= ~format.Flags.utf8;
        if (!text.isAscii(name) and text.validUtf8(name)) flags |= format.Flags.utf8;
    }
    const zip64 = record.entry.size >= 0xffffffff or record.compressed >= 0xffffffff or w.offset >= 0xffffffff;
    try w.start(.{
        .entry = .{ .name = name, .kind = record.entry.kind },
        // What the header says: an encrypted entry's own is in its field.
        .method = if (record.aes != null) .aes else record.method,
        // ZipCrypto's check of the password is by another byte with one.
        .descriptor = record.flags & format.Flags.descriptor != 0,
        .made_by = record.made_by,
        .needed = if (zip64) @max(record.needed, 45) else record.needed,
        .internal = record.internal,
        .external = record.external,
        .dos = .{ .date = record.dos_date, .time = record.dos_time },
        .extended_time = false,
        .extra = local.items,
        .central_extra = central_extra[0..keptExtra(central_extra, renamed)],
        .comment = record.comment,
    }, .{ .crc = record.crc, .size = record.entry.size, .compressed = record.compressed }, null, flags);
    w.counter.buffer = &w.counter_buffer;
    w.counter.end = 0;
    _ = raw.reader().streamRemaining(&w.counter) catch |e| return switch (e) {
        error.ReadFailed => raw.err() orelse error.ReadFailed,
        error.WriteFailed => error.WriteFailed,
    };
    return w.end() catch |e| switch (e) {
        error.TooShort, error.TooLong => aegis.assert.never("the reader gives as many bytes as the record says"),
        error.TooLarge => aegis.assert.never("only an entry that may take no ZIP64 field is too large"),
        error.WriteFailed => error.WriteFailed,
    };
}

/// Takes out of an extra block, in place, the fields a copy does not keep:
/// ZIP64's, which `start` and `central` write where this archive needs it,
/// and for a new name the old one's Unicode path. The length left. The
/// archive's reader checked every field.
fn keptExtra(extra: []u8, renamed: bool) usize {
    var it: format.ExtraIterator = .{ .bytes = extra };
    var kept: usize = 0;
    var from: usize = 0;
    while (it.next() catch aegis.assert.never("the reader checked every extra field")) |field| {
        const field_len = 4 + field.data.len;
        if (field.id != format.Extra.zip64 and !(renamed and field.id == format.Extra.unicode_path)) {
            @memmove(extra[kept..][0..field_len], extra[from..][0..field_len]);
            kept += field_len;
        }
        from += field_len;
    }
    // Fewer than four bytes that some writers pad the block with.
    @memmove(extra[kept..][0 .. extra.len - from], extra[from..]);
    return kept + extra.len - from;
}

/// An entry whose contents are in memory: no data descriptor, and stored
/// instead when `store_if_larger` finds compressing gains nothing.
pub fn add(w: *Writer, h: Header, bytes: []const u8) (BeginError || EndError)!void {
    const contents = if (h.entry.kind == .symlink and bytes.len == 0) h.entry.link else bytes;
    // Compressed into memory first: the local header knows every size.
    var squeezed: Io.Writer.Allocating = .init(w.gpa);
    defer squeezed.deinit();
    const done = compress(w.gpa, h, contents, &squeezed.writer) catch |e| return switch (e) {
        error.WriteFailed, error.OutOfMemory => error.OutOfMemory,
        error.UnsupportedMethod => error.UnsupportedMethod,
    };
    return w.place(h, contents.len, done);
}

/// Private: an entry's contents as they are stored, and by which method.
pub const Compressed = struct { method: Method, crc: u32, data: []const u8 };
/// Private: what `compress` fails with; `WriteFailed` is `out` full.
pub const CompressError = codec.EncodeError || error{WriteFailed};

/// Private, and `zip.Parallel`'s: `contents` as `add` stores them, into `out`
/// where they are compressed. The result is `out`'s bytes, or `contents`. It
/// touches no writer, so it may run beside others.
pub fn compress(gpa: Allocator, h: Header, contents: []const u8, out: *Io.Writer) CompressError!Compressed {
    const crc = warp.crc32(0, contents);
    // A link's target is stored, as every writer stores it: it gains
    // nothing compressed, and libarchive reads a target only stored or
    // deflated.
    if (h.method == .stored or contents.len == 0 or h.entry.kind != .file) return .{ .method = .stored, .crc = crc, .data = contents };
    var enc: codec.Encoder = undefined;
    try enc.init(gpa, .{ .method = h.method }, out, .{ .level = h.level, .size = contents.len });
    defer enc.deinit();
    try enc.start();
    try enc.writer().writeAll(contents);
    try enc.finish();
    const data = out.buffered();
    if (h.store_if_larger and data.len >= contents.len) return .{ .method = .stored, .crc = crc, .data = contents };
    return .{ .method = h.method, .crc = crc, .data = data };
}

/// Private, and `zip.Parallel`'s: an entry whose header knows all of it, its
/// contents `size` bytes long before they were compressed.
pub fn place(w: *Writer, header: Header, size: u64, done: Compressed) (BeginError || EndError)!void {
    if (w.current != null) return error.EntryOpen;
    var h = header;
    h.method = done.method;
    h.size = size;
    const data = done.data;
    const sealed = try w.makeSealer(h);
    defer w.releaseSealer();
    const extra: u64 = if (sealed) aes.overhead(@backingInt(h.encryption.?.strength)) else 0;
    try w.start(h, null, .{ .crc = done.crc, .size = size, .compressed = data.len + extra }, null);
    if (w.sealer) |sealer| {
        w.counter.buffer = &w.counter_buffer;
        w.counter.end = 0;
        try sealer.start();
        try sealer.interface.writeAll(data);
        try sealer.finish();
        try w.counter.flush();
    } else {
        try w.output.writeAll(data);
        w.offset += data.len;
        w.current.?.compressed = data.len;
    }
    w.current.?.size = size;
    w.current.?.crc = .{ .value = done.crc };
    return w.close();
}

/// Ends the current entry: its compressed stream, a data descriptor if
/// the header needed one, and its central record.
pub fn end(w: *Writer) EndError!void {
    const cur = &(w.current orelse unreachable); // unreachable: begin opened one
    if (cur.raw == null) {
        if (w.encoder) |*encoder| {
            w.front.flush() catch return w.failure orelse error.WriteFailed;
            // Before the stream is ended: zstd's holds the size declared, and
            // its encoder refuses another.
            if (cur.header.size) |n| if (n != cur.size) return error.TooShort;
            encoder.finish() catch return error.WriteFailed;
            w.releaseEncoder();
        }
        if (w.sealer) |sealer| {
            sealer.finish() catch return error.WriteFailed;
            w.releaseSealer();
        }
        w.counter.flush() catch return w.failure orelse error.WriteFailed;
    } else {
        w.counter.flush() catch return w.failure orelse error.WriteFailed;
        const declared = cur.raw.?;
        if (cur.compressed != declared.compressed) return error.TooShort;
        cur.size = declared.size;
        cur.crc = .{ .value = declared.crc };
    }
    return w.close();
}

/// Writes the central directory and the end records.
pub fn finish(w: *Writer, comment: []const u8) (EndError || error{EntryOpen})!void {
    if (w.current != null) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "an archive is finished once");
    if (comment.len > 0xffff) return error.TooLarge;
    const dir_offset = w.offset;
    try w.output.writeAll(w.directory.items);
    w.offset += w.directory.items.len;
    const dir_size: u64 = w.directory.items.len;
    if (w.count >= 0xffff or dir_offset >= 0xffffffff or dir_size >= 0xffffffff) {
        var rec: [format.end64_len + format.locator64_len]u8 = undefined;
        var f: Out = .{ .bytes = &rec };
        f.int(u32, format.end64_sig);
        f.int(u64, format.end64_len - 12);
        f.int(u16, w.options.made_by);
        f.int(u16, 45);
        f.int(u32, 0);
        f.int(u32, 0);
        f.int(u64, w.count);
        f.int(u64, w.count);
        f.int(u64, dir_size);
        f.int(u64, dir_offset);
        f.int(u32, format.locator64_sig);
        f.int(u32, 0);
        f.int(u64, w.offset);
        f.int(u32, 1);
        try w.put(&rec);
    }
    var rec: [format.end_len]u8 = undefined;
    var f: Out = .{ .bytes = &rec };
    f.int(u32, format.end_sig);
    f.int(u16, 0);
    f.int(u16, 0);
    f.int(u16, @intCast(@min(w.count, 0xffff)));
    f.int(u16, @intCast(@min(w.count, 0xffff)));
    f.int(u32, @intCast(@min(dir_size, 0xffffffff)));
    f.int(u32, @intCast(@min(dir_offset, 0xffffffff)));
    f.int(u16, @intCast(comment.len));
    try w.put(&rec);
    try w.put(comment);
    w.output.flush() catch return error.WriteFailed;
    w.finished = true;
}

//=========================================================================

fn releaseEncoder(w: *Writer) void {
    w.encoder.?.deinit();
    w.encoder = null;
}

/// The entry's encrypting writer, over `counter`, where its header asks for
/// one; whether it does.
fn makeSealer(w: *Writer, h: Header) BeginError!bool {
    const encryption = h.encryption orelse return false;
    if (h.entry.kind != .file and h.entry.kind != .symlink) return false;
    var salt: [16]u8 = undefined;
    const drawn = salt[0..aes.saltLen(@backingInt(encryption.strength))];
    try encryption.io.randomSecure(drawn);
    const sealer = try w.gpa.create(aes.Writer);
    sealer.init(&w.counter, encryption.strength, drawn, encryption.password);
    w.sealer = sealer;
    return true;
}

fn releaseSealer(w: *Writer) void {
    const sealer = w.sealer orelse return;
    sealer.deinit();
    w.gpa.destroy(sealer);
    w.sealer = null;
}

/// Little-endian fields written in place.
const Out = struct {
    bytes: []u8,
    at: usize = 0,
    fn int(o: *Out, comptime T: type, v: T) void {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        std.mem.writeInt(T, o.bytes[o.at..][0..n], v, .little);
        o.at += n;
    }

    /// WinZip's field: AE-2, so that no CRC of the contents is told, the
    /// strength, and the method inside the encryption.
    fn aesField(o: *Out, strength: aes.Strength, method: Method) void {
        o.int(u16, format.Extra.aes);
        o.int(u16, aes_field_len - 4);
        o.int(u16, 2);
        o.int(u8, 'A');
        o.int(u8, 'E');
        o.int(u8, @backingInt(strength));
        o.int(u16, @backingInt(method));
    }
};

fn put(w: *Writer, bytes: []const u8) error{WriteFailed}!void {
    try w.output.writeAll(bytes);
    w.offset += bytes.len;
}

fn needed(method: Method, kind: Entry.Kind, zip64: bool) u16 {
    var v: u16 = switch (method) {
        .stored => 10,
        .deflate => 20,
        .deflate64 => 21,
        .bzip2 => 46,
        .aes => 51,
        else => 63,
    };
    if (kind == .directory) v = @max(v, 20);
    if (zip64) v = @max(v, 45);
    return v;
}

fn defaultExternal(e: Entry) u32 {
    const kind_bits: u32 = switch (e.kind) {
        .directory => 0o040000,
        .symlink => 0o120000,
        .character_device => 0o020000,
        .block_device => 0o060000,
        .fifo => 0o010000,
        else => 0o100000,
    };
    const mode: u32 = e.mode orelse switch (e.kind) {
        .directory => 0o755,
        .symlink => 0o777,
        else => 0o644,
    };
    return ((kind_bits | (mode & 0o7777)) << 16) | @as(u32, if (e.kind == .directory) 0x10 else 0);
}

/// The method an entry is written by: only a file's contents, or bytes the
/// caller compressed, take the header's.
fn methodOf(h: Header, raw_info: ?Raw) Method {
    return if (h.entry.kind == .file or raw_info != null) h.method else .stored;
}

/// The local header, with the values known now: `known` when the caller
/// gives the CRC and sizes (in memory, or raw), and `flags_in` an old entry's
/// flags, which are then the entry's.
fn start(w: *Writer, h: Header, raw_info: ?Raw, known_in: ?Raw, flags_in: ?u16) StartError!void {
    if (w.current != null) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "no entry begins after finish");
    const e = h.entry;
    if (e.name.len > 0xffff or h.comment.len > 0xffff) return error.TooLarge;
    const known = known_in orelse raw_info;
    const method = methodOf(h, raw_info);
    const size_known: ?u64 = if (known) |k| k.size else h.size;
    const descriptor = h.descriptor or known == null;
    const sealed: ?aes.Strength = if (w.sealer != null) h.encryption.?.strength else null;
    // Stored contents are as long in the archive as out of it, but for what AES adds.
    const stored_len: ?u64 = if (method == .stored) size_known else null;
    const compressed_known: ?u64 = if (known) |k| k.compressed else if (stored_len) |n| n +| @as(u64, if (sealed) |s| aes.overhead(@backingInt(s)) else 0) else null;
    const big_size = if (size_known) |n| n >= 0xffffffff else false;
    const big_compressed = if (compressed_known) |n| n >= 0xffffffff else false;
    const local_zip64 = switch (h.zip64) {
        .always => true,
        .auto => big_size or big_compressed,
        // The offset's field is the central record's alone.
        .never => if (big_size or big_compressed or w.offset >= 0xffffffff) return error.TooLarge else false,
    };
    var flags: u16 = 0;
    if (descriptor) flags |= format.Flags.descriptor;
    // The encoder's always is; a raw entry's bytes are the caller's to know.
    if (method == .lzma and raw_info == null) flags |= format.Flags.lzma_eos;
    const utf8 = h.utf8 orelse (!text.isAscii(e.name) and text.validUtf8(e.name));
    if (utf8) flags |= format.Flags.utf8;
    if (sealed != null) flags |= format.Flags.encrypted;
    if (flags_in) |old| flags = old;
    const dos = h.dos orelse blk: {
        const d = format.toDos(e.mtime orelse Entry.seconds(0));
        break :blk Dos{ .date = d.date, .time = d.time };
    };
    const need = h.needed orelse @max(needed(method, e.kind, local_zip64), if (sealed != null) needed(.aes, e.kind, false) else 0);

    var extra_buf: [9 + 20 + aes_field_len]u8 = undefined;
    var x: Out = .{ .bytes = &extra_buf };
    if (local_zip64) {
        x.int(u16, format.Extra.zip64);
        x.int(u16, 16);
        x.int(u64, size_known orelse 0);
        x.int(u64, compressed_known orelse 0);
    }
    if (h.extended_time) if (unixTime(e)) |t| {
        x.int(u16, format.Extra.unix_time);
        x.int(u16, 5);
        x.bytes[x.at] = 1;
        x.at += 1;
        x.int(i32, t);
    };
    if (sealed) |strength| x.aesField(strength, method);
    const own_extra = extra_buf[0..x.at];
    if (own_extra.len + h.extra.len > 0xffff) return error.TooLarge;
    // The central record's extra fields and memory, before a byte of the entry
    // is written: the archive never holds an entry its directory has no room
    // for.
    const theirs = h.central_extra orelse h.extra;
    if (central_extra_len + theirs.len > 0xffff) return error.TooLarge;
    try w.directory.ensureUnusedCapacity(w.gpa, format.central_len + e.name.len + central_extra_len + theirs.len + h.comment.len);

    const local_offset = w.offset;
    var rec: [format.local_len]u8 = undefined;
    var f: Out = .{ .bytes = &rec };
    f.int(u32, format.local_sig);
    f.int(u16, need);
    f.int(u16, flags);
    f.int(u16, @backingInt(if (sealed != null) .aes else method));
    f.int(u16, dos.time);
    f.int(u16, dos.date);
    f.int(u32, if (known) |k| (if (h.descriptor or sealed != null) 0 else k.crc) else 0);
    f.int(u32, if (local_zip64) 0xffffffff else if (compressed_known) |n| (if (h.descriptor and method != .stored) 0 else @as(u32, @intCast(n))) else 0);
    f.int(u32, if (local_zip64) 0xffffffff else if (size_known) |n| @as(u32, @intCast(n)) else 0);
    f.int(u16, @intCast(e.name.len));
    f.int(u16, @intCast(own_extra.len + h.extra.len));
    try w.put(&rec);
    try w.put(e.name);
    try w.put(own_extra);
    try w.put(h.extra);
    w.current = .{
        .header = h,
        .method = method,
        .flags = flags,
        .needed = need,
        .local_offset = local_offset,
        .local_zip64 = local_zip64,
        .descriptor = descriptor,
        .raw = raw_info,
        .dos = dos,
        .sealed = sealed,
    };
}

fn unixTime(e: Entry) ?i32 {
    const t = e.mtime orelse return null;
    return std.math.cast(i32, time.wholeSeconds(t));
}

/// The descriptor if the entry has one, and its central record.
fn close(w: *Writer) EndError!void {
    const cur = w.current.?;
    defer w.current = null;
    // AE-2 has none: it would tell short contents without the password.
    const crc = if (cur.sealed != null) 0 else cur.crc.final();
    const zip64_needed = cur.size >= 0xffffffff or cur.compressed >= 0xffffffff;
    if (zip64_needed and cur.header.zip64 == .never) return error.TooLarge;
    if (cur.descriptor) {
        var rec: [24]u8 = undefined;
        var f: Out = .{ .bytes = &rec };
        f.int(u32, format.descriptor_sig);
        f.int(u32, crc);
        if (cur.local_zip64 or zip64_needed) {
            f.int(u64, cur.compressed);
            f.int(u64, cur.size);
        } else {
            f.int(u32, @intCast(cur.compressed));
            f.int(u32, @intCast(cur.size));
        }
        try w.put(rec[0..f.at]);
    }
    w.central(cur, crc);
}

/// The longest extra fields of the writer's own in a central record: ZIP64's
/// three values, the modification time and WinZip's AES field.
const central_extra_len = 4 + 24 + 9 + aes_field_len;
const aes_field_len = 11;

/// Into the memory `start` reserved, its extra fields within a record's
/// length as `start` checked.
fn central(w: *Writer, cur: Current, crc: u32) void {
    const h = cur.header;
    const e = h.entry;
    const big_size = cur.size >= 0xffffffff;
    const big_compressed = cur.compressed >= 0xffffffff;
    const big_offset = cur.local_offset >= 0xffffffff;
    var extra_buf: [central_extra_len]u8 = undefined;
    var x: Out = .{ .bytes = &extra_buf };
    if (big_size or big_compressed or big_offset) {
        x.int(u16, format.Extra.zip64);
        x.int(u16, 8 * (@as(u16, @intFromBool(big_size)) + @intFromBool(big_compressed) + @intFromBool(big_offset)));
        if (big_size) x.int(u64, cur.size);
        if (big_compressed) x.int(u64, cur.compressed);
        if (big_offset) x.int(u64, cur.local_offset);
    }
    if (h.extended_time) if (unixTime(e)) |t| {
        x.int(u16, format.Extra.unix_time);
        x.int(u16, 5);
        x.bytes[x.at] = 1;
        x.at += 1;
        x.int(i32, t);
    };
    if (cur.sealed) |strength| x.aesField(strength, cur.method);
    const theirs = h.central_extra orelse h.extra;
    const extra_len = x.at + theirs.len;
    const needed_now = if (h.needed == null and (big_size or big_compressed or big_offset)) @max(cur.needed, 45) else cur.needed;
    var rec: [format.central_len]u8 = undefined;
    var f: Out = .{ .bytes = &rec };
    f.int(u32, format.central_sig);
    f.int(u16, h.made_by orelse w.options.made_by);
    f.int(u16, needed_now);
    f.int(u16, cur.flags);
    f.int(u16, @backingInt(if (cur.sealed != null) .aes else cur.method));
    f.int(u16, cur.dos.time);
    f.int(u16, cur.dos.date);
    f.int(u32, crc);
    f.int(u32, if (big_compressed) 0xffffffff else @intCast(cur.compressed));
    f.int(u32, if (big_size) 0xffffffff else @intCast(cur.size));
    f.int(u16, @intCast(e.name.len));
    f.int(u16, @intCast(extra_len));
    f.int(u16, @intCast(h.comment.len));
    f.int(u16, 0);
    f.int(u16, h.internal);
    f.int(u32, h.external orelse defaultExternal(e));
    f.int(u32, if (big_offset) 0xffffffff else @intCast(cur.local_offset));
    w.directory.appendSliceAssumeCapacity(&rec);
    w.directory.appendSliceAssumeCapacity(e.name);
    w.directory.appendSliceAssumeCapacity(extra_buf[0..x.at]);
    w.directory.appendSliceAssumeCapacity(theirs);
    w.directory.appendSliceAssumeCapacity(h.comment);
    w.count += 1;
}

//=========================================================================
// The two writers an entry's bytes pass through

/// Compressed bytes to the archive, counted.
fn drainCounter(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const w: *Writer = @alignCast(@fieldParentPtr("counter", io_w)); // safe: the vtable is installed only on a Writer's counter
    const cur = &w.current.?;
    try w.counted(cur, io_w.buffered());
    io_w.end = 0;
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        try w.counted(cur, bytes);
        n += bytes.len;
    }
    const last = data[data.len - 1];
    for (0..splat) |_| try w.counted(cur, last);
    return n + last.len * splat;
}

fn counted(w: *Writer, cur: *Current, bytes: []const u8) Io.Writer.Error!void {
    if (cur.raw) |r| if (bytes.len > r.compressed - cur.compressed) {
        w.failure = error.TooLong;
        return error.WriteFailed;
    };
    try w.output.writeAll(bytes);
    w.offset += bytes.len;
    cur.compressed += bytes.len;
}

/// Contents from the caller, hashed and counted, to the encoder.
fn drainFront(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const w: *Writer = @alignCast(@fieldParentPtr("front", io_w)); // safe: the vtable is installed only on a Writer's front
    const cur = &w.current.?;
    const sink = w.encoder.?.writer();
    try w.hashed(cur, sink, io_w.buffered());
    io_w.end = 0;
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        try w.hashed(cur, sink, bytes);
        n += bytes.len;
    }
    const last = data[data.len - 1];
    for (0..splat) |_| try w.hashed(cur, sink, last);
    return n + last.len * splat;
}

fn hashed(w: *Writer, cur: *Current, sink: *Io.Writer, bytes: []const u8) Io.Writer.Error!void {
    if (cur.header.size) |declared| if (bytes.len > declared - cur.size) {
        w.failure = error.TooLong;
        return error.WriteFailed;
    };
    cur.crc.update(bytes);
    cur.size += bytes.len;
    try sink.writeAll(bytes);
}
