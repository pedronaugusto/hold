//! Reads a tar archive forward from any `std.Io.Reader`, one entry at a
//! time: v7, ustar, pax (local and global headers) and GNU (long names and
//! links, base-256 numbers, old sparse files), and sparse files as pax
//! 0.0, 0.1 and 1.0 describe them. An entry's contents are read through
//! `contents()`, holes of a sparse file as zeros; `next` passes over what
//! the caller left unread.
//!
//! Every length a header declares is checked against `Limits` before it
//! is read; a header that is no header is `error.Invalid`, and an archive
//! that ends inside an entry `error.Truncated`.
const Reader = @This();

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const header = @import("header.zig");
const pax = @import("pax.zig");
const Entry = @import("../Entry.zig");
const Limits = @import("../Limits.zig");
const Diagnostic = @import("../Diagnostic.zig");
const Bounded = @import("../Bounded.zig");

pub const Options = struct {
    limits: Limits = .{},
    diagnostic: ?*Diagnostic = null,
    /// Archives written one after another (`cat a.tar b.tar`) are read
    /// as one: a block of zeros is passed over, and the input's end is the
    /// end. Each archive's
    /// global pax records end with it. Without this the first archive's end
    /// is the end; with it, bytes after the zeros that are no header are
    /// `error.Invalid`.
    concatenated: bool = false,
};

pub const Segment = header.Segment;

/// How the current entry was written.
pub const Format = enum { v7, ustar, pax, gnu };

/// Private: the allocator of the header buffers.
gpa: Allocator,
/// Private: the archive.
input: *Io.Reader,
options: Options,
/// Private: the archive's offset at the input's position.
offset: u64 = 0,
/// Private: entries returned so far.
entries: u64 = 0,
/// Private: what `next` failed with, for every later call.
failed: ?NextError = null,
/// Private: the trailer was read.
done: bool = false,
/// Private: the current entry's header, which its fields borrow.
block: header.Block = undefined,
/// Private: a ustar name joined from its prefix and name.
joined: [header.prefix.len + 1 + header.name.len]u8 = undefined,
/// Private: the current entry's pax records, GNU long name and link, each
/// read whole into its own allocation and released at the next entry.
local: []u8 = &.{},
long_name: []u8 = &.{},
long_link: []u8 = &.{},
/// Private: the pax records every later entry takes, each key once: by the
/// key, its one allocation, the key and then its last value; and their
/// length as records.
global: Globals = .empty,
global_len: u64 = 0,
/// Private: the current entry's sparse map, empty for a plain file.
sparse: std.ArrayList(Segment) = .empty,
/// Private: the current entry's typeflag and format.
flag: u8 = 0,
format: Format = .ustar,
/// Private: a pax header was read, so a hard link's size is its data's
/// (POSIX.1-2001); before pax, writers put a size on hard links with no
/// data after them, and readers ignore it.
pax_seen: bool = false,
/// Private: the bytes of a pax 1.0 sparse map read at the data's start.
map_used: u64 = 0,
/// Private: the contents' reader and where it is.
reader: Contents,

/// The type of a reader's private `global`.
pub const Globals = std.array_hash_map.String([]const u8);

pub const NextError = error{
    /// A header, a number in one or a pax record is malformed, or a
    /// checksum disagrees.
    Invalid,
    /// The archive ended inside a header or an entry's data.
    Truncated,
    /// A length or count past `Options.limits`.
    LimitExceeded,
    /// The archive's input failed: its own error says why.
    ReadFailed,
    OutOfMemory,
};

/// `buffer` holds the contents' reads; any length, zero included, works
/// with `stream`-based reads (`streamRemaining`, `discard`), and the
/// buffered reads (`peek`, `take`) need it as long as what they ask.
pub fn init(gpa: Allocator, input: *Io.Reader, buffer: []u8, options: Options) Reader {
    return .{
        .gpa = gpa,
        .input = input,
        .options = options,
        .reader = .{ .interface = .{ .vtable = &Contents.vtable, .buffer = buffer, .seek = 0, .end = 0 } },
    };
}

pub fn deinit(r: *Reader) void {
    r.releaseExtensions();
    r.releaseGlobal();
    r.global.deinit(r.gpa);
    r.sparse.deinit(r.gpa);
    r.* = undefined;
}

/// The next entry, or null after the archive's end. Its slices borrow from
/// the reader until the next call. Once it has failed, every later call gives
/// the same error: where the archive then stands is not known.
pub fn next(r: *Reader) NextError!?Entry {
    if (r.failed) |e| return e;
    if (r.reader.input_failed) return error.ReadFailed;
    return r.readNext() catch |e| {
        r.failed = e;
        if (e == error.ReadFailed) r.reader.input_failed = true;
        return e;
    };
}

fn readNext(r: *Reader) NextError!?Entry {
    if (r.done) return null;
    try r.skipRest();
    r.releaseExtensions();
    r.sparse.clearRetainingCapacity();
    var saw_extension = false;
    while (true) {
        const at = r.offset;
        if (!try r.readBlock(&r.block, saw_extension)) {
            r.done = true;
            return null;
        }
        if (header.isZero(&r.block)) {
            if (r.options.concatenated) {
                // What the archive said of entries still to come ends here.
                r.releaseExtensions();
                r.releaseGlobal();
                r.pax_seen = false;
                saw_extension = false;
                continue;
            }
            // The trailer is two zero blocks, but the first ends the
            // archive: what follows it is padding, often a tape's old
            // bytes, and libarchive reads no further either. An extended
            // header with no entry after it describes nothing.
            r.done = true;
            return null;
        }
        if (!header.checksumValid(&r.block)) return r.fail(at, .checksum, error.Invalid);
        const flag = r.block[header.typeflag];
        const size = header.unsigned(header.size.of(&r.block)) catch return r.fail(at, .header_field, error.Invalid);
        switch (flag) {
            'A' => {
                // A Solaris ACL for the next entry: ACLs are not read, so
                // its data is passed over as the extension it is.
                try r.skipData(size, at);
                saw_extension = true;
            },
            'x', 'X' => {
                try r.readExtension(&r.local, size, at);
                try r.checkRecords(r.local, at);
                r.pax_seen = true;
                saw_extension = true;
            },
            'g' => {
                var data: []u8 = &.{};
                defer r.gpa.free(data);
                try r.readExtension(&data, size, at);
                try r.checkRecords(data, at);
                try r.mergeGlobal(data, at);
                r.pax_seen = true;
                saw_extension = true;
            },
            'L' => {
                try r.readExtension(&r.long_name, size, at);
                saw_extension = true;
            },
            'K' => {
                try r.readExtension(&r.long_link, size, at);
                saw_extension = true;
            },
            else => return try r.entry(at, flag, size),
        }
    }
}

/// The current entry's contents: exactly `Entry.size` bytes, then
/// `error.EndOfStream`. An `error.ReadFailed` is the archive's input or,
/// when `err()` names one, the archive itself. Once the input has failed
/// inside them every later read of them is `error.ReadFailed`, and so is
/// `next`: a read that fails does not say how far it got.
pub fn contents(r: *Reader) *Io.Reader {
    return &r.reader.interface;
}

/// The error behind the contents' `error.ReadFailed`, when it was the
/// archive's and not the input's.
pub fn err(r: *const Reader) ?ContentsError {
    return r.reader.failure;
}

/// The current entry's typeflag, for flags that `Entry.Kind` folds.
pub fn typeflag(r: *const Reader) u8 {
    return r.flag;
}

/// The dialect the current entry was written in.
pub fn dialect(r: *const Reader) Format {
    return r.format;
}

/// The current entry's sparse map, empty for a file stored whole.
pub fn segments(r: *const Reader) []const Segment {
    return r.sparse.items;
}

/// The current entry's pax records in order, then the global ones it takes,
/// each key once and in no order; a key may appear in both, the entry's own
/// applying.
pub fn records(r: *const Reader) Records {
    return .{ .local = .{ .data = r.local }, .global = r.global.iterator() };
}

pub const Records = struct {
    local: pax.Iterator,
    global: Globals.Iterator,

    pub fn next(it: *Records) ?pax.Record {
        // Checked when they were read.
        if (it.local.next() catch aegis.assert.never("checked by checkRecords")) |rec| return rec;
        const kept = it.global.next() orelse return null;
        const key = kept.key_ptr.*;
        return .{ .key = key, .value = kept.value_ptr.*[key.len..] };
    }
};

/// The current entry's extended attributes: pax `SCHILY.xattr.<name>`
/// records, the values raw.
pub fn xattrs(r: *const Reader) Xattrs {
    return .{ .records = r.records() };
}

pub const Xattrs = struct {
    records: Records,
    pub fn next(it: *Xattrs) ?pax.Record {
        while (it.records.next()) |rec| {
            const lead = "SCHILY.xattr.";
            if (std.mem.startsWith(u8, rec.key, lead) and rec.key.len > lead.len) return .{ .key = rec.key[lead.len..], .value = rec.value };
        }
        return null;
    }
};

//=========================================================================
// Headers

fn fail(r: *Reader, at: u64, reason: Diagnostic.Reason, e: anytype) @TypeOf(e) {
    Diagnostic.set(r.options.diagnostic, r.entries, at, reason);
    return e;
}

/// Reads a whole block; false at the archive's end, exactly between
/// blocks and with no extension header pending.
fn readBlock(r: *Reader, b: *header.Block, pending: bool) NextError!bool {
    const n = r.input.readSliceShort(b) catch return error.ReadFailed;
    r.offset += n;
    if (n == header.block_len) return true;
    if (n == 0 and !pending) return false;
    return r.fail(r.offset, .truncated, error.Truncated);
}

/// An extension header's data, bounded, then its padding.
fn readExtension(r: *Reader, data: *[]u8, size: u64, at: u64) NextError!void {
    if (Limits.over(r.options.limits.header, size)) return r.fail(at, .header_limit, error.LimitExceeded);
    // A second extension of a kind before the entry replaces the first.
    r.gpa.free(data.*);
    data.* = &.{};
    data.* = try r.gpa.alloc(u8, @intCast(size));
    r.input.readSliceAll(data.*) catch |e| switch (e) {
        error.EndOfStream => return r.fail(r.offset, .truncated, error.Truncated),
        error.ReadFailed => return error.ReadFailed,
    };
    r.offset += size;
    try r.skipInput(padding(size));
}

/// An extension's data passed over unread, after its bound is checked.
fn skipData(r: *Reader, size: u64, at: u64) NextError!void {
    if (Limits.over(r.options.limits.header, size)) return r.fail(at, .header_limit, error.LimitExceeded);
    try r.skipInput(size);
    try r.skipInput(padding(size));
}

fn checkRecords(r: *Reader, data: []const u8, at: u64) NextError!void {
    var it: pax.Iterator = .{ .data = data };
    while (it.next() catch return r.fail(at, .pax_record, error.Invalid)) |_| {}
}

/// The global records after a `g` header: each key the header names takes
/// its last value there, an empty one removing it. One pass over the
/// header, whatever is held already.
fn mergeGlobal(r: *Reader, data: []const u8, at: u64) NextError!void {
    var it: pax.Iterator = .{ .data = data };
    while (it.next() catch aegis.assert.never("checked by checkRecords")) |rec| {
        if (rec.value.len == 0) {
            const old = r.global.fetchSwapRemove(rec.key) orelse continue;
            r.global_len -= pax.recordLen(old.key, old.value[old.key.len..]);
            r.gpa.free(old.value);
            continue;
        }
        if (r.globalValue(rec.key)) |v| if (std.mem.eql(u8, v, rec.value)) continue;
        const kept = try r.gpa.alloc(u8, rec.key.len + rec.value.len);
        errdefer r.gpa.free(kept);
        @memcpy(kept[0..rec.key.len], rec.key);
        @memcpy(kept[rec.key.len..], rec.value);
        const slot = try r.global.getOrPut(r.gpa, kept[0..rec.key.len]);
        if (slot.found_existing) {
            r.global_len -= pax.recordLen(slot.key_ptr.*, slot.value_ptr.*[slot.key_ptr.len..]);
            r.gpa.free(slot.value_ptr.*);
        }
        slot.key_ptr.* = kept[0..rec.key.len];
        slot.value_ptr.* = kept;
        r.global_len += pax.recordLen(rec.key, rec.value);
    }
    if (Limits.over(r.options.limits.header, r.global_len)) return r.fail(at, .header_limit, error.LimitExceeded);
}

/// The global record's value for `key`.
fn globalValue(r: *const Reader, key: []const u8) ?[]const u8 {
    return (r.global.get(key) orelse return null)[key.len..];
}

/// The last value `data` gives `key`.
fn find(data: []const u8, key: []const u8) ?[]const u8 {
    var it: pax.Iterator = .{ .data = data };
    var found: ?[]const u8 = null;
    while (it.next() catch null) |rec| {
        if (std.mem.eql(u8, rec.key, key)) found = rec.value;
    }
    return found;
}

/// The value an entry takes for `key`: its own record's, else the global
/// one's; an empty local value unsets the global one.
fn value(r: *const Reader, key: []const u8) ?[]const u8 {
    if (find(r.local, key)) |v| return if (v.len == 0) null else v;
    return r.globalValue(key);
}

/// The value of a sparse record, `GNU.sparse.<name>`: the entry's own only,
/// since a map describes one file.
fn sparseValue(r: *const Reader, comptime name: []const u8) ?[]const u8 {
    const v = find(r.local, "GNU.sparse." ++ name) orelse return null;
    return if (v.len == 0) null else v;
}

/// The current entry's extensions' data, freed.
fn releaseExtensions(r: *Reader) void {
    inline for (.{ &r.local, &r.long_name, &r.long_link }) |data| {
        r.gpa.free(data.*);
        data.* = &.{};
    }
}

/// The global records, freed.
fn releaseGlobal(r: *Reader) void {
    for (r.global.values()) |held| r.gpa.free(held);
    r.global.clearRetainingCapacity();
    r.global_len = 0;
}

/// A GNU long name or link without the NULs that pad it.
fn trimNul(bytes: []const u8) []const u8 {
    return std.mem.trimEnd(u8, bytes, "\x00");
}

fn padding(size: u64) u64 {
    return (header.block_len - size % header.block_len) % header.block_len;
}

fn skipInput(r: *Reader, n: u64) NextError!void {
    Bounded.skip(r.input, n) catch |e| switch (e) {
        error.EndOfStream => return r.fail(r.offset, .truncated, error.Truncated),
        error.ReadFailed => return error.ReadFailed,
    };
    r.offset += n;
}

/// Passes over what the caller left of the last entry's data and its
/// padding.
fn skipRest(r: *Reader) NextError!void {
    const c = &r.reader;
    c.interface.seek = 0;
    c.interface.end = 0;
    const rest = c.data_left;
    const pad = c.padding;
    c.data_left = 0;
    c.padding = 0;
    c.logical_left = 0;
    try r.skipInput(rest);
    try r.skipInput(pad);
}

fn number(r: *Reader, field: header.Field, at: u64) NextError!u64 {
    return header.unsigned(field.of(&r.block)) catch r.fail(at, .header_field, error.Invalid);
}

fn paxNumber(r: *Reader, key: []const u8, at: u64) NextError!?u64 {
    const v = r.value(key) orelse return null;
    return pax.parseNumber(v) catch r.fail(at, .pax_record, error.Invalid);
}

/// The length a pax record's value gives: as in a header's own field, no
/// more than an i64 holds, so that no offset past it overflows.
fn paxSize(r: *Reader, text: ?[]const u8, at: u64) NextError!?u64 {
    const n = pax.parseNumber(text orelse return null) catch return r.fail(at, .pax_record, error.Invalid);
    if (n > std.math.maxInt(i64)) return r.fail(at, .pax_record, error.Invalid);
    return n;
}

fn paxTime(r: *Reader, key: []const u8, at: u64) NextError!?Io.Timestamp {
    const v = r.value(key) orelse return null;
    return pax.parseTime(v) catch r.fail(at, .pax_record, error.Invalid);
}

fn headerTime(r: *Reader, field: header.Field, at: u64) NextError!Io.Timestamp {
    const s = header.signed(field.of(&r.block)) catch return r.fail(at, .header_field, error.Invalid);
    return Entry.seconds(s);
}

/// The entry whose header is in `r.block`, with what its extension headers
/// say over what its own fields say.
fn entry(r: *Reader, at: u64, flag: u8, header_size: u64) NextError!Entry {
    if (Limits.full(r.options.limits.entries, r.entries)) return r.fail(at, .entries_limit, error.LimitExceeded);
    const d = header.dialect(&r.block);
    r.flag = flag;
    r.format = if (r.local.len != 0 or r.global.count() != 0) .pax else switch (d) {
        .v7 => .v7,
        .ustar => .ustar,
        .gnu => .gnu,
    };

    // Names: the entry's own pax record, a GNU long header, a global
    // record, then the header's fields.
    var e: Entry = .{ .name = "" };
    const charset_binary = if (r.value("hdrcharset")) |cs| std.mem.eql(u8, cs, "BINARY") else false;
    if (r.value("path")) |p| {
        e.name = p;
        e.encoding = if (charset_binary) .unspecified else .utf8;
    } else if (trimNul(r.long_name).len != 0) {
        e.name = trimNul(r.long_name);
    } else {
        const n = header.string(header.name.of(&r.block));
        const pre = if (d == .ustar) header.string(header.prefix.of(&r.block)) else "";
        if (pre.len != 0) {
            @memcpy(r.joined[0..pre.len], pre);
            r.joined[pre.len] = '/';
            @memcpy(r.joined[pre.len + 1 ..][0..n.len], n);
            e.name = r.joined[0 .. pre.len + 1 + n.len];
        } else e.name = n;
    }
    if (r.value("linkpath")) |l| {
        e.link = l;
    } else if (trimNul(r.long_link).len != 0) {
        e.link = trimNul(r.long_link);
    } else e.link = header.string(header.linkname.of(&r.block));

    e.mode = @intCast((try r.number(header.mode, at)) & 0o7777);
    e.uid = try r.paxNumber("uid", at) orelse try r.number(header.uid, at);
    e.gid = try r.paxNumber("gid", at) orelse try r.number(header.gid, at);
    e.uname = r.value("uname") orelse header.string(header.uname.of(&r.block));
    e.gname = r.value("gname") orelse header.string(header.gname.of(&r.block));
    e.mtime = try r.paxTime("mtime", at) orelse try r.headerTime(header.mtime, at);
    e.atime = try r.paxTime("atime", at);
    e.ctime = try r.paxTime("ctime", at);
    if (d == .gnu) {
        // GNU's times sit where ustar has its prefix; zero means unset.
        if (e.atime == null and !allZeroOrNul(header.gnu_atime.of(&r.block))) e.atime = try r.headerTime(header.gnu_atime, at);
        if (e.ctime == null and !allZeroOrNul(header.gnu_ctime.of(&r.block))) e.ctime = try r.headerTime(header.gnu_ctime, at);
    }
    if (d != .v7) {
        e.device = .{
            .major = std.math.cast(u32, try r.paxNumber("SCHILY.devmajor", at) orelse try r.number(header.devmajor, at)) orelse return r.fail(at, .header_field, error.Invalid),
            .minor = std.math.cast(u32, try r.paxNumber("SCHILY.devminor", at) orelse try r.number(header.devminor, at)) orelse return r.fail(at, .header_field, error.Invalid),
        };
    }

    e.kind = switch (flag) {
        0, '0', '7' => .file,
        '1' => .hardlink,
        '2' => .symlink,
        '3' => .character_device,
        '4' => .block_device,
        '5', 'D' => .directory,
        '6' => .fifo,
        'S' => .file,
        'V', 'M' => .other,
        // POSIX: an unknown typeflag is read as a regular file.
        else => .file,
    };
    // A file whose name ends in `/` is a directory, as v7 writers mark one
    // and some since that write a later dialect's header; libarchive reads
    // it so in every dialect. An old GNU sparse file is one by its flag.
    if (e.kind == .file and flag != 'S' and std.mem.endsWith(u8, e.name, "/")) e.kind = .directory;

    // Which entries carry data after their header. A directory, by its flag
    // or by its name, a link or a device carries none whatever its size
    // field says, as libarchive reads them (some writers put a size there);
    // a GNU dump directory and a multi-volume continuation carry data no
    // one reads, which is passed over.
    const has_data = switch (e.kind) {
        .file => true,
        .hardlink => r.pax_seen,
        else => false,
    };
    const stored = has_data or flag == 'D' or flag == 'M';

    const data_size = try r.paxSize(r.value("size"), at) orelse header_size;
    var logical = data_size;
    var sparse = false;
    if (flag == 'S') {
        logical = try r.number(header.gnu_realsize, at);
        try r.oldSparse(at);
        sparse = true;
    } else if (has_data) {
        // Only contents have a sparse map: the records say nothing of an
        // entry that has none.
        if (try r.paxSparse(at, data_size)) |real| {
            logical = real.size;
            if (real.name) |n| e.name = n;
            sparse = true;
        }
    }

    const c = &r.reader;
    c.* = .{ .interface = c.interface, .input = r.input, .owner = r };
    c.interface.seek = 0;
    c.interface.end = 0;
    c.data_left = if (stored) data_size else 0;
    c.padding = if (stored) padding(data_size) else 0;
    c.logical_left = if (has_data) logical else 0;
    if (sparse) {
        try r.checkSparse(at, logical);
        c.sparse = true;
    }
    e.size = if (has_data) logical else 0;
    r.entries += 1;
    return e;
}

fn allZeroOrNul(field: []const u8) bool {
    for (field) |c| if (c != 0 and c != '0' and c != ' ') return false;
    return true;
}

//=========================================================================
// Sparse files

/// The four pairs in an old GNU sparse header and its extension blocks.
fn oldSparse(r: *Reader, at: u64) NextError!void {
    var extended = try r.sparsePairs(r.block[header.gnu_sparse..][0 .. header.gnu_sparse_entries * 24], at);
    extended = extended and r.block[header.gnu_isextended] != 0;
    var ext_bytes: u64 = 0;
    while (extended) {
        var ext: header.Block = undefined;
        if (!try r.readBlock(&ext, true)) unreachable; // unreachable: readBlock fails when pending
        ext_bytes += header.block_len;
        if (Limits.over(r.options.limits.header, ext_bytes)) return r.fail(at, .header_limit, error.LimitExceeded);
        _ = try r.sparsePairs(ext[0 .. header.gnu_ext_entries * 24], at);
        extended = ext[header.gnu_ext_isextended] != 0;
    }
}

/// Appends the (offset, numbytes) pairs of 12-byte fields until an empty
/// one; true if every slot was full.
fn sparsePairs(r: *Reader, area: []const u8, at: u64) NextError!bool {
    var i: usize = 0;
    while (i + 24 <= area.len) : (i += 24) {
        if (area[i] == 0) return false;
        const off = header.unsigned(area[i..][0..12]) catch return r.fail(at, .sparse_map, error.Invalid);
        const len = header.unsigned(area[i + 12 ..][0..12]) catch return r.fail(at, .sparse_map, error.Invalid);
        try r.sparse.append(r.gpa, .{ .offset = off, .len = len });
    }
    return true;
}

const PaxSparse = struct { size: u64, name: ?[]const u8 };

/// A pax sparse file's map (0.0, 0.1 or 1.0), or null for a file stored
/// whole.
fn paxSparse(r: *Reader, at: u64, data_size: u64) NextError!?PaxSparse {
    const major = r.sparseValue("major");
    if (major) |m| {
        if (!std.mem.eql(u8, m, "1") or !std.mem.eql(u8, r.sparseValue("minor") orelse "", "0")) return r.fail(at, .sparse_map, error.Invalid);
        const size = try r.paxSize(r.sparseValue("realsize"), at) orelse return r.fail(at, .sparse_map, error.Invalid);
        try r.sparseMapInData(at, data_size);
        return .{ .size = size, .name = r.sparseValue("name") };
    }
    if (r.sparseValue("map")) |map| {
        // 0.1: "offset,numbytes,offset,numbytes...".
        const size = try r.paxSize(r.sparseValue("size"), at) orelse return r.fail(at, .sparse_map, error.Invalid);
        if (map.len != 0) {
            var it = std.mem.splitScalar(u8, map, ',');
            while (it.next()) |off_text| {
                const len_text = it.next() orelse return r.fail(at, .sparse_map, error.Invalid);
                const off = pax.parseNumber(off_text) catch return r.fail(at, .sparse_map, error.Invalid);
                const len = pax.parseNumber(len_text) catch return r.fail(at, .sparse_map, error.Invalid);
                try r.sparse.append(r.gpa, .{ .offset = off, .len = len });
            }
        }
        return .{ .size = size, .name = r.sparseValue("name") };
    }
    if (r.sparseValue("size")) |_| {
        // 0.0: the pairs as repeated records, in order.
        const size = try r.paxSize(r.sparseValue("size"), at) orelse return r.fail(at, .sparse_map, error.Invalid);
        var it: pax.Iterator = .{ .data = r.local };
        var pending: ?u64 = null;
        while (it.next() catch return r.fail(at, .sparse_map, error.Invalid)) |rec| {
            if (std.mem.eql(u8, rec.key, "GNU.sparse.offset")) {
                if (pending != null) return r.fail(at, .sparse_map, error.Invalid);
                pending = pax.parseNumber(rec.value) catch return r.fail(at, .sparse_map, error.Invalid);
            } else if (std.mem.eql(u8, rec.key, "GNU.sparse.numbytes")) {
                const off = pending orelse return r.fail(at, .sparse_map, error.Invalid);
                const len = pax.parseNumber(rec.value) catch return r.fail(at, .sparse_map, error.Invalid);
                try r.sparse.append(r.gpa, .{ .offset = off, .len = len });
                pending = null;
            }
        }
        if (pending != null) return r.fail(at, .sparse_map, error.Invalid);
        return .{ .size = size, .name = r.sparseValue("name") };
    }
    return null;
}

/// 1.0's map, at the start of the data: decimal lines, the count first,
/// padded to a block; what follows is the data.
fn sparseMapInData(r: *Reader, at: u64, data_size: u64) NextError!void {
    var used: u64 = 0;
    var line: [24]u8 = undefined;
    const count = try r.mapLine(&line, &used, at, data_size);
    if (Limits.over(r.options.limits.header, count *| 16)) return r.fail(at, .header_limit, error.LimitExceeded);
    for (0..@intCast(count)) |_| {
        const off = try r.mapLine(&line, &used, at, data_size);
        const len = try r.mapLine(&line, &used, at, data_size);
        try r.sparse.append(r.gpa, .{ .offset = off, .len = len });
    }
    const pad = padding(used);
    if (used + pad > data_size) return r.fail(at, .sparse_map, error.Invalid);
    try r.skipInput(pad);
    used += pad;
    // The data now starts after the map; the entry's data shrinks by it.
    r.map_used = used;
}

/// A number of the map, on a line of its own. Lines starting with `#`
/// before it are comments (`#!gnu-sparse-format`, `#format:1.0`), as
/// libarchive reads them.
fn mapLine(r: *Reader, line: *[24]u8, used: *u64, at: u64, data_size: u64) NextError!u64 {
    var n: usize = 0;
    var comment = false;
    while (true) {
        if (used.* >= data_size or n == line.len) return r.fail(at, .sparse_map, error.Invalid);
        // Not `takeByte`, which needs the input to have a buffer.
        var one: [1]u8 = undefined;
        r.input.readSliceAll(&one) catch |e| switch (e) {
            error.EndOfStream => return r.fail(r.offset, .truncated, error.Truncated),
            error.ReadFailed => return error.ReadFailed,
        };
        const c = one[0];
        r.offset += 1;
        used.* += 1;
        if (n == 0 and !comment and c == '#') {
            comment = true;
        } else if (comment) {
            if (c == '\n') comment = false;
        } else if (c == '\n') {
            break;
        } else {
            line[n] = c;
            n += 1;
        }
    }
    return std.fmt.parseUnsigned(u64, line[0..n], 10) catch r.fail(at, .sparse_map, error.Invalid);
}

/// Runs in order, apart, inside the file, and within the data the archive
/// stores.
fn checkSparse(r: *Reader, at: u64, logical: u64) NextError!void {
    const c = &r.reader;
    c.data_left -= r.map_used;
    c.padding = padding(c.data_left + r.map_used);
    r.map_used = 0;
    var end: u64 = 0;
    var stored: u64 = 0;
    for (r.sparse.items) |s| {
        if (s.offset < end) return r.fail(at, .sparse_map, error.Invalid);
        end = std.math.add(u64, s.offset, s.len) catch return r.fail(at, .sparse_map, error.Invalid);
        if (end > logical) return r.fail(at, .sparse_map, error.Invalid);
        stored += s.len;
    }
    // Bytes past the last run are passed over, as libarchive passes them.
    if (stored > c.data_left) return r.fail(at, .sparse_map, error.Invalid);
}

//=========================================================================
// Contents

pub const ContentsError = error{
    /// The archive ended inside the entry's data.
    Truncated,
};

/// The current entry's contents, as a `std.Io.Reader`: the type of a
/// reader's private `reader`.
pub const Contents = struct {
    interface: Io.Reader,
    input: *Io.Reader = undefined,
    owner: *Reader = undefined,
    /// The archive's data bytes left, map and runs included.
    data_left: u64 = 0,
    padding: u64 = 0,
    /// The contents' bytes left, holes included.
    logical_left: u64 = 0,
    /// The contents' position, for the sparse map.
    position: u64 = 0,
    sparse: bool = false,
    run: usize = 0,
    /// The input failed: where it stands in the entry is not known.
    input_failed: bool = false,
    failure: ?ContentsError = null,

    const vtable: Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const c: *Contents = @fieldParentPtr("interface", io_r);
        if (c.input_failed) return error.ReadFailed;
        if (c.logical_left == 0) return error.EndOfStream;
        const span = c.next();
        const want = limit.min(.limited64(span.len));
        if (span.hole) {
            // A hole may be gigabytes: written a piece at a time.
            const n = want.minInt(64 * 1024);
            try w.splatByteAll(0, n);
            c.advance(n, false);
            return n;
        }
        const n = c.input.stream(w, want) catch |e| switch (e) {
            error.EndOfStream => return c.truncated(),
            error.ReadFailed => return c.inputFailed(),
            error.WriteFailed => return error.WriteFailed,
        };
        c.advance(n, true);
        return n;
    }

    fn discard(io_r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
        const c: *Contents = @fieldParentPtr("interface", io_r);
        if (c.input_failed) return error.ReadFailed;
        if (c.logical_left == 0) return error.EndOfStream;
        const span = c.next();
        const want = limit.min(.limited64(span.len));
        if (span.hole) {
            c.advance(@backingInt(want), false);
            return @backingInt(want);
        }
        const n = c.input.discard(want) catch |e| switch (e) {
            error.EndOfStream => return c.truncated(),
            error.ReadFailed => return c.inputFailed(),
        };
        c.advance(n, true);
        return n;
    }

    fn inputFailed(c: *Contents) error{ReadFailed} {
        c.input_failed = true;
        return error.ReadFailed;
    }

    fn truncated(c: *Contents) error{ReadFailed} {
        c.failure = error.Truncated;
        Diagnostic.set(c.owner.options.diagnostic, c.owner.entries -| 1, c.owner.offset, .truncated);
        return error.ReadFailed;
    }

    const Span = struct { hole: bool, len: u64 };

    /// What comes next: stored bytes or a hole, and how many.
    fn next(c: *Contents) Span {
        if (!c.sparse) return .{ .hole = false, .len = c.logical_left };
        const runs = c.owner.sparse.items;
        while (c.run < runs.len and runs[c.run].offset + runs[c.run].len <= c.position) c.run += 1;
        if (c.run == runs.len) return .{ .hole = true, .len = c.logical_left };
        const s = runs[c.run];
        if (c.position < s.offset) return .{ .hole = true, .len = s.offset - c.position };
        return .{ .hole = false, .len = s.offset + s.len - c.position };
    }

    fn advance(c: *Contents, n: usize, stored: bool) void {
        c.position += n;
        c.logical_left -= n;
        if (stored) {
            c.data_left -= n;
            c.owner.offset += n;
        }
    }
};
