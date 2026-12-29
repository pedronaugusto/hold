//! Reads a cpio archive forward from any `std.Io.Reader`, one entry at a
//! time: what an initramfs and an RPM's payload are, in the new ASCII
//! format with or without checksums, the portable one, or the old binary one
//! of either byte order.
//!
//! The new format keeps a file of several names once, under the last of
//! them, and the names before it have none of its contents. The reader holds
//! those, within `Limits.directory`, gives the file first, and then each of
//! the others as a hard link to it.
//!
//! Every length a header declares is checked against `Limits` before it is
//! read; a header that is no header is `error.Invalid`, and an archive that
//! ends before its trailer `error.Truncated`.
const Reader = @This();

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const header = @import("header.zig");
const Entry = @import("../Entry.zig");
const Limits = @import("../Limits.zig");
const Diagnostic = @import("../Diagnostic.zig");
const Bounded = @import("../Bounded.zig");

/// How an entry is written.
pub const Format = header.Format;

pub const Options = struct {
    /// `entries` bounds the entries, each name of a file one, `header` a
    /// name and a symbolic link's target, and `directory` what is held of
    /// files with several names.
    limits: Limits = .{},
    diagnostic: ?*Diagnostic = null,
};

/// Private: the allocator of the names and of what is held.
gpa: Allocator,
/// Private: the archive.
input: *Io.Reader,
options: Options,
/// Private: the archive's offset of the next header, or of the one being
/// read.
offset: u64 = 0,
/// Private: entries returned so far.
entries: u64 = 0,
/// Private: what `next` failed with, for every later call.
failed: ?NextError = null,
/// Private: the trailer was read.
done: bool = false,
/// Private: the current entry's name and link.
name: std.ArrayList(u8) = .empty,
link: std.ArrayList(u8) = .empty,
/// Private: the current entry's format.
format: Format = .newc,
/// Private: the files with several names, by what those share; the names met
/// before their file, in the archive's order; the memory of the names; and
/// what all of it comes to.
files: std.AutoHashMapUnmanaged(Identity, File) = .empty,
held: std.ArrayList(Held) = .empty,
memory: std.heap.ArenaAllocator,
used: u64 = 0,
/// Private: the held name given next, a link to `target`.
giving: ?usize = null,
target: []const u8 = "",
/// Private: after the trailer, the held names looked at.
settled: usize = 0,
/// Private: the current entry's contents, and the padding after them.
body: Contents,
pad: u64 = 0,

const Identity = struct { major: u32, minor: u32, inode: u32 };

const File = struct {
    /// The name it was given under, once it was.
    name: ?[]const u8 = null,
    /// The first and the last of the names held for it.
    first: ?usize = null,
    last: usize = 0,
};

const Held = struct {
    /// A file with nothing in it, its name in `memory`.
    entry: Entry,
    identity: Identity,
    /// The next name of the same file.
    next: ?usize = null,
};

pub const NextError = error{
    /// A header, a number in one or a name is malformed, or a symbolic
    /// link's target disagrees with its checksum.
    Invalid,
    /// The archive ended before its trailer.
    Truncated,
    /// A length or count past `Options.limits`.
    LimitExceeded,
    /// The archive's input failed: its own error says why.
    ReadFailed,
    OutOfMemory,
};

pub const ContentsError = error{
    /// The archive ended inside the entry's contents.
    Truncated,
    /// The contents' bytes do not come to the sum their header has, in the
    /// format with checksums. It is a sum, and tells of damage alone.
    CrcMismatch,
};

/// `buffer` holds the contents' reads; any length, zero included, works
/// with `stream`-based reads.
pub fn init(gpa: Allocator, input: *Io.Reader, buffer: []u8, options: Options) Reader {
    return .{
        .gpa = gpa,
        .input = input,
        .options = options,
        .memory = .init(gpa),
        .body = .init(input, 0, null, buffer),
    };
}

pub fn deinit(r: *Reader) void {
    r.name.deinit(r.gpa);
    r.link.deinit(r.gpa);
    r.files.deinit(r.gpa);
    r.held.deinit(r.gpa);
    r.memory.deinit();
    r.* = undefined;
}

/// The next entry, or null after the archive's trailer: what follows that is
/// padding, or another archive. Its slices borrow from the reader until the
/// next call. Once it has failed, every later call gives the same error:
/// where the archive then stands is not known.
pub fn next(r: *Reader) NextError!?Entry {
    if (r.failed) |e| return e;
    if (r.body.input_failed) return error.ReadFailed;
    return r.readNext() catch |e| {
        r.failed = e;
        if (e == error.ReadFailed) r.body.input_failed = true;
        return e;
    };
}

fn readNext(r: *Reader) NextError!?Entry {
    try r.skipRest();
    while (true) {
        if (r.giving) |i| {
            try r.checkCount();
            r.giving = r.held.items[i].next;
            var e = r.held.items[i].entry;
            e.kind = .hardlink;
            e.link = r.target;
            r.entries += 1;
            return e;
        }
        if (r.done) return r.settle();
        const f = try r.readHeader();
        if (std.mem.eql(u8, r.name.items, header.trailer)) {
            r.done = true;
            continue;
        }
        // A name that is held is given in the end, and counts as well.
        try r.checkCount();
        const e = try r.entry(f) orelse {
            try r.skipRest();
            continue;
        };
        r.entries += 1;
        return e;
    }
}

/// The current entry's contents: exactly `Entry.size` bytes, then
/// `error.EndOfStream`. An `error.ReadFailed` is the archive's input or,
/// when `err()` names one, the archive itself. Once the input has failed
/// inside them every later read of them is `error.ReadFailed`, and so is
/// `next`: a read that fails does not say how far it got.
pub fn contents(r: *Reader) *Io.Reader {
    return &r.body.interface;
}

/// The error behind the contents' `error.ReadFailed`, when it was the
/// archive's and not the input's.
pub fn err(r: *const Reader) ?ContentsError {
    return r.body.failure;
}

/// The format the last entry read was written in.
pub fn dialect(r: *const Reader) Format {
    return r.format;
}

fn fail(r: *Reader, reason: Diagnostic.Reason, e: anytype) @TypeOf(e) {
    Diagnostic.set(r.options.diagnostic, r.entries, r.offset, reason);
    return e;
}

/// That one more entry is within `Limits.entries`.
fn checkCount(r: *Reader) NextError!void {
    if (Limits.full(r.options.limits.entries, r.entries)) return r.fail(.entries_limit, error.LimitExceeded);
}

/// The next header and, in `name`, its name.
fn readHeader(r: *Reader) NextError!header.Fields {
    var b: header.Block = undefined;
    try r.readAll(b[0..header.binary_len]);
    r.format = header.recognize(b[0..header.binary_len]) orelse
        return r.fail(if (r.offset == 0) .signature else .header_field, error.Invalid);
    const len = r.format.headerLen();
    try r.readAll(b[header.binary_len..len]);
    const f = header.parse(r.format, b[0..len]) catch return r.fail(.header_field, error.Invalid);
    try r.readText(&r.name, f.name_len);
    // Some writers pad a name with NULs, to place the contents after it.
    const name = std.mem.trimEnd(u8, r.name.items, "\x00");
    if (name.len == 0 or name.len == r.name.items.len or std.mem.findScalar(u8, name, 0) != null) return r.fail(.header_field, error.Invalid);
    r.name.shrinkRetainingCapacity(name.len);
    try r.skip(r.format.padding(len + f.name_len));
    return f;
}

/// The entry a header is of; null for a name that is held.
fn entry(r: *Reader, f: header.Fields) NextError!?Entry {
    const kind = f.kind() orelse return r.fail(.header_field, error.Invalid);
    var e: Entry = .{
        .kind = kind,
        .name = r.name.items,
        .mode = f.mode & 0o7777,
        .uid = f.uid,
        .gid = f.gid,
        .mtime = Entry.seconds(@intCast(f.mtime)), // safe: at most 33 bits
        .device = if (kind == .character_device or kind == .block_device) f.special else .{},
    };
    var left = f.size;
    if (kind == .symlink) {
        try r.readText(&r.link, f.size);
        if (f.sum) |sum| if (added(0, r.link.items) != sum) return r.fail(.crc_mismatch, error.Invalid);
        e.link = r.link.items;
        left = 0;
    } else if (kind == .file) {
        e.size = f.size;
    }
    const held = kind == .file and f.links > 1 and try r.share(&e, f);
    // What is no file has no contents to give: `skipRest` passes over them.
    // A name without its file's contents may have their sum all the same.
    r.body = .init(r.input, left, if (e.kind == .file) f.sum else null, r.body.interface.buffer);
    r.body.closed = kind != .file;
    r.pad = r.format.padding(f.size);
    r.offset += r.format.headerLen() + f.name_len + r.format.padding(r.format.headerLen() + f.name_len) + f.size + r.pad;
    return if (held) null else e;
}

/// Whether `e`, one name of a file that has several, is held until the
/// file is met. One with nothing in it after its file is a link to that; one
/// with contents is the file, and those held for it are given next.
fn share(r: *Reader, e: *Entry, f: header.Fields) NextError!bool {
    const identity: Identity = .{ .major = f.device.major, .minor = f.device.minor, .inode = f.inode };
    const slot = try r.files.getOrPut(r.gpa, identity);
    if (!slot.found_existing) {
        slot.value_ptr.* = .{};
        try r.use(@sizeOf(Identity) + @sizeOf(File));
    }
    const file = slot.value_ptr;
    if (e.size == 0) if (file.name) |first| {
        e.kind = .hardlink;
        e.link = first;
        return false;
    };
    const name = try r.keep(e.name);
    if (e.size == 0 and r.format.namesFirst()) {
        try r.use(@sizeOf(Held));
        const i = r.held.items.len;
        try r.held.append(r.gpa, .{ .entry = e.*, .identity = identity });
        r.held.items[i].entry.name = name;
        if (file.first == null) file.first = i else r.held.items[file.last].next = i;
        file.last = i;
        return true;
    }
    if (file.name == null) r.giving = file.first;
    file.name = name;
    r.target = name;
    return false;
}

/// After the trailer: the files whose contents never came, which are empty.
/// The first name held of one is the file, and the others link to it.
fn settle(r: *Reader) NextError!?Entry {
    while (r.settled < r.held.items.len) {
        const h = &r.held.items[r.settled];
        r.settled += 1;
        const file = r.files.getPtr(h.identity) orelse aegis.assert.never("a held name's file is known");
        if (file.name != null) continue;
        try r.checkCount();
        file.name = h.entry.name;
        r.target = h.entry.name;
        r.giving = h.next;
        r.entries += 1;
        return h.entry;
    }
    return null;
}

fn keep(r: *Reader, name: []const u8) NextError![]const u8 {
    try r.use(name.len);
    return r.memory.allocator().dupe(u8, name);
}

/// Counts what is held, before it is.
fn use(r: *Reader, n: u64) NextError!void {
    r.used += n;
    if (Limits.over(r.options.limits.directory, r.used)) return r.fail(.directory_limit, error.LimitExceeded);
}

fn readAll(r: *Reader, out: []u8) NextError!void {
    r.input.readSliceAll(out) catch |e| return r.inputError(e);
}

fn readText(r: *Reader, list: *std.ArrayList(u8), n: u64) NextError!void {
    if (Limits.over(r.options.limits.header, n)) return r.fail(.header_limit, error.LimitExceeded);
    list.clearRetainingCapacity();
    r.input.appendExact(r.gpa, list, std.math.cast(usize, n) orelse return error.OutOfMemory) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => |other| return r.inputError(other),
    };
}

fn skip(r: *Reader, n: u64) NextError!void {
    Bounded.skip(r.input, n) catch |e| return r.inputError(e);
}

fn inputError(r: *Reader, e: Io.Reader.Error) error{ Truncated, ReadFailed } {
    return switch (e) {
        error.EndOfStream => r.fail(.truncated, error.Truncated),
        error.ReadFailed => error.ReadFailed,
    };
}

/// Passes over what the caller left of the last entry's contents, unsummed,
/// and their padding.
fn skipRest(r: *Reader) NextError!void {
    const rest = r.body.left;
    const pad = r.pad;
    r.body = .init(r.input, 0, null, r.body.interface.buffer);
    r.pad = 0;
    try r.skip(rest);
    try r.skip(pad);
}

/// The sum of the format's name for a checksum: each byte added, in 32 bits.
fn added(sum: u32, bytes: []const u8) u32 {
    var n = sum;
    for (bytes) |b| n +%= b;
    return n;
}

/// The current entry's contents, as a `std.Io.Reader`: the type of a
/// reader's private `body`.
pub const Contents = struct {
    interface: Io.Reader,
    input: *Io.Reader,
    left: u64,
    expected: ?u32,
    sum: u32 = 0,
    /// The bytes left are not contents, and are only passed over.
    closed: bool = false,
    /// The input failed: where it stands in the entry is not known.
    input_failed: bool = false,
    failure: ?ContentsError = null,

    const vtable: Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(input: *Io.Reader, size: u64, expected: ?u32, buffer: []u8) Contents {
        return .{ .interface = .{ .vtable = &vtable, .buffer = buffer, .seek = 0, .end = 0 }, .input = input, .left = size, .expected = expected };
    }

    fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const c: *Contents = @alignCast(@fieldParentPtr("interface", io_r)); // safe: the vtable is installed only on a Contents' interface
        if (c.input_failed) return error.ReadFailed;
        if (c.left == 0 or c.closed) return c.end();
        const n = try c.take(limit.min(.limited64(c.left)).slice(try w.writableSliceGreedy(1)));
        w.advance(n);
        return n;
    }

    fn discard(io_r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
        const c: *Contents = @alignCast(@fieldParentPtr("interface", io_r)); // safe: as in `stream`
        if (c.input_failed) return error.ReadFailed;
        if (c.left == 0 or c.closed) return c.end();
        var scratch: [4096]u8 = undefined;
        return c.take(limit.min(.limited64(c.left)).slice(&scratch));
    }

    /// The archive's next bytes into `out`, at least one where it has room,
    /// summed.
    fn take(c: *Contents, out: []u8) error{ReadFailed}!usize {
        if (out.len == 0) return 0;
        const n = c.input.readSliceShort(out) catch |e| {
            c.input_failed = true;
            return e;
        };
        if (n == 0) {
            c.failure = error.Truncated;
            return error.ReadFailed;
        }
        if (c.expected != null) c.sum = added(c.sum, out[0..n]);
        c.left -= n;
        return n;
    }

    fn end(c: *Contents) Io.Reader.Error {
        if (c.failure != null) return error.ReadFailed;
        if (c.expected) |want| if (c.sum != want) {
            c.failure = error.CrcMismatch;
            return error.ReadFailed;
        };
        return error.EndOfStream;
    }
};
