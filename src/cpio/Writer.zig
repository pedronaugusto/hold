//! Writes a cpio archive to any `std.Io.Writer`, in the new ASCII format,
//! which the Linux kernel unpacks an initramfs from, or in the portable one
//! of POSIX.1-1990. An entry is a header, then exactly its size in contents.
const Writer = @This();

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const format_ = @import("header.zig");
const Entry = @import("../Entry.zig");
const Exact = @import("../Exact.zig");
const time = @import("../time.zig");

pub const Format = enum {
    /// Every number below 2^32, a file's size among them.
    newc,
    /// A size below 2^33, and owners below 2^18.
    odc,
};

pub const Options = struct { format: Format = .newc };

pub const Header = struct {
    entry: Entry,
    /// How many names the file has. One of several is written with its
    /// contents; every other one after it, with no contents (`size` 0) and
    /// its inode. That order is what readers of both formats take.
    links: u32 = 1,
    /// The file's number, the same for all its names; null gives the entry
    /// `next_inode`.
    inode: ?u32 = null,
};

/// Private: the archive.
output: *Io.Writer,
options: Options,
/// The number the next entry without one of its own is given: what the other
/// names of that file will need.
next_inode: u32 = 1,
/// Private: the contents' writer, and the padding after them.
body: Exact,
pad: u64 = 0,
/// Private: bytes written to the archive, the current entry's counted from
/// its beginning.
written: u64 = 0,
/// Private: an entry is open.
open: bool = false,
finished: bool = false,

pub const BeginError = error{
    /// The previous entry still owes contents.
    EntryOpen,
    /// Something the format does not hold: a number past its field, a time
    /// before 1970, an `other` entry; a `hardlink`, which is written as a
    /// file's name with its inode (`Header.links`); a name that is empty, has
    /// a NUL or is the trailer's, or a file's that ends in `/`. Nothing was
    /// written.
    Unrepresentable,
    WriteFailed,
};

pub const ContentsError = Exact.Error;
pub const EndError = Exact.EndError;

/// `buffer` stages the contents. Writes take any length, none included; a
/// `std.Io.Reader` streamed into the contents' writer needs one to stream into.
pub fn init(output: *Io.Writer, buffer: []u8, options: Options) Writer {
    return .{ .output = output, .options = options, .body = .init(output, buffer) };
}

/// Writes the entry's header, and a symbolic link's target; exactly
/// `entry.size` bytes of a file's contents follow through `contents()`. An
/// owner or time the entry has not is 0, so the same files make the same
/// bytes.
pub fn begin(w: *Writer, h: Header) BeginError!void {
    if (w.open) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "no entry begins after finish");
    const e = h.entry;
    const kind: u32 = switch (e.kind) {
        .file => 0o100000,
        .directory => 0o040000,
        .symlink => 0o120000,
        .character_device => 0o020000,
        .block_device => 0o060000,
        .fifo => 0o010000,
        .hardlink, .other => return error.Unrepresentable,
    };
    // A directory's own `/` is for formats that have no other sign of one.
    const name = if (e.kind == .directory) std.mem.trimEnd(u8, e.name, "/") else e.name;
    if (name.len == 0 or std.mem.endsWith(u8, name, "/") or std.mem.findScalar(u8, name, 0) != null) return error.Unrepresentable;
    if (std.mem.eql(u8, name, format_.trailer) or std.mem.findScalar(u8, e.link, 0) != null) return error.Unrepresentable;
    const inode = h.inode orelse w.next_inode;
    const target: []const u8 = if (e.kind == .symlink) e.link else "";
    const mtime = if (e.mtime) |t| time.wholeSeconds(t) else 0;
    if (mtime < 0) return error.Unrepresentable;
    const default_mode: u32 = switch (e.kind) {
        .directory => 0o755,
        .symlink => 0o777,
        else => 0o644,
    };
    const size = if (e.kind == .file) e.size else target.len;
    try w.header(name, .{
        .device = .{},
        // Only names of one file are told by it, so the others may share.
        .inode = if (w.options.format == .odc and h.links < 2) inode & 0o777777 else inode,
        .mode = kind | ((e.mode orelse default_mode) & 0o7777),
        .uid = std.math.cast(u32, e.uid orelse 0) orelse return error.Unrepresentable,
        .gid = std.math.cast(u32, e.gid orelse 0) orelse return error.Unrepresentable,
        .links = if (e.kind == .directory) @max(h.links, 2) else h.links,
        .special = e.device,
        .mtime = std.math.cast(u64, mtime) orelse return error.Unrepresentable,
        .name_len = undefined, // `header` counts it
        .size = size,
    });
    if (h.inode == null) w.next_inode +%= 1;
    try w.raw(target);
    w.body.begin(size - target.len);
    w.written += size - target.len;
    w.pad = w.padding(size);
    w.open = true;
}

/// The current entry's contents.
pub fn contents(w: *Writer) *Io.Writer {
    aegis.assert.invariant(w.open, "contents are an open entry's");
    return &w.body.interface;
}

/// Ends the current entry: its contents must all have been written.
pub fn end(w: *Writer) EndError!void {
    aegis.assert.invariant(w.open, "end ends an open entry");
    try w.body.end();
    try w.zeros(w.pad);
    w.open = false;
}

/// An entry whose contents are in memory: `begin`, the bytes, `end`. A file's
/// size is theirs.
pub fn add(w: *Writer, h: Header, bytes: []const u8) (BeginError || EndError)!void {
    var with_size = h;
    if (h.entry.kind == .file) with_size.entry.size = bytes.len;
    try w.begin(with_size);
    try w.body.add(bytes);
    try w.end();
}

/// Ends the archive: its trailer, padded to 512 bytes, and flushes it.
pub fn finish(w: *Writer) BeginError!void {
    if (w.open) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "an archive is finished once");
    try w.header(format_.trailer, .{
        .device = .{},
        .inode = 0,
        .mode = 0,
        .uid = 0,
        .gid = 0,
        .links = 1,
        .special = .{},
        .mtime = 0,
        .name_len = undefined, // `header` counts it
        .size = 0,
    });
    try w.zeros((512 - (w.written % 512)) % 512);
    try w.output.flush();
    w.finished = true;
}

/// A header and its name, drafted whole before any of it is written.
fn header(w: *Writer, name: []const u8, f: format_.Fields) BeginError!void {
    var b: format_.Block = undefined;
    const name_len = name.len + 1;
    const len: usize = switch (w.options.format) {
        .newc => newc: {
            @memcpy(b[0..6], "070701");
            const numbers = [_]u64{ f.inode, f.mode, f.uid, f.gid, f.links, f.mtime, f.size, f.device.major, f.device.minor, f.special.major, f.special.minor, name_len, 0 };
            for (numbers, 0..) |n, i| try put(b[6 + (i * 8) ..][0..8], n, 16);
            break :newc format_.newc_len;
        },
        .odc => odc: {
            const special = format_.join(f.special) orelse return error.Unrepresentable;
            @memcpy(b[0..6], "070707");
            const numbers = [_]u64{ 0, f.inode, f.mode, f.uid, f.gid, f.links, special };
            for (numbers, 0..) |n, i| try put(b[6 + (i * 6) ..][0..6], n, 8);
            try put(b[48..59], f.mtime, 8);
            try put(b[59..65], name_len, 8);
            try put(b[65..76], f.size, 8);
            break :odc format_.odc_len;
        },
    };
    try w.raw(b[0..len]);
    try w.raw(name);
    try w.zeros(1 + w.padding(@as(u64, len) + name_len));
}

fn padding(w: *const Writer, n: u64) u64 {
    const format: format_.Format = switch (w.options.format) {
        .newc => .newc,
        .odc => .odc,
    };
    return format.padding(n);
}

fn raw(w: *Writer, bytes: []const u8) error{WriteFailed}!void {
    try w.output.writeAll(bytes);
    w.written += bytes.len;
}

fn zeros(w: *Writer, n: u64) error{WriteFailed}!void {
    try w.output.splatByteAll(0, @intCast(n)); // safe: a padding, less than 512
    w.written += n;
}

/// `n` in all of `field`, zeros before it.
fn put(field: []u8, n: u64, base: u8) error{Unrepresentable}!void {
    var digits: [24]u8 = undefined;
    const len = std.fmt.printInt(&digits, n, base, .lower, .{});
    if (len > field.len) return error.Unrepresentable;
    @memset(field, '0');
    @memcpy(field[field.len - len ..], digits[0..len]);
}
