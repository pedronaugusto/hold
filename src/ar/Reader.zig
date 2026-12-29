//! Reads an ar archive forward from any `std.Io.Reader`, one member at a
//! time: static libraries and Debian packages, with GNU's long names and
//! BSD's. The archive's index of symbols and its table of names are its own
//! and no members: they are passed over. A thin archive, which holds no
//! contents, is refused.
//!
//! Every length a header declares is checked against `Limits` before it is
//! read; a header that is no header is `error.Invalid`, and an archive that
//! ends inside a member `error.Truncated`.
const Reader = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const header = @import("header.zig");
const Entry = @import("../Entry.zig");
const Limits = @import("../Limits.zig");
const Diagnostic = @import("../Diagnostic.zig");
const Bounded = @import("../Bounded.zig");

pub const Options = struct {
    /// `entries` bounds the members, `header` a BSD name, and `directory`
    /// GNU's table of names.
    limits: Limits = .{},
    diagnostic: ?*Diagnostic = null,
};

/// Private: the allocator of the names.
gpa: Allocator,
/// Private: the archive.
input: *Io.Reader,
options: Options,
/// Private: the archive's offset of the next header, or of what is being
/// read before one.
offset: u64 = 0,
/// Private: members returned so far.
entries: u64 = 0,
/// Private: what `next` failed with, for every later call.
failed: ?NextError = null,
/// Private: the archive's magic was read.
begun: bool = false,
/// Private: the current member's header, which its name may borrow.
block: header.Block = undefined,
/// Private: the current member's BSD name.
name: std.ArrayList(u8) = .empty,
/// Private: GNU's table of long names.
names: std.ArrayList(u8) = .empty,
/// Private: the current member's contents, and whether a byte of padding
/// follows them.
body: Bounded,
pad: bool = false,

pub const NextError = error{
    /// The archive's magic, a header or a number in one is malformed, or a
    /// name is not where the header says.
    Invalid,
    /// The archive ended inside a header or a member's contents.
    Truncated,
    /// A length or count past `Options.limits`.
    LimitExceeded,
    /// The archive's input failed: its own error says why.
    ReadFailed,
    OutOfMemory,
};

pub const ContentsError = Bounded.Error;

/// `buffer` holds the contents' reads; any length, zero included, works
/// with `stream`-based reads.
pub fn init(gpa: Allocator, input: *Io.Reader, buffer: []u8, options: Options) Reader {
    return .{ .gpa = gpa, .input = input, .options = options, .body = .init(input, 0, buffer) };
}

pub fn deinit(r: *Reader) void {
    r.name.deinit(r.gpa);
    r.names.deinit(r.gpa);
    r.* = undefined;
}

/// The next member, a file, or null after the archive's end. Its slices
/// borrow from the reader until the next call. Once it has failed, every later
/// call gives the same error: where the archive then stands is not known.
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
    if (!r.begun) {
        var magic: [header.magic.len]u8 = undefined;
        if (!try r.readWhole(&magic)) return r.fail(.truncated, error.Truncated);
        if (!std.mem.eql(u8, &magic, header.magic)) return r.fail(.signature, error.Invalid);
        r.offset += magic.len;
        r.begun = true;
    }
    while (true) {
        try r.skipRest();
        if (!try r.readWhole(&r.block)) return null;
        const b = &r.block;
        if (!std.mem.eql(u8, header.end.slot(b), header.terminator)) return r.fail(.header_field, error.Invalid);
        const size = try r.number(header.size, 10) orelse return r.fail(.header_field, error.Invalid);
        const field = header.name.of(b);
        if (std.mem.eql(u8, field, header.long_names)) {
            try r.readNames(size);
            continue;
        }
        var left = size;
        const name = if (header.isSymbols(field)) field else if (std.mem.startsWith(u8, field, header.bsd_lead)) name: {
            const n = (header.number(field[header.bsd_lead.len..], 10) catch null) orelse return r.fail(.header_field, error.Invalid);
            try r.readName(n, size);
            left -= n;
            break :name std.mem.trimEnd(u8, r.name.items, "\x00");
        } else if (std.mem.startsWith(u8, field, "/")) try r.longName(field[1..]) else trimSlash(field);
        const symbols = header.isSymbols(name);
        if (!symbols and Limits.full(r.options.limits.entries, r.entries)) return r.fail(.entries_limit, error.LimitExceeded);
        const e: Entry = if (symbols) .{ .name = name } else try r.describe(name, left);
        r.body = .init(r.input, left, r.body.interface.buffer);
        r.pad = size % 2 != 0;
        r.offset += header.len + size;
        if (symbols) continue;
        r.entries += 1;
        return e;
    }
}

fn describe(r: *Reader, name: []const u8, size: u64) NextError!Entry {
    if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return r.fail(.header_field, error.Invalid);
    const mtime = try r.number(header.mtime, 10);
    return .{
        .name = name,
        .size = size,
        .mode = if (try r.number(header.mode, 8)) |m| @intCast(m & 0o7777) else null, // safe: twelve bits
        .uid = try r.number(header.uid, 10),
        .gid = try r.number(header.gid, 10),
        .mtime = if (mtime) |t| Entry.seconds(@intCast(t)) else null, // safe: twelve digits
    };
}

/// The current member's contents: exactly `Entry.size` bytes, then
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

fn fail(r: *Reader, reason: Diagnostic.Reason, e: anytype) @TypeOf(e) {
    Diagnostic.set(r.options.diagnostic, r.entries, r.offset, reason);
    return e;
}

fn number(r: *Reader, field: header.Field, base: u8) error{Invalid}!?u64 {
    return header.number(field.of(&r.block), base) catch r.fail(.header_field, error.Invalid);
}

/// Fills `out`; false where the archive ended before its first byte.
fn readWhole(r: *Reader, out: []u8) NextError!bool {
    const n = try r.input.readSliceShort(out);
    if (n == out.len) return true;
    if (n == 0) return false;
    return r.fail(.truncated, error.Truncated);
}

/// Passes over what the caller left of the last member's contents, and
/// their padding: the last member's may be missing.
fn skipRest(r: *Reader) NextError!void {
    const rest = r.body.left;
    r.body = .init(r.input, 0, r.body.interface.buffer);
    Bounded.skip(r.input, rest) catch |e| return r.inputError(e);
    if (!r.pad) return;
    r.pad = false;
    var one: [1]u8 = undefined;
    r.offset += try r.input.readSliceShort(&one);
}

fn inputError(r: *Reader, e: Io.Reader.Error) error{ Truncated, ReadFailed } {
    return switch (e) {
        error.EndOfStream => r.fail(.truncated, error.Truncated),
        error.ReadFailed => error.ReadFailed,
    };
}

/// The next `n` bytes, checked against a limit already, into `list`: a
/// piece at a time, so that an archive too short for them costs no more
/// than it holds.
fn readInto(r: *Reader, list: *std.ArrayList(u8), n: u64) NextError!void {
    list.clearRetainingCapacity();
    var left = n;
    while (left != 0) {
        const piece: usize = @intCast(@min(left, 64 * 1024)); // safe: at most 64 KiB
        r.input.appendExact(r.gpa, list, piece) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => |other| return r.inputError(other),
        };
        left -= piece;
    }
}

fn readNames(r: *Reader, size: u64) NextError!void {
    if (Limits.over(r.options.limits.directory, size)) return r.fail(.directory_limit, error.LimitExceeded);
    try r.readInto(&r.names, size);
    r.offset += header.len + size;
    r.pad = size % 2 != 0;
}

/// BSD's name, the first `n` bytes of a member's `size`.
fn readName(r: *Reader, n: u64, size: u64) NextError!void {
    if (n > size) return r.fail(.header_field, error.Invalid);
    if (Limits.over(r.options.limits.header, n)) return r.fail(.header_limit, error.LimitExceeded);
    try r.readInto(&r.name, n);
}

/// The name at the offset `digits` of GNU's table; Microsoft's ends each
/// with a NUL.
fn longName(r: *Reader, digits: []const u8) NextError![]const u8 {
    const at = (header.number(digits, 10) catch null) orelse return r.fail(.header_field, error.Invalid);
    if (at >= r.names.items.len) return r.fail(.header_field, error.Invalid);
    const rest = r.names.items[@intCast(at)..]; // safe: inside the table
    const end = std.mem.findAny(u8, rest, "\n\x00") orelse return r.fail(.header_field, error.Invalid);
    return trimSlash(rest[0..end]);
}

/// A name without the `/` GNU ends it with, so that it may end in spaces.
fn trimSlash(name: []const u8) []const u8 {
    return if (std.mem.endsWith(u8, name, "/")) name[0 .. name.len - 1] else name;
}
