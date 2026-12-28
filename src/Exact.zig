//! An entry's contents written into an archive as they are: exactly the
//! bytes its header declared, since a reader counts them to find the next
//! header.
const Exact = @This();

const std = @import("std");
const Io = std.Io;

interface: Io.Writer,
/// Private: the archive.
output: *Io.Writer,
/// Private: bytes still owed.
left: u64 = 0,
/// Private: why the writer failed, when it was the entry.
failure: ?Error = null,

pub const Error = error{
    /// More contents than the entry's size.
    TooLong,
};

pub const EndError = error{
    /// Fewer contents than the entry's size.
    TooShort,
    /// More contents than the entry's size, the last of them in the buffer
    /// until now.
    TooLong,
    WriteFailed,
};

/// `buffer` stages the contents. Writes take any length, none included; a
/// `std.Io.Reader` streamed into the contents' writer needs one to stream into.
pub fn init(output: *Io.Writer, buffer: []u8) Exact {
    return .{ .interface = .{ .vtable = &vtable, .buffer = buffer }, .output = output };
}

/// The next entry's contents: `size` bytes.
pub fn begin(x: *Exact, size: u64) void {
    x.left = size;
}

/// All of the entry's contents, or a part of them.
pub fn add(x: *Exact, bytes: []const u8) (Error || error{WriteFailed})!void {
    x.interface.writeAll(bytes) catch return x.failure orelse error.WriteFailed;
}

/// Writes what the buffer holds; the contents must all have been given.
pub fn end(x: *Exact) EndError!void {
    x.drainStaged() catch return x.failure orelse error.WriteFailed;
    if (x.left != 0) return error.TooShort;
}

const vtable: Io.Writer.VTable = .{ .drain = drain };

fn drainStaged(x: *Exact) error{WriteFailed}!void {
    const staged = x.interface.buffered();
    if (staged.len == 0) return;
    try x.give(staged);
    x.interface.end = 0;
}

fn give(x: *Exact, bytes: []const u8) error{WriteFailed}!void {
    if (bytes.len > x.left) {
        x.failure = error.TooLong;
        return error.WriteFailed;
    }
    try x.output.writeAll(bytes);
    x.left -= bytes.len;
}

fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const x: *Exact = @alignCast(@fieldParentPtr("interface", io_w)); // safe: the vtable is installed only on an Exact's interface
    try x.drainStaged();
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        try x.give(bytes);
        n += bytes.len;
    }
    const last = data[data.len - 1];
    if (@as(u128, last.len) * splat > x.left) {
        x.failure = error.TooLong;
        return error.WriteFailed;
    }
    for (0..splat) |_| try x.give(last);
    return n + (last.len * splat);
}

test "contents are the bytes declared, no more and no fewer, whatever the buffer" {
    for ([_]usize{ 0, 1, 3, 16 }) |len| {
        var buffer: [16]u8 = undefined;
        var out: [16]u8 = undefined;
        var w: Io.Writer = .fixed(&out);
        var x: Exact = .init(&w, buffer[0..len]);
        x.begin(5);
        try x.add("he");
        try x.interface.splatByteAll('l', 2);
        try std.testing.expectError(error.TooShort, x.end());
        try x.add("o");
        try x.end();
        try std.testing.expectEqualStrings("hello", w.buffered());
        x.begin(1);
        try std.testing.expectError(error.TooLong, if (x.add("ab")) |_| x.end() else |e| e);
    }
}
