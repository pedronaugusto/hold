//! Exactly `n` bytes of an archive's stream: an entry's stored bytes. An
//! archive that ends before them is `Truncated`, never a short entry.
const Bounded = @This();

const std = @import("std");
const Io = std.Io;

interface: Io.Reader,
/// Private: the archive.
inner: *Io.Reader,
/// Private: bytes still to give.
left: u64,
/// Private: `inner` failed: where it stands is not known, so every later read
/// fails as well.
input_failed: bool = false,
failure: ?Error = null,

pub const Error = error{
    /// The archive ended inside the entry.
    Truncated,
};

/// `buffer` stages the bytes for a reader above that reads them in place
/// (warp's decoders peek at their input); any length otherwise.
pub fn init(inner: *Io.Reader, n: u64, buffer: []u8) Bounded {
    return .{ .interface = .{ .vtable = &vtable, .buffer = buffer, .seek = 0, .end = 0 }, .inner = inner, .left = n };
}

const vtable: Io.Reader.VTable = .{ .stream = stream, .discard = discard };

fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
    const b: *Bounded = @fieldParentPtr("interface", io_r);
    if (b.input_failed) return error.ReadFailed;
    if (b.left == 0) return error.EndOfStream;
    const n = b.inner.stream(w, limit.min(.limited64(b.left))) catch |e| switch (e) {
        error.EndOfStream => return b.truncated(),
        error.ReadFailed => return b.inputFailed(),
        error.WriteFailed => return error.WriteFailed,
    };
    b.left -= n;
    return n;
}

fn discard(io_r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
    const b: *Bounded = @fieldParentPtr("interface", io_r);
    if (b.input_failed) return error.ReadFailed;
    if (b.left == 0) return error.EndOfStream;
    const n = b.inner.discard(limit.min(.limited64(b.left))) catch |e| switch (e) {
        error.EndOfStream => return b.truncated(),
        error.ReadFailed => return b.inputFailed(),
    };
    b.left -= n;
    return n;
}

/// Passes over `n` bytes of `r`, however many an archive declares: std's
/// `discardAll64` adds up to a whole usize to its place in the buffer.
pub fn skip(r: *Io.Reader, n: u64) Io.Reader.Error!void {
    var rest = n;
    while (rest != 0) {
        const piece = @min(rest, 1 << 30);
        try r.discardAll(piece);
        rest -= piece;
    }
}

fn inputFailed(b: *Bounded) error{ReadFailed} {
    b.input_failed = true;
    return error.ReadFailed;
}

fn truncated(b: *Bounded) error{ReadFailed} {
    b.failure = error.Truncated;
    return error.ReadFailed;
}

test "an archive ending early is truncated, not short" {
    var in: Io.Reader = .fixed("abc");
    var b: Bounded = .init(&in, 5, &.{});
    var buf: [8]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try std.testing.expectError(error.ReadFailed, b.interface.streamRemaining(&w));
    try std.testing.expectEqual(@as(?Error, error.Truncated), b.failure);
}

test "a skip from inside the buffer takes any length" {
    for ([_]u64{ std.math.maxInt(u32), std.math.maxInt(u64) }) |n| {
        var in: Io.Reader = .fixed("abcdef");
        try skip(&in, 2);
        try std.testing.expectEqualStrings("cd", try in.take(2));
        try std.testing.expectError(error.EndOfStream, skip(&in, n));
    }
}
