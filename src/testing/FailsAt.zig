//! A reader of `bytes` whose read at `at` fails, once: what comes after it is
//! there for whoever reads on.
const FailsAt = @This();

const std = @import("std");

bytes: []const u8,
at: usize,
pos: usize = 0,
failed: bool = false,
interface: std.Io.Reader,

pub fn init(bytes: []const u8, at: usize, buffer: []u8) FailsAt {
    return .{ .bytes = bytes, .at = at, .interface = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
}

fn stream(io_r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
    const f: *FailsAt = @alignCast(@fieldParentPtr("interface", io_r)); // safe: the vtable is installed only on a FailsAt's interface
    if (f.pos == f.at and !f.failed) {
        f.failed = true;
        return error.ReadFailed;
    }
    const rest = f.bytes[f.pos..if (f.failed) f.bytes.len else f.at];
    if (rest.len == 0) return error.EndOfStream;
    const n = try w.write(limit.sliceConst(rest));
    f.pos += n;
    return n;
}
