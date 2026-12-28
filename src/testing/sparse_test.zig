//! Sparse files written, extracted with their holes, and packed: the bytes
//! GNU's pax format 1.0 has, worked out here, and what a list of runs may
//! not be.
const std = @import("std");
const hold = @import("../hold.zig");
const platform = @import("../platform.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const Segment = hold.tar.Writer.Segment;

fn sparseTar(a: std.mem.Allocator, h: hold.tar.Writer.Header, bytes: []const u8, options: hold.tar.Writer.Options) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    var w: hold.tar.Writer = .init(&out.writer, &.{}, options);
    try w.add(h, bytes);
    try w.finish();
    return out.toOwnedSlice();
}

fn extract(dir: std.Io.Dir, bytes: []const u8, options: hold.Extract.Options) !hold.Extract.Summary {
    var in: std.Io.Reader = .fixed(bytes);
    var r: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer r.deinit();
    return hold.extract(io, gpa, dir, .{ .tar = &r }, options);
}

test "a sparse file is written as its list of runs and their bytes" {
    const bytes = try sparseTar(gpa, .{
        .entry = .{ .name = "d/file", .size = 2000 },
        .sparse = &.{.{ .offset = 512, .len = 4 }},
    }, "data", .{ .blocking_factor = 1 });
    defer gpa.free(bytes);
    // A pax header, its records, the entry's header, the list, the data, the
    // end's two blocks.
    try std.testing.expectEqual(@as(usize, 7 * 512), bytes.len);
    const records = "22 GNU.sparse.major=1\n22 GNU.sparse.minor=0\n26 GNU.sparse.name=d/file\n28 GNU.sparse.realsize=2000\n";
    try std.testing.expectEqualStrings("00000000142", bytes[124..135]); // 98
    try std.testing.expectEqualStrings(records, bytes[512..][0..records.len]);
    const name = "d/GNUSparseFile.0/file\x00";
    try std.testing.expectEqualStrings(name, bytes[1024..][0..name.len]);
    try std.testing.expectEqualStrings("00000001004", bytes[1024 + 124 ..][0..11]); // 512 + 4
    // The hole it ends in is a run of nothing at its end.
    const list = "2\n512\n4\n2000\n0\n";
    try std.testing.expectEqualStrings(list, bytes[1536..][0..list.len]);
    try std.testing.expect(std.mem.allEqual(u8, bytes[1536 + list.len .. 2048], 0));
    try std.testing.expectEqualStrings("data", bytes[2048..][0..4]);
    try std.testing.expect(std.mem.allEqual(u8, bytes[2052..], 0));
}

test "a sparse file reads back whole, whatever its runs" {
    const long = @as([150]u8, @splat('n'));
    const a: [512]u8 = @splat('a');
    const b: [512]u8 = @splat('b');
    const hole: [512]u8 = @splat(0);
    const Case = struct { size: u64, runs: []const Segment, bytes: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .size = 8, .runs = &.{.{ .offset = 2, .len = 4 }}, .bytes = "data", .want = "\x00\x00data\x00\x00" },
        .{ .size = 4, .runs = &.{.{ .offset = 0, .len = 4 }}, .bytes = "data", .want = "data" },
        .{ .size = 1537, .runs = &.{ .{ .offset = 0, .len = 512 }, .{ .offset = 512, .len = 512 }, .{ .offset = 1536, .len = 1 } }, .bytes = &(a ++ b ++ "c".*), .want = &(a ++ b ++ hole ++ "c".*) },
        // An empty run holds no data, wherever it stands.
        .{ .size = 8, .runs = &.{ .{ .offset = 0, .len = 0 }, .{ .offset = 2, .len = 4 }, .{ .offset = 7, .len = 0 } }, .bytes = "data", .want = "\x00\x00data\x00\x00" },
        .{ .size = 3, .runs = &.{}, .bytes = "", .want = "\x00\x00\x00" },
        .{ .size = 0, .runs = &.{}, .bytes = "", .want = "" },
    }) |case| {
        const bytes = try sparseTar(gpa, .{ .entry = .{ .name = &long, .size = case.size }, .sparse = case.runs }, case.bytes, .{});
        defer gpa.free(bytes);
        var in: std.Io.Reader = .fixed(bytes);
        var r: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
        defer r.deinit();
        const e = (try r.next()).?;
        try std.testing.expectEqualStrings(&long, e.name);
        try std.testing.expectEqual(case.size, e.size);
        var buffer: [1600]u8 = undefined;
        try std.testing.expectEqualStrings(case.want, buffer[0..try r.contents().readSliceShort(&buffer)]);
        try std.testing.expectEqual(null, try r.next());
    }
}

test "runs that are out of order, share a byte, pass the file's end or end inside a block before the last are refused, and nothing is written" {
    const max = std.math.maxInt(u64);
    for ([_]struct { hold.Entry, []const Segment, hold.tar.Writer.Format }{
        .{ .{ .name = "a", .size = 10 }, &.{ .{ .offset = 4, .len = 2 }, .{ .offset = 0, .len = 2 } }, .pax },
        .{ .{ .name = "a", .size = 10 }, &.{ .{ .offset = 0, .len = 4 }, .{ .offset = 3, .len = 2 } }, .pax },
        .{ .{ .name = "a", .size = 10 }, &.{.{ .offset = 8, .len = 3 }}, .pax },
        .{ .{ .name = "a", .size = 10 }, &.{.{ .offset = 11, .len = 0 }}, .pax },
        .{ .{ .name = "a", .size = 10 }, &.{.{ .offset = 1, .len = max }}, .pax },
        .{ .{ .name = "a", .size = max }, &.{.{ .offset = 0, .len = max }}, .pax },
        .{ .{ .name = "a", .size = 10 }, &.{ .{ .offset = 0, .len = 1 }, .{ .offset = 5, .len = 1 } }, .pax },
        .{ .{ .name = "a", .size = 4096 }, &.{ .{ .offset = 0, .len = 512 }, .{ .offset = 1024, .len = 511 }, .{ .offset = 2048, .len = 512 } }, .pax },
        .{ .{ .name = "a", .kind = .directory }, &.{}, .pax },
        .{ .{ .name = "a", .size = 10 }, &.{}, .gnu },
        .{ .{ .name = "a", .size = 10 }, &.{}, .ustar },
    }) |case| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var w: hold.tar.Writer = .init(&out.writer, &.{}, .{ .format = case[2] });
        try std.testing.expectError(error.Unrepresentable, w.begin(.{ .entry = case[0], .sparse = case[1] }));
        try std.testing.expectEqual(@as(usize, 0), out.written().len);
    }
    var nowhere: std.Io.Writer.Discarding = .init(&.{});
    var w: hold.tar.Writer = .init(&nowhere.writer, &.{}, .{});
    const h: hold.tar.Writer.Header = .{ .entry = .{ .name = "a", .size = 10 }, .sparse = &.{.{ .offset = 2, .len = 4 }} };
    try std.testing.expectError(error.TooLong, w.add(h, "longer"));
    w = .init(&nowhere.writer, &.{}, .{});
    try std.testing.expectError(error.TooShort, w.add(h, "abc"));
}

const hole_len = 16 << 20;

/// A file with a hole of `hole_len` bytes and four of data after it; false
/// where the filesystem makes no hole of it, or does not say.
fn withHole(dir: std.Io.Dir, name: []const u8) !bool {
    const f = try dir.createFile(io, name, .{ .read = true });
    defer f.close(io);
    try f.setLength(io, 2 * hole_len);
    try f.writePositionalAll(io, "data", hole_len);
    return startsWithHole(f);
}

fn startsWithHole(f: std.Io.File) bool {
    return switch (platform.seek(f.handle, .data, 0)) {
        .at => |n| n != 0,
        .none => true,
        .unknown => false,
    };
}

test "a hole is a hole once extracted, and counts against the total as the zeros it reads as" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try sparseTar(gpa, .{
        .entry = .{ .name = "out", .size = 2 * hole_len },
        .sparse = &.{.{ .offset = hole_len, .len = 4 }},
    }, "data", .{});
    defer gpa.free(bytes);

    try std.testing.expectError(error.LimitExceeded, extract(tmp.dir, bytes, .{ .total = .fromRaw(hole_len) }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "out", .{}));

    const summary = try extract(tmp.dir, bytes, .{});
    try std.testing.expectEqual(@as(u64, 2 * hole_len), summary.bytes);
    const f = try tmp.dir.openFile(io, "out", .{});
    defer f.close(io);
    try std.testing.expectEqual(@as(u64, 2 * hole_len), (try f.stat(io)).size);
    var buffer: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 8), try f.readPositionalAll(io, &buffer, hole_len - 2));
    try std.testing.expectEqualStrings("\x00\x00data\x00\x00", &buffer);
    // Told as skipped, and not passed, where there are no holes to see.
    if (!try withHole(tmp.dir, "like it")) return error.SkipZigTest;
    try std.testing.expect(startsWithHole(f));
}

fn packHole(a: std.mem.Allocator, dir: std.Io.Dir, sparse: bool) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    var w: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    _ = try hold.pack(io, a, dir, .{ .tar = &w }, .{ .sparse = sparse });
    try w.finish();
    return out.toOwnedSlice();
}

fn packHoleOnce(a: std.mem.Allocator, dir: std.Io.Dir) !void {
    a.free(packHole(a, dir, true) catch |err| switch (err) {
        // The archive is written to memory, which is all that can fail it.
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    });
}

test "a file with a hole packs as its data where asked, and comes out the same file" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    if (!try withHole(tmp.dir, "file")) return error.SkipZigTest;
    const bytes = try packHole(gpa, tmp.dir, true);
    defer gpa.free(bytes);
    // The hole before the data is left out on every system. The one after it
    // is not on macOS, which fills it when the file is written to the disk.
    try std.testing.expect(bytes.len < hole_len + hole_len / 2);
    const whole = try packHole(gpa, tmp.dir, false);
    defer gpa.free(whole);
    try std.testing.expect(whole.len > 2 * hole_len);

    var into = std.testing.tmpDir(.{});
    defer into.cleanup();
    _ = try extract(into.dir, bytes, .{});
    const f = try into.dir.openFile(io, "file", .{});
    defer f.close(io);
    const got = try gpa.alloc(u8, 2 * hole_len + 1);
    defer gpa.free(got);
    try std.testing.expectEqual(@as(usize, 2 * hole_len), try f.readPositionalAll(io, got, 0));
    try std.testing.expect(std.mem.allEqual(u8, got[0..hole_len], 0));
    try std.testing.expectEqualStrings("data", got[hole_len..][0..4]);
    try std.testing.expect(std.mem.allEqual(u8, got[hole_len + 4 .. 2 * hole_len], 0));
    try std.testing.checkAllAllocationFailures(gpa, packHoleOnce, .{tmp.dir});
}
