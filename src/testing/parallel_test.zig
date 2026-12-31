//! Zip entries compressed side by side: the same archive whatever runs them,
//! within the memory allowed, and errors told in order.
const std = @import("std");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const Parallel = hold.zip.Parallel;

/// Contents of many lengths, some that compress and some that do not.
const Contents = struct {
    bytes: [300_000]u8,

    fn init(c: *Contents) void {
        var prng: std.Random.DefaultPrng = .init(1);
        const random = prng.random();
        random.bytes(c.bytes[0..100_000]);
        for (c.bytes[100_000..]) |*b| b.* = "abcdefgh"[random.uintLessThan(usize, 8)];
    }

    fn of(c: *const Contents, i: usize) []const u8 {
        return switch (i % 5) {
            0 => c.bytes[i * 10 ..][0 .. i * 50],
            1 => c.bytes[150_000..][0 .. 2_000 * i],
            2 => "",
            3 => c.bytes[0..90_000],
            else => c.bytes[100_000..],
        };
    }
};

const count = 24;

fn headerOf(i: usize, name: *[16]u8) !hold.zip.Writer.Header {
    return .{
        .entry = .{ .name = try std.mem.print(name, "entry-{d}", .{i}) },
        .method = switch (i % 6) {
            0 => .deflate,
            1 => .zstd,
            2 => .stored,
            3 => .bzip2,
            4 => .xz,
            else => .lzma,
        },
        .level = 1,
        .store_if_larger = i % 3 == 0,
    };
}

fn inTurn(contents: *const Contents) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    for (0..count) |i| {
        var name: [16]u8 = undefined;
        try zw.add(try headerOf(i, &name), contents.of(i));
    }
    try zw.finish("");
    return out.toOwnedSlice();
}

fn beside(io: std.Io, contents: *const Contents, memory: hold.Limits.Bytes) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    var p: Parallel = .init(&zw, io, .{ .memory = memory });
    defer p.deinit();
    for (0..count) |i| {
        // The name's memory is another's as soon as the entry is added.
        var name: [16]u8 = undefined;
        var h = try headerOf(i, &name);
        if (i % 2 == 0) {
            try p.add(h, contents.of(i));
        } else {
            h.size = contents.of(i).len;
            if (try p.room(h)) |room| {
                @memcpy(room, contents.of(i));
                p.start();
            } else {
                const w = try zw.begin(h);
                try w.writeAll(contents.of(i));
                try zw.end();
            }
        }
        @memset(&name, 'x');
        try std.testing.expect(!hold.Limits.over(memory, p.used));
    }
    try p.drain();
    try zw.finish("");
    return out.toOwnedSlice();
}

test "the archive is that of entries added in turn, with tasks and without" {
    const contents = try gpa.create(Contents);
    defer gpa.destroy(contents);
    contents.init();
    const want = try inTurn(contents);
    defer gpa.free(want);
    var alone: std.Io.Threaded = .init_single_threaded;
    for ([_]std.Io{ std.testing.io, alone.io() }) |io| {
        const got = try beside(io, contents, .literal("1GiB"));
        defer gpa.free(got);
        try std.testing.expectEqualSlices(u8, want, got);
    }
}

test "within little memory the archive is the same each time, and holds the same entries" {
    const contents = try gpa.create(Contents);
    defer gpa.destroy(contents);
    contents.init();
    var alone: std.Io.Threaded = .init_single_threaded;
    for ([_]hold.Limits.Bytes{ .fromRaw(0), .literal("600KiB"), .literal("3MiB") }) |memory| {
        const one = try beside(std.testing.io, contents, memory);
        defer gpa.free(one);
        const two = try beside(alone.io(), contents, memory);
        defer gpa.free(two);
        try std.testing.expectEqualSlices(u8, one, two);
        var archive = try hold.zip.Archive.open(gpa, .{ .memory = one }, .{});
        defer archive.deinit();
        var it = archive.iterate();
        for (0..count) |i| {
            const record = it.next().?;
            var name: [16]u8 = undefined;
            try std.testing.expectEqualStrings((try headerOf(i, &name)).entry.name, record.entry.name);
            var c: hold.zip.Archive.Contents = undefined;
            try archive.contents(&c, record, &.{}, .{});
            defer c.deinit();
            const bytes = try c.reader().allocRemaining(gpa, .unlimited);
            defer gpa.free(bytes);
            try std.testing.expectEqualSlices(u8, contents.of(i), bytes);
        }
    }
}

test "an entry at fault is the one after those written, and the rest are released" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    var p: Parallel = .init(&zw, std.testing.io, .{});
    defer p.deinit();
    try p.add(.{ .entry = .{ .name = "a" } }, "contents");
    try p.add(.{ .entry = .{ .name = "b" }, .method = .ppmd }, "contents");
    try p.add(.{ .entry = .{ .name = "c" } }, "contents");
    // Left unfilled.
    _ = try p.room(.{ .entry = .{ .name = "d" }, .size = 100 });
    try std.testing.expectError(error.UnsupportedMethod, p.drain());
    try std.testing.expectEqual(@as(u64, 1), zw.count);
}

test "memory running out anywhere among the entries is told, and nothing leaks" {
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator) !void {
            // Its allocator is not one for several tasks.
            var alone: std.Io.Threaded = .init_single_threaded;
            var buffer: [16 * 1024]u8 = undefined;
            var out: std.Io.Writer = .fixed(&buffer);
            var zw: hold.zip.Writer = .init(failing, &out, .{});
            defer zw.deinit();
            var p: Parallel = .init(&zw, alone.io(), .{});
            defer p.deinit();
            try p.add(.{ .entry = .{ .name = "a" } }, "contents");
            const room = (try p.room(.{ .entry = .{ .name = "b" }, .size = 4 })).?;
            @memcpy(room, "more");
            p.start();
            try p.drain();
            try zw.finish("");
        }
    }.run, .{});
}
