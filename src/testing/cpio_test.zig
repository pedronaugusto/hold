//! cpio archives in each of the formats: the bytes they have, written out by
//! hand here, files of several names, and what is refused.
const std = @import("std");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const Entry = hold.Entry;

const Raw = struct {
    magic: []const u8 = "070701",
    inode: u32 = 0,
    mode: u32 = 0o100644,
    links: u32 = 1,
    name: []const u8,
    data: []const u8 = "",
    sum: u32 = 0,
};

/// A header in the new format by hand, its name and its contents.
fn put(w: *std.Io.Writer, e: Raw) !void {
    try w.writeAll(e.magic);
    for ([_]u64{ e.inode, e.mode, 0, 0, e.links, 0, e.data.len, 0, 0, 0, 0, e.name.len + 1, e.sum }) |n| try w.print("{x:0>8}", .{n});
    try w.writeAll(e.name);
    try w.splatByteAll(0, 1 + ((4 - ((110 + e.name.len + 1) % 4)) % 4));
    try w.writeAll(e.data);
    try w.splatByteAll(0, (4 - (e.data.len % 4)) % 4);
}

fn archiveOf(entries: []const Raw) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    for (entries) |e| try put(&out.writer, e);
    try put(&out.writer, .{ .name = "TRAILER!!!", .mode = 0 });
    return out.toOwnedSlice();
}

/// Each entry on a line: its kind's first letter, its name, and after `>` its
/// link or after `=` its contents.
fn read(a: std.mem.Allocator, bytes: []const u8, options: hold.cpio.Reader.Options) ![]u8 {
    var in: std.Io.Reader = .fixed(bytes);
    var r: hold.cpio.Reader = .init(a, &in, &.{}, options);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    while (try r.next()) |e| {
        out.writer.print("{c} {s}", .{ @tagName(e.kind)[0], e.name }) catch return error.OutOfMemory;
        if (e.link.len != 0) out.writer.print(">{s}", .{e.link}) catch return error.OutOfMemory;
        if (e.size != 0) out.writer.writeByte('=') catch return error.OutOfMemory;
        const n = r.contents().streamRemaining(&out.writer) catch |err| return switch (err) {
            error.WriteFailed => error.OutOfMemory,
            error.ReadFailed => r.err() orelse error.ReadFailed,
        };
        try std.testing.expectEqual(e.size, n);
        out.writer.writeByte('\n') catch return error.OutOfMemory;
    }
    return out.toOwnedSlice();
}

fn expectRead(want: []const u8, bytes: []const u8) !void {
    const got = try read(gpa, bytes, .{});
    defer gpa.free(got);
    try std.testing.expectEqualStrings(want, got);
}

test "a file is written as the new format has it" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{});
    try w.add(.{ .entry = .{ .name = "a", .mtime = hold.Entry.seconds(255), .uid = 1000 } }, "hi");
    try w.finish();
    const zero = "00000000";
    const want = "070701" ++ "00000001" ++ "000081a4" ++ "000003e8" ++ zero ++ "00000001" ++ "000000ff" ++ "00000002" ++ zero ++ zero ++ zero ++ zero ++ "00000002" ++ zero ++ "a\x00" ++ "hi\x00\x00" ++
        "070701" ++ zero ++ zero ++ zero ++ zero ++ "00000001" ++ zero ++ zero ++ zero ++ zero ++ zero ++ zero ++ "0000000b" ++ zero ++ "TRAILER!!!\x00" ++ "\x00\x00\x00";
    try std.testing.expectEqual(@as(usize, 512), out.written().len);
    try std.testing.expectEqualStrings(want, out.written()[0..want.len]);
    try std.testing.expect(std.mem.allEqual(u8, out.written()[want.len..], 0));
}

test "a file is written as the portable format has it" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{ .format = .odc });
    try w.add(.{ .entry = .{ .name = "a", .mtime = hold.Entry.seconds(8) } }, "hi");
    try w.finish();
    const want = "070707" ++ "000000" ++ "000001" ++ "100644" ++ "000000" ++ "000000" ++ "000001" ++ "000000" ++ "00000000010" ++ "000002" ++ "00000000002" ++ "a\x00" ++ "hi" ++ "070707";
    try std.testing.expectEqualStrings(want, out.written()[0..want.len]);
    try expectRead("f a=hi\n", out.written());
}

test "every kind of entry comes back as it was, in both formats written" {
    const entries = [_]Entry{
        .{ .name = "d", .kind = .directory, .mode = 0o2755, .uid = 7, .gid = 8, .mtime = hold.Entry.seconds(1_600_000_000) },
        .{ .name = "d/link", .kind = .symlink, .mode = 0o777, .link = "../target", .uid = 0, .gid = 0, .mtime = hold.Entry.seconds(0) },
        .{ .name = "d/tty", .kind = .character_device, .mode = 0o600, .device = .{ .major = 5, .minor = 1 }, .uid = 0, .gid = 0, .mtime = hold.Entry.seconds(0) },
        .{ .name = "d/disk", .kind = .block_device, .mode = 0o600, .device = .{ .major = 8, .minor = 255 }, .uid = 0, .gid = 0, .mtime = hold.Entry.seconds(0) },
        .{ .name = "d/pipe", .kind = .fifo, .mode = 0o600, .uid = 0, .gid = 0, .mtime = hold.Entry.seconds(0) },
        .{ .name = "d/file", .size = 5, .mode = 0o4755, .uid = 0, .gid = 0, .mtime = hold.Entry.seconds(0) },
        .{ .name = "empty", .mode = 0o644, .uid = 0, .gid = 0, .mtime = hold.Entry.seconds(0) },
    };
    for (std.enums.values(hold.cpio.Writer.Format)) |format| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{ .format = format });
        for (entries) |e| try w.add(.{ .entry = e }, if (e.size != 0) "hello" else "");
        try w.finish();
        var in: std.Io.Reader = .fixed(out.written());
        var r: hold.cpio.Reader = .init(gpa, &in, &.{}, .{});
        defer r.deinit();
        for (entries) |e| try std.testing.expectEqualDeep(e, (try r.next()).?);
        try std.testing.expectEqual(null, try r.next());
        try std.testing.expectEqual(null, try r.next());
    }
}

test "the old binary format reads in either byte order" {
    for ([_]std.lang.Endian{ .little, .big }) |order| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        const w = &out.writer;
        // Words: magic, device, inode, mode, owner, group, links, special,
        // the time and the size with their high word first.
        for ([_]u16{ 0o070707, 0, 3, 0o100644, 1, 2, 1, 0, 0x5f5e, 0x1000, 4, 0, 3 }) |n| try w.writeInt(u16, n, order);
        try w.writeAll("abc\x00" ++ "xyz\x00");
        for ([_]u16{ 0o070707, 0, 0, 0, 0, 0, 1, 0, 0, 0, 11, 0, 0 }) |n| try w.writeInt(u16, n, order);
        try w.writeAll("TRAILER!!!\x00\x00");
        try expectRead("f abc=xyz\n", out.written());
        try std.testing.expectEqual(hold.Any.Kind.cpio, hold.detect(out.written()).?.archive);
        var in: std.Io.Reader = .fixed(out.written());
        var r: hold.cpio.Reader = .init(gpa, &in, &.{}, .{});
        defer r.deinit();
        try std.testing.expectEqual(hold.Entry.seconds(0x5f5e1000), (try r.next()).?.mtime.?);
    }
}

test "a file of several names is given once, and its other names as links after it" {
    const last = try archiveOf(&.{
        .{ .name = "a", .inode = 5, .links = 3 },
        .{ .name = "alone", .inode = 6, .data = "x" },
        .{ .name = "b", .inode = 5, .links = 3 },
        .{ .name = "c", .inode = 5, .links = 3, .data = "data" },
        .{ .name = "end" },
    });
    defer gpa.free(last);
    try expectRead("f alone=x\nf c=data\nh a>c\nh b>c\nf end\n", last);

    // The file first, as hold writes one, and one whose names have no
    // contents anywhere: it is empty.
    const first = try archiveOf(&.{
        .{ .name = "none", .inode = 9, .links = 2 },
        .{ .name = "c", .inode = 5, .links = 3, .data = "data" },
        .{ .name = "a", .inode = 5, .links = 3 },
        .{ .name = "nothing", .inode = 9, .links = 2 },
    });
    defer gpa.free(first);
    try expectRead("f c=data\nh a>c\nf none\nh nothing>none\n", first);

    for (std.enums.values(hold.cpio.Writer.Format)) |format| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{ .format = format });
        const inode = w.next_inode;
        try w.add(.{ .entry = .{ .name = "one" }, .links = 2 }, "data");
        try w.add(.{ .entry = .{ .name = "other" } }, "x");
        try w.add(.{ .entry = .{ .name = "two" }, .links = 2, .inode = inode }, "");
        try w.finish();
        try expectRead("f one=data\nf other=x\nh two>one\n", out.written());
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var any: hold.Any = undefined;
    try any.open(io, gpa, .{ .memory = last }, .{});
    defer any.deinit();
    const summary = hold.extract(io, gpa, tmp.dir, .{ .any = &any }, .{}) catch |err| switch (err) {
        error.HardLinksUnsupported => return error.SkipZigTest,
        else => |e| return e,
    };
    try std.testing.expectEqual(@as(u64, 2), summary.links);
    var buffer: [8]u8 = undefined;
    try std.testing.expectEqualStrings("data", try tmp.dir.readFile(io, "a", &buffer));
}

test "a sum that is not the contents' is told, of a file and of a link's target" {
    const good = try archiveOf(&.{
        .{ .magic = "070702", .name = "a", .data = "abc", .sum = 'a' + 'b' + 'c' },
        .{ .magic = "070702", .name = "l", .mode = 0o120777, .data = "ab", .sum = 'a' + 'b' },
    });
    defer gpa.free(good);
    try expectRead("f a=abc\ns l>ab\n", good);
    // The file's sum, beside a name that comes without the contents.
    const named = try archiveOf(&.{
        .{ .magic = "070702", .name = "a", .inode = 1, .links = 2, .data = "abc", .sum = 'a' + 'b' + 'c' },
        .{ .magic = "070702", .name = "b", .inode = 1, .links = 2, .sum = 'a' + 'b' + 'c' },
    });
    defer gpa.free(named);
    try expectRead("f a=abc\nh b>a\n", named);
    const file = try archiveOf(&.{.{ .magic = "070702", .name = "a", .data = "abc", .sum = 1 }});
    defer gpa.free(file);
    try std.testing.expectError(error.CrcMismatch, read(gpa, file, .{}));
    const link = try archiveOf(&.{.{ .magic = "070702", .name = "l", .mode = 0o120777, .data = "ab", .sum = 1 }});
    defer gpa.free(link);
    try std.testing.expectError(error.Invalid, read(gpa, link, .{}));
}

test "an archive cut anywhere before its trailer's end is truncated" {
    const bytes = try archiveOf(&.{ .{ .name = "a", .inode = 1, .links = 2 }, .{ .name = "b", .inode = 1, .links = 2, .data = "hello" }, .{ .name = "l", .mode = 0o120777, .data = "b" } });
    defer gpa.free(bytes);
    try expectRead("f b=hello\nh a>b\ns l>b\n", bytes);
    for (0..bytes.len) |n| try std.testing.expectError(error.Truncated, read(gpa, bytes[0..n], .{}));
}

test "a header that lies, and more than the limits allow, are refused" {
    for ([_]Raw{
        .{ .name = "" },
        .{ .name = "a\x00b" },
        .{ .name = "a", .magic = "070700" },
        .{ .name = "a", .magic = "07070X" },
        // No system has the type.
        .{ .name = "a", .mode = 0o150644 },
    }) |bad| {
        const bytes = try archiveOf(&.{bad});
        defer gpa.free(bytes);
        try std.testing.expectError(error.Invalid, read(gpa, bytes, .{}));
    }
    const bytes = try archiveOf(&.{.{ .name = "a", .data = "x" }});
    defer gpa.free(bytes);
    bytes[6] = 'g';
    try std.testing.expectError(error.Invalid, read(gpa, bytes, .{}));
    bytes[6] = '0';
    // The name's length, then a link's.
    @memcpy(bytes[94..102], "ffffffff");
    try std.testing.expectError(error.LimitExceeded, read(gpa, bytes, .{}));
    const link = try archiveOf(&.{.{ .name = "l", .mode = 0o120777, .data = "a" }});
    defer gpa.free(link);
    @memcpy(link[54..62], "ffffffff");
    try std.testing.expectError(error.LimitExceeded, read(gpa, link, .{}));
    // Names held for a file that never comes.
    var many: [64]Raw = undefined;
    for (&many, 0..) |*e, i| e.* = .{ .name = "held", .inode = @intCast(i), .links = 2 };
    const held = try archiveOf(&many);
    defer gpa.free(held);
    try std.testing.expectError(error.LimitExceeded, read(gpa, held, .{ .limits = .{ .directory = .fromRaw(4096) } }));
}

test "every name of a file counts as an entry, given after it or after the trailer" {
    for ([_][]const Raw{
        // The file is the last of them, and those before it are its links.
        &.{ .{ .name = "a", .inode = 5, .links = 3 }, .{ .name = "b", .inode = 5, .links = 3 }, .{ .name = "c", .inode = 5, .links = 3, .data = "x" } },
        // Files whose contents never come.
        &.{ .{ .name = "a", .inode = 5, .links = 2 }, .{ .name = "b", .inode = 6, .links = 2 }, .{ .name = "c", .inode = 7, .links = 2 } },
        &.{ .{ .name = "a", .inode = 5, .links = 3 }, .{ .name = "b", .inode = 5, .links = 3 }, .{ .name = "c", .inode = 5, .links = 3 } },
    }) |entries| {
        const bytes = try archiveOf(entries);
        defer gpa.free(bytes);
        gpa.free(try read(gpa, bytes, .{ .limits = .{ .entries = .fromRaw(3) } }));
        var in: std.Io.Reader = .fixed(bytes);
        var r: hold.cpio.Reader = .init(gpa, &in, &.{}, .{ .limits = .{ .entries = .fromRaw(2) } });
        defer r.deinit();
        for (0..2) |_| try std.testing.expect(try r.next() != null);
        try std.testing.expectError(error.LimitExceeded, r.next());
    }
}

test "what the format does not hold is refused before anything is written" {
    const Case = struct { hold.cpio.Writer.Format, hold.cpio.Writer.Header };
    for ([_]Case{
        .{ .newc, .{ .entry = .{ .name = "" } } },
        .{ .newc, .{ .entry = .{ .name = "/", .kind = .directory } } },
        .{ .newc, .{ .entry = .{ .name = "a/" } } },
        .{ .newc, .{ .entry = .{ .name = "a\x00" } } },
        .{ .newc, .{ .entry = .{ .name = "TRAILER!!!" } } },
        .{ .newc, .{ .entry = .{ .name = "a", .kind = .hardlink, .link = "b" } } },
        .{ .newc, .{ .entry = .{ .name = "a", .kind = .other } } },
        .{ .newc, .{ .entry = .{ .name = "a", .size = 1 << 32 } } },
        .{ .newc, .{ .entry = .{ .name = "a", .uid = 1 << 32 } } },
        .{ .newc, .{ .entry = .{ .name = "a", .mtime = hold.Entry.seconds(-1) } } },
        .{ .odc, .{ .entry = .{ .name = "a", .size = 1 << 33 } } },
        .{ .odc, .{ .entry = .{ .name = "a", .uid = 1 << 18 } } },
        .{ .odc, .{ .entry = .{ .name = "a", .kind = .block_device, .device = .{ .minor = 256 } } } },
        .{ .odc, .{ .entry = .{ .name = "a" }, .links = 2, .inode = 1 << 18 } },
    }) |case| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{ .format = case[0] });
        try std.testing.expectError(error.Unrepresentable, w.begin(case[1]));
        try std.testing.expectEqual(@as(usize, 0), out.written().len);
    }
}

test "memory running out while a cpio is read is told, and nothing leaks" {
    const bytes = try archiveOf(&.{
        .{ .name = "a", .inode = 5, .links = 3 },
        .{ .name = "b", .inode = 5, .links = 3 },
        .{ .name = "c", .inode = 5, .links = 3, .data = "data" },
        .{ .name = "l", .mode = 0o120777, .data = "c" },
        .{ .name = "none", .inode = 6, .links = 2 },
    });
    defer gpa.free(bytes);
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator, from: []const u8) !void {
            failing.free(try read(failing, from, .{}));
        }
    }.run, .{@as([]const u8, bytes)});
}
