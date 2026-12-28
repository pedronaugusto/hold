//! 7z archives written: the format's bytes for a small one, what the reader
//! makes of the rest, and what is refused.
const std = @import("std");
const warp = @import("warp");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const Writer = hold.sevenz.Writer;

test "an archive of one stored file, by the format's own description" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: Writer = .init(gpa, .{ .memory = &out }, .{ .method = .copy });
    defer w.deinit();
    try w.add(.{ .entry = .{ .name = "a" } }, "hi");
    try w.finish();

    var crc: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc, warp.crc32(0, "hi"), .little);
    const header = [_]u8{0x01} ++
        // MainStreamsInfo: a packed stream of two bytes at zero, a folder of
        // one coder (Copy) giving two, one file in it and its CRC.
        [_]u8{ 0x04, 0x06, 0x00, 0x01, 0x09, 0x02, 0x00 } ++
        [_]u8{ 0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0c, 0x02, 0x00 } ++
        [_]u8{ 0x08, 0x0d, 0x01, 0x0a, 0x01 } ++ crc ++ [_]u8{ 0x00, 0x00 } ++
        // FilesInfo: one file, its name, and its attributes.
        [_]u8{ 0x05, 0x01, 0x11, 0x05, 0x00, 'a', 0, 0, 0 } ++
        [_]u8{ 0x15, 0x06, 0x01, 0x00, 0x20, 0, 0, 0, 0x00, 0x00 };
    var start: [32]u8 = [_]u8{ '7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4 } ++ @as([24]u8, @splat(0));
    start[12] = 2;
    start[20] = header.len;
    std.mem.writeInt(u32, start[28..32], warp.crc32(0, &header), .little);
    std.mem.writeInt(u32, start[8..12], warp.crc32(0, start[12..32]), .little);
    try std.testing.expectEqualSlices(u8, &(start ++ [_]u8{ 'h', 'i' } ++ header), out.written());
}

const long: [40_000]u8 = blk: {
    @setEvalBranchQuota(200_000);
    var bytes: [40_000]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = @truncate(i * i / 7);
    break :blk bytes;
};

const time = hold.Entry.seconds(1_600_000_000);

const entries = [_]struct { entry: hold.Entry, contents: []const u8 }{
    .{ .entry = .{ .name = "dir/", .kind = .directory, .mode = 0o750, .mtime = time }, .contents = "" },
    .{ .entry = .{ .name = "dir/one", .mode = 0o644, .mtime = time, .atime = time, .btime = time }, .contents = "one" },
    .{ .entry = .{ .name = "dir/none", .mode = 0o600 }, .contents = "" },
    .{ .entry = .{ .name = "dir/long", .mode = 0o755, .mtime = time }, .contents = &long },
    .{ .entry = .{ .name = "link", .kind = .symlink, .link = "dir/one", .mode = 0o777 }, .contents = "" },
    // Four bytes of UTF-8, a surrogate pair in UTF-16.
    .{ .entry = .{ .name = "\u{e9}\u{1f600}", .mode = 0o444 }, .contents = "face" },
    // A Windows name's unpaired surrogate, in WTF-8.
    .{ .entry = .{ .name = "\xed\xa0\x80", .mode = 0o644 }, .contents = "half" },
};

fn write(w: *Writer) !void {
    for (entries, 0..) |e, i| {
        if (i % 2 == 0) {
            try w.add(.{ .entry = e.entry }, e.contents);
        } else {
            // Of a length not known before, and in pieces.
            const to = try w.begin(.{ .entry = e.entry });
            const half = e.contents.len / 2;
            try to.writeAll(e.contents[0..half]);
            try to.writeAll(e.contents[half..]);
            try w.end();
        }
    }
    try w.finish();
}

fn expectEntries(source: hold.sevenz.Archive.Source) !void {
    var archive = try hold.sevenz.Archive.open(io, gpa, source, .{});
    defer archive.deinit();
    try std.testing.expectEqual(entries.len, archive.entries().len);
    for (entries, archive.entries()) |want, item| {
        const got = item.entry;
        try std.testing.expectEqualStrings(want.entry.name, got.name);
        try std.testing.expectEqual(want.entry.kind, got.kind);
        try std.testing.expectEqual(want.entry.mode, got.mode);
        try std.testing.expectEqual(want.entry.mtime, got.mtime);
        try std.testing.expectEqual(want.entry.atime, got.atime);
        try std.testing.expectEqual(want.entry.btime, got.btime);
        const contents = if (want.entry.kind == .symlink) want.entry.link else want.contents;
        try std.testing.expectEqual(contents.len, got.size);
        const c = try archive.contents(item, &.{});
        const bytes = try c.allocRemaining(gpa, .unlimited);
        defer gpa.free(bytes);
        try std.testing.expectEqualStrings(contents, bytes);
    }
}

test "what is written reads back, by every method, in folders of any size" {
    for (std.enums.values(Writer.Method)) |method| {
        for ([_]hold.Limits.Bytes{ .fromRaw(0), .fromRaw(6), .literal("64MiB") }) |solid| {
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            // The archive begins where the output is.
            try out.writer.writeAll("before");
            var w: Writer = .init(gpa, .{ .memory = &out }, .{ .method = method, .solid = solid, .level = 1 });
            defer w.deinit();
            try write(&w);
            try std.testing.expectEqualStrings("before", out.written()[0..6]);
            try expectEntries(.{ .memory = out.written()[6..] });
        }
    }
}

test "folders end where the bytes asked for are in them, and an entry too long for what is left begins one" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: Writer = .init(gpa, .{ .memory = &out }, .{ .method = .copy, .solid = .fromRaw(10) });
    defer w.deinit();
    for ([_]usize{ 4, 6, 5, 6, 30, 1 }) |n| try w.add(.{ .entry = .{ .name = "a" } }, long[0..n]);
    try w.finish();
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    for ([_]u32{ 0, 0, 1, 2, 3, 4 }, archive.entries()) |folder, item| try std.testing.expectEqual(folder, item.folder.?);
}

test "a file is written at its start last, and a header of many names is packed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "a.7z", .{ .read = true });
    defer file.close(io);
    var buffer: [512]u8 = undefined;
    var fw = file.writer(io, &buffer);
    var w: Writer = .init(gpa, .{ .file = &fw }, .{ .level = 1 });
    defer w.deinit();
    for (0..500) |i| {
        var name: [16]u8 = undefined;
        try w.add(.{ .entry = .{ .name = try std.mem.print(&name, "file-{d}", .{i}) } }, "same");
    }
    var first: [32]u8 = undefined;
    try fw.interface.flush();
    _ = try file.readPositionalAll(io, &first, 0);
    try std.testing.expect(std.mem.allEqual(u8, &first, 0));
    try w.finish();
    // Unpacked, a name takes up to 18 bytes and its attributes four.
    const size = (try file.stat(io)).size;
    try std.testing.expect(size < 500 * 18);
    try std.testing.expectEqual(size, fw.logicalPos());
    var fr = file.reader(io, &buffer);
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .file = &fr }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(usize, 500), archive.entries().len);
    try std.testing.expectEqualStrings("file-499", archive.entries()[499].entry.name);
}

test "an archive of no entries is the start header alone" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: Writer = .init(gpa, .{ .memory = &out }, .{});
    defer w.deinit();
    try w.finish();
    try std.testing.expectEqual(@as(usize, 32), out.written().len);
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(usize, 0), archive.entries().len);
}

test "what the format cannot hold is refused, and the entry after it written" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: Writer = .init(gpa, .{ .memory = &out }, .{ .method = .copy });
    defer w.deinit();
    try std.testing.expectError(error.UnsupportedEntry, w.begin(.{ .entry = .{ .name = "a", .kind = .hardlink, .link = "b" } }));
    try std.testing.expectError(error.InvalidName, w.begin(.{ .entry = .{ .name = "a\x00b" } }));
    try std.testing.expectError(error.InvalidName, w.begin(.{ .entry = .{ .name = "caf\xe9" } }));
    try w.add(.{ .entry = .{ .name = "a" } }, "a");
    try w.finish();
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(usize, 1), archive.entries().len);
}

test "contents of another length than declared are refused" {
    for ([_][]const u8{ "short", "longer than it said" }, [_]anyerror{ error.TooShort, error.TooLong }) |contents, want| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var w: Writer = .init(gpa, .{ .memory = &out }, .{ .method = .deflate });
        defer w.deinit();
        const to = try w.begin(.{ .entry = .{ .name = "a" }, .size = 10 });
        try std.testing.expectError(error.EntryOpen, w.begin(.{ .entry = .{ .name = "b" } }));
        try std.testing.expectError(error.EntryOpen, w.finish());
        to.writeAll(contents) catch {
            try std.testing.expectEqual(want, w.failure.?);
            continue;
        };
        try std.testing.expectError(want, w.end());
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: Writer = .init(gpa, .{ .memory = &out }, .{});
    defer w.deinit();
    try std.testing.expectError(error.TooLong, w.add(.{ .entry = .{ .name = "d/", .kind = .directory }, .size = 1 }, "x"));
}

test "memory running out anywhere in a 7z is told, and nothing leaks" {
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator) !void {
            var out: std.Io.Writer.Allocating = .init(failing);
            defer out.deinit();
            var w: Writer = .init(failing, .{ .memory = &out }, .{ .method = .deflate, .solid = .fromRaw(6) });
            defer w.deinit();
            write(&w) catch |err| return switch (err) {
                // An archive in memory fails to grow as a failed write.
                error.WriteFailed => error.OutOfMemory,
                else => |e| e,
            };
        }
    }.run, .{});
}
