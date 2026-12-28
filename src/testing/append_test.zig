//! Entries added to an archive on disk: what the new one holds, and that the
//! old one stays whatever happens before the new one is done.
const std = @import("std");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const Append = hold.zip.Append;

fn write(dir: std.Io.Dir, before: []const u8) !void {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try out.writer.writeAll(before);
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "one" }, .comment = "kept" }, "one");
    try zw.add(.{ .entry = .{ .name = "two" } }, "two, two, two, two, two");
    // Its offsets counted from its own start, as a self-extractor's are.
    try zw.finish("a comment");
    try dir.writeFile(io, .{ .sub_path = "a.zip", .data = out.written() });
}

const Want = struct { []const u8, []const u8 };

fn expectArchive(dir: std.Io.Dir, comment: []const u8, wanted: []const Want) !void {
    const file = try dir.openFile(io, "a.zip", .{});
    defer file.close(io);
    var buffer: [1024]u8 = undefined;
    var fr = file.reader(io, &buffer);
    var archive = try hold.zip.Archive.open(gpa, .{ .file = &fr }, .{});
    defer archive.deinit();
    try std.testing.expectEqualStrings(comment, archive.comment);
    try std.testing.expectEqual(@as(u64, wanted.len), archive.len());
    var it = archive.iterate();
    for (wanted) |want| {
        const record = it.next().?;
        try std.testing.expectEqualStrings(want[0], record.entry.name);
        var c: hold.zip.Archive.Contents = undefined;
        try archive.contents(&c, record, &.{}, .{});
        defer c.deinit();
        var out: [64]u8 = undefined;
        try std.testing.expectEqualStrings(want[1], out[0..try c.reader().readSliceShort(&out)]);
    }
}

/// The names of `dir`, so that nothing is left beside the archive.
fn expectAlone(dir: std.Io.Dir) !void {
    var it = dir.iterate();
    while (try it.next(io)) |entry| try std.testing.expectEqualStrings("a.zip", entry.name);
}

test "entries are added after the old ones, whatever comes before the archive" {
    for ([_][]const u8{ "", "#!/bin/sh\nexit\n" }) |before| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try write(tmp.dir, before);
        var a: Append = undefined;
        try a.open(io, gpa, tmp.dir, "a.zip", .{});
        defer a.deinit();
        try std.testing.expect(a.before().find("one") != null);
        try a.writer.add(.{ .entry = .{ .name = "three" } }, "three");
        const w = try a.writer.begin(.{ .entry = .{ .name = "four" } });
        try w.writeAll("four");
        try std.testing.expectError(error.EntryOpen, a.finish(null));
        try a.writer.end();
        try a.finish(null);
        try expectArchive(tmp.dir, "a comment", &.{ .{ "one", "one" }, .{ "two", "two, two, two, two, two" }, .{ "three", "three" }, .{ "four", "four" } });
        try expectAlone(tmp.dir);
        var start: [16]u8 = undefined;
        try std.testing.expectEqualStrings(before, (try tmp.dir.readFile(io, "a.zip", &start))[0..before.len]);
    }
}

test "an entry of an old one's name takes its place in the directory, and nothing added leaves the entries" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "");
    {
        var a: Append = undefined;
        try a.open(io, gpa, tmp.dir, "a.zip", .{});
        defer a.deinit();
        try a.writer.add(.{ .entry = .{ .name = "one" } }, "another");
        try a.finish("said anew");
    }
    const wanted = [_]Want{ .{ "two", "two, two, two, two, two" }, .{ "one", "another" } };
    try expectArchive(tmp.dir, "said anew", &wanted);
    {
        var a: Append = undefined;
        try a.open(io, gpa, tmp.dir, "a.zip", .{});
        defer a.deinit();
        // Shorter than it was: the comment alone changes.
        try a.finish("");
    }
    try expectArchive(tmp.dir, "", &wanted);
}

test "an append left before its end changes nothing, and leaves nothing" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "");
    {
        var a: Append = undefined;
        try a.open(io, gpa, tmp.dir, "a.zip", .{});
        defer a.deinit();
        try a.writer.add(.{ .entry = .{ .name = "one" } }, "another");
        const w = try a.writer.begin(.{ .entry = .{ .name = "half" } });
        try w.writeAll("half");
    }
    try expectArchive(tmp.dir, "a comment", &.{ .{ "one", "one" }, .{ "two", "two, two, two, two, two" } });
    try expectAlone(tmp.dir);
}

test "what is no archive, and a link to one, are refused" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "");
    var a: Append = undefined;
    try std.testing.expectError(error.FileNotFound, a.open(io, gpa, tmp.dir, "none.zip", .{}));
    try tmp.dir.writeFile(io, .{ .sub_path = "text", .data = "text" });
    try std.testing.expectError(error.Invalid, a.open(io, gpa, tmp.dir, "text", .{}));
    if (@import("builtin").target.os.tag == .windows) return;
    try tmp.dir.symLink(io, "a.zip", "link", .{});
    try std.testing.expectError(error.SymLinkLoop, a.open(io, gpa, tmp.dir, "link", .{}));
}

test "memory running out anywhere in an append is told, nothing leaks, and the old archive stays" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator, dir: std.Io.Dir) !void {
            try write(dir, "");
            errdefer expectArchive(dir, "a comment", &.{ .{ "one", "one" }, .{ "two", "two, two, two, two, two" } }) catch @panic("the old archive has changed");
            var a: Append = undefined;
            try a.open(io, failing, dir, "a.zip", .{});
            defer a.deinit();
            try a.writer.add(.{ .entry = .{ .name = "three" } }, "three");
            try a.finish(null);
        }
    }.run, .{tmp.dir});
}
