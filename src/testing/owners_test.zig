//! Owners and extended attributes at extraction: left alone unless asked
//! for, and what is passed over or refused where they are.
const std = @import("std");
const builtin = @import("builtin");
const airlock = @import("airlock");
const hold = @import("../hold.zig");
const platform = @import("../platform.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const windows = builtin.target.os.tag == .windows;

const Record = struct { []const u8, []const u8 };
const Item = struct { entry: hold.Entry, contents: []const u8 = "", attributes: []const Record = &.{} };

fn extract(dir: std.Io.Dir, items: []const Item, options: hold.Extract.Options) !hold.Extract.Summary {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    for (items) |item| {
        var keys: [4][64]u8 = undefined;
        var h: hold.tar.Writer.Header = .{ .entry = item.entry };
        var records: [4]@typeInfo(@TypeOf(h.records)).pointer.child = undefined;
        for (item.attributes, 0..) |a, i| records[i] = .{ .key = try std.mem.print(&keys[i], "SCHILY.xattr.{s}", .{a[0]}), .value = a[1] };
        h.records = records[0..item.attributes.len];
        try tw.add(h, item.contents);
    }
    try tw.finish();
    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    return hold.extract(io, gpa, dir, .{ .tar = &tr }, options);
}

/// The user and group that a file made here has.
fn mine(dir: std.Io.Dir) !struct { uid: u64, gid: u64 } {
    try dir.writeFile(io, .{ .sub_path = "mine", .data = "" });
    const stat = try airlock.stat(io, dir, "mine", .{});
    return .{ .uid = stat.uid, .gid = stat.gid };
}

test "an owner is given before the permissions, so those asked for are those there are" {
    if (windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const ids = try mine(tmp.dir);
    const items = [_]Item{
        .{ .entry = .{ .name = "d", .kind = .directory, .mode = 0o2750, .uid = ids.uid, .gid = ids.gid } },
        .{ .entry = .{ .name = "d/run", .mode = 0o4755, .uid = ids.uid, .gid = ids.gid }, .contents = "run" },
        .{ .entry = .{ .name = "d/link", .kind = .symlink, .link = "run", .uid = ids.uid, .gid = ids.gid } },
        .{ .entry = .{ .name = "plain", .mode = 0o4777, .uid = ids.uid }, .contents = "plain" },
    };
    _ = try extract(tmp.dir, &items, .{ .owners = .ids, .mode = .exact_unsafe });
    try std.testing.expectEqual(@as(u32, 0o4755), (try tmp.dir.statFile(io, "d/run", .{})).permissions.toMode() & 0o7777);
    try std.testing.expectEqual(@as(u32, 0o750), (try tmp.dir.statFile(io, "d", .{})).permissions.toMode() & 0o777);
    // Owners asked for change nothing of what a mode may be.
    _ = try extract(tmp.dir, &items, .{ .owners = .ids });
    try std.testing.expectEqual(@as(u32, 0o755), (try tmp.dir.statFile(io, "d/run", .{})).permissions.toMode() & 0o7777);
    try std.testing.expectEqual(@as(u32, 0o755), (try tmp.dir.statFile(io, "plain", .{})).permissions.toMode() & 0o7777);
}

test "another's file is refused to who may not give files away, and left alone unasked" {
    if (windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if ((try mine(tmp.dir)).uid == 0) return error.SkipZigTest;
    const items = [_]Item{.{ .entry = .{ .name = "a", .uid = 0, .gid = 0 }, .contents = "a" }};
    try std.testing.expectError(error.PermissionDenied, extract(tmp.dir, &items, .{ .owners = .ids }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "a", .{}));
    _ = try extract(tmp.dir, &items, .{});
    _ = try tmp.dir.statFile(io, "a", .{});
}

test "a number that is no user's is refused: the system reads the largest as no change" {
    if (windows) return error.SkipZigTest;
    for ([_]u64{ std.math.maxInt(u32), 1 << 32, 1 << 40 }) |id| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var diagnostic: hold.Diagnostic = .{};
        try std.testing.expectError(error.Invalid, extract(tmp.dir, &.{.{ .entry = .{ .name = "a", .uid = id } }}, .{ .owners = .ids, .diagnostic = &diagnostic }));
        try std.testing.expectEqual(hold.Diagnostic.Reason.header_field, diagnostic.reason);
        try std.testing.expectError(error.Invalid, extract(tmp.dir, &.{.{ .entry = .{ .name = "a", .gid = id } }}, .{ .owners = .ids }));
        _ = try extract(tmp.dir, &.{.{ .entry = .{ .name = "a", .uid = id } }}, .{});
    }
}

test "attributes that are data are set where asked for, and any other passed over" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const attributes: []const Record = &.{ .{ "user.note", "said\nof it" }, .{ "security.capability", "\x01\x00\x00\x02" }, .{ "com.apple.quarantine", "0081;" } };
    const items = [_]Item{
        .{ .entry = .{ .name = "a" }, .contents = "a", .attributes = attributes },
        .{ .entry = .{ .name = "d", .kind = .directory }, .attributes = attributes },
    };
    const asked = extract(tmp.dir, &items, .{ .attributes = .user }) catch |err| switch (err) {
        // A filesystem that keeps none.
        error.AttributesUnsupported => return error.SkipZigTest,
        else => |e| return e,
    };
    try std.testing.expectEqual(@as(u64, if (platform.has_attributes) 4 else 6), asked.attributes_skipped);
    var buffer: [64]u8 = undefined;
    const file = try tmp.dir.openFile(io, "a", .{});
    defer file.close(io);
    const dir = try tmp.dir.openDir(io, "d", .{ .iterate = true });
    defer dir.close(io);
    for ([_]std.Io.File.Handle{ file.handle, dir.handle }) |handle| {
        if (platform.has_attributes) try std.testing.expectEqualStrings("said\nof it", platform.attribute(handle, "user.note", &buffer).?);
        try std.testing.expectEqual(null, platform.attribute(handle, "security.capability", &buffer));
        try std.testing.expectEqual(null, platform.attribute(handle, "com.apple.quarantine", &buffer));
    }

    const unasked = try extract(tmp.dir, &.{.{ .entry = .{ .name = "b" }, .contents = "b", .attributes = attributes }}, .{});
    try std.testing.expectEqual(@as(u64, 0), unasked.attributes_skipped);
    const b = try tmp.dir.openFile(io, "b", .{});
    defer b.close(io);
    try std.testing.expectEqual(null, platform.attribute(b.handle, "user.note", &buffer));
}
