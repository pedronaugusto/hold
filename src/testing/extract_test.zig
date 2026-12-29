//! Extraction, and the hostile-input rules (docs/design.md) each with a test,
//! the published shapes among them.
const std = @import("std");
const hold = @import("../hold.zig");
const shakedown = @import("shakedown");

const Item = struct { entry: hold.Entry, contents: []const u8 = "" };

fn tarOf(gpa: std.mem.Allocator, items: []const Item) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    for (items) |it| try tw.add(.{ .entry = it.entry }, it.contents);
    try tw.finish();
    return out.toOwnedSlice();
}

fn extractTar(dir: std.Io.Dir, archive: []const u8, options: hold.Extract.Options) hold.Extract.Error!hold.Extract.Summary {
    var in: std.Io.Reader = .fixed(archive);
    var tr: hold.tar.Reader = .init(std.testing.allocator, &in, &.{}, .{});
    defer tr.deinit();
    return hold.extract(std.testing.io, std.testing.allocator, dir, .{ .tar = &tr }, options);
}

fn readFile(dir: std.Io.Dir, path: []const u8, buf: []u8) ![]u8 {
    return dir.readFile(std.testing.io, path, buf);
}

/// Whether this account may make symbolic links: Windows' takes a right that
/// not every account holds.
fn linksAllowed(dir: std.Io.Dir) !bool {
    dir.symLink(std.testing.io, "nowhere", "probe-link", .{}) catch |err| switch (err) {
        error.PermissionDenied, error.AccessDenied => return false,
        else => |e| return e,
    };
    try dir.deleteFile(std.testing.io, "probe-link");
    return true;
}

test "a tree extracts: files, directories, links, times and modes" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
    const t = hold.Entry.seconds(1_600_000_000);
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "d/", .kind = .directory, .mode = 0o755, .mtime = t } },
        .{ .entry = .{ .name = "d/a.txt", .mode = 0o644, .mtime = t }, .contents = "hello\n" },
        .{ .entry = .{ .name = "d/run", .mode = 0o4777, .mtime = t }, .contents = "#!/bin/sh\n" },
        .{ .entry = .{ .name = "d/link", .kind = .symlink, .link = "a.txt", .mtime = t } },
        .{ .entry = .{ .name = "hard", .kind = .hardlink, .link = "d/a.txt" } },
        .{ .entry = .{ .name = "./", .kind = .directory } },
    });
    defer gpa.free(archive);
    const summary = try extractTar(tmp.dir, archive, .{});
    try std.testing.expectEqual(@as(u64, 2), summary.files);
    try std.testing.expectEqual(@as(u64, 2), summary.links);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("hello\n", try readFile(tmp.dir, "d/a.txt", &buf));
    try std.testing.expectEqualStrings("hello\n", try readFile(tmp.dir, "d/link", &buf));
    try std.testing.expectEqualStrings("hello\n", try readFile(tmp.dir, "hard", &buf));
    const st = try tmp.dir.statFile(std.testing.io, "d/a.txt", .{});
    try std.testing.expectEqual(t.nanoseconds, st.mtime.nanoseconds);
    if (@import("builtin").target.os.tag != .windows) {
        // The set-user-ID bit and others' write are dropped.
        const run = try tmp.dir.statFile(std.testing.io, "d/run", .{});
        try std.testing.expectEqual(@as(u32, 0o755), @as(u32, @intCast(run.permissions.toMode() & 0o7777)));
    }
}

test "Zip Slip: a name with .. is refused, nothing written outside" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "dest");
    const dest = try tmp.dir.openDir(std.testing.io, "dest", .{});
    defer dest.close(std.testing.io);
    for ([_][]const u8{ "../evil", "a/../../evil", "/tmp/evil", "a\\..\\..\\evil", "C:evil" }) |bad| {
        const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = bad }, .contents = "x" }});
        defer gpa.free(archive);
        try std.testing.expectError(error.UnsafeName, extractTar(dest, archive, .{}));
    }
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "evil", .{}));
}

test "a symbolic link out of the destination is refused, by every route" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][2][]const u8{ .{ "l", "/etc" }, .{ "l", "../x" }, .{ "a/l", "../../x" }, .{ "l2", "sub/l/.." } }) |bad| {
        const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = bad[0], .kind = .symlink, .link = bad[1] } }});
        defer gpa.free(archive);
        try std.testing.expectError(error.UnsafeLink, extractTar(tmp.dir, archive, .{}));
    }
    // Refused links are made with `.any_unsafe` only.
    const ok = try tarOf(gpa, &.{.{ .entry = .{ .name = "out", .kind = .symlink, .link = "../x" } }});
    defer gpa.free(ok);
    _ = try extractTar(tmp.dir, ok, .{ .links = .any_unsafe });
}

test "a write through a symbolic link is refused, the archive's or the destination's" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
    try tmp.dir.createDirPath(std.testing.io, "dest");
    try tmp.dir.createDirPath(std.testing.io, "outside");
    const dest = try tmp.dir.openDir(std.testing.io, "dest", .{});
    defer dest.close(std.testing.io);
    // The destination already holds a link out (the npm tar CVE-2021-32803
    // shape): a file under it must not land outside.
    try dest.symLink(std.testing.io, "../outside", "escape", .{ .is_directory = true });
    const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = "escape/f" }, .contents = "x" }});
    defer gpa.free(archive);
    try std.testing.expectError(error.ThroughLink, extractTar(dest, archive, .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "outside/f", .{}));
    // The archive makes a link inside, then writes under it: the link is
    // made last, so the file lands in a real directory, and the link is
    // refused where that directory now stands.
    const second = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "in", .kind = .symlink, .link = "sub" } },
        .{ .entry = .{ .name = "in/f" }, .contents = "x" },
    });
    defer gpa.free(second);
    try std.testing.expectError(error.IsDir, extractTar(dest, second, .{}));
}

test "a hard link to anything this extraction did not write is refused" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "../../etc/passwd", "/etc/passwd", "never-written" }) |target| {
        const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = "h", .kind = .hardlink, .link = target } }});
        defer gpa.free(archive);
        try std.testing.expectError(error.UnsafeLink, extractTar(tmp.dir, archive, .{}));
    }
}

test "a hard link to a written file a symbolic link replaced is refused: the link would lead out from a shallower name" {
    // The shape shakedown found in 0.2.1: a symbolic link inside where it
    // stands, a/b -> ../a, made over the file a/b, then hard-linked to b,
    // where the same link reads ../a from the top and leads out.
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
    // Deep enough that the link reaches the filesystem's root from the top.
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "a/b", .size = 4 }, .contents = "data" },
        .{ .entry = .{ .name = "a/b", .kind = .symlink, .link = "../a" } },
        .{ .entry = .{ .name = "b", .kind = .hardlink, .link = "a/b" } },
        .{ .entry = .{ .name = "p/q/r/s", .size = 4 }, .contents = "data" },
        .{ .entry = .{ .name = "p/q/r/s", .kind = .symlink, .link = "../../../etc" } },
        .{ .entry = .{ .name = "etc", .kind = .hardlink, .link = "p/q/r/s" } },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        for ([_]hold.Extract.Links{ .contained, .any_unsafe }) |links| {
            try tmp.dir.createDirPath(std.testing.io, "dest");
            const dest = try tmp.dir.openDir(std.testing.io, "dest", .{});
            defer dest.close(std.testing.io);
            var diagnostic: hold.Diagnostic = .{};
            try std.testing.expectError(error.UnsafeLink, extractTar(dest, archive, .{ .links = links, .place = place, .diagnostic = &diagnostic }));
            try std.testing.expectEqual(hold.Diagnostic.Reason.unsafe_link, diagnostic.reason);
            try std.testing.expectError(error.FileNotFound, dest.statFile(std.testing.io, "b", .{ .follow_symlinks = false }));
            try std.testing.expectError(error.FileNotFound, dest.statFile(std.testing.io, "etc", .{ .follow_symlinks = false }));
            try tmp.dir.deleteTree(std.testing.io, "dest");
        }
    }
}

test "a hard link to a written name another entry replaced is refused, whatever replaced it" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
    const shapes = [_][]const Item{
        // A directory over the written file.
        &.{
            .{ .entry = .{ .name = "a/b", .size = 4 }, .contents = "data" },
            .{ .entry = .{ .name = "a/b/", .kind = .directory } },
            .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "a/b" } },
        },
        // A symbolic link over the written file's directory.
        &.{
            .{ .entry = .{ .name = "d/f", .size = 4 }, .contents = "data" },
            .{ .entry = .{ .name = "d", .kind = .symlink, .link = "." } },
            .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "d/f" } },
        },
        // A symbolic link over the written file, linked from a deeper name.
        &.{
            .{ .entry = .{ .name = "f", .size = 4 }, .contents = "data" },
            .{ .entry = .{ .name = "f", .kind = .symlink, .link = "g" } },
            .{ .entry = .{ .name = "x/y/h", .kind = .hardlink, .link = "f" } },
        },
    };
    for (shapes) |items| {
        for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
            const archive = try tarOf(gpa, items);
            defer gpa.free(archive);
            try tmp.dir.createDirPath(std.testing.io, "dest");
            const dest = try tmp.dir.openDir(std.testing.io, "dest", .{});
            defer dest.close(std.testing.io);
            // Refused, by one rule or another: never a link to what is there.
            if (extractTar(dest, archive, .{ .place = place })) |_| return error.Extracted else |_| {}
            try std.testing.expectError(error.FileNotFound, dest.statFile(std.testing.io, "h", .{ .follow_symlinks = false }));
            try std.testing.expectError(error.FileNotFound, dest.statFile(std.testing.io, "x/y/h", .{ .follow_symlinks = false }));
            try tmp.dir.deleteTree(std.testing.io, "dest");
        }
    }
}

test "a hard link to a written name a later file or hard link replaced links what is there now" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "f", .size = 3 }, .contents = "one" },
        .{ .entry = .{ .name = "f", .size = 3 }, .contents = "two" },
        .{ .entry = .{ .name = "g", .size = 5 }, .contents = "three" },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "f" } },
        .{ .entry = .{ .name = "f", .kind = .hardlink, .link = "g" } },
        .{ .entry = .{ .name = "k", .kind = .hardlink, .link = "f" } },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        try tmp.dir.createDirPath(std.testing.io, "dest");
        const dest = try tmp.dir.openDir(std.testing.io, "dest", .{});
        defer dest.close(std.testing.io);
        const summary = try extractTar(dest, archive, .{ .place = place });
        try std.testing.expectEqual(@as(u64, 3), summary.links);
        var buf: [8]u8 = undefined;
        try std.testing.expectEqualStrings("two", try readFile(dest, "h", &buf));
        try std.testing.expectEqualStrings("three", try readFile(dest, "f", &buf));
        try std.testing.expectEqualStrings("three", try readFile(dest, "k", &buf));
        try tmp.dir.deleteTree(std.testing.io, "dest");
    }
}

test "a file or a directory over an earlier link of its name stands, and the link is not made" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // As `tar -r` leaves them: the newer entry of a name after the older.
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "a" }, .contents = "one" },
        .{ .entry = .{ .name = "b", .kind = .hardlink, .link = "a" } },
        .{ .entry = .{ .name = "x", .kind = .symlink, .link = "a" } },
        .{ .entry = .{ .name = "d", .kind = .symlink, .link = "a" } },
        .{ .entry = .{ .name = "b" }, .contents = "two" },
        .{ .entry = .{ .name = "x" }, .contents = "new" },
        .{ .entry = .{ .name = "d/", .kind = .directory } },
        .{ .entry = .{ .name = "d/f" }, .contents = "in" },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        try tmp.dir.createDirPath(io, "dest");
        const dest = try tmp.dir.openDir(io, "dest", .{});
        defer dest.close(io);
        const summary = try extractTar(dest, archive, .{ .place = place });
        try std.testing.expectEqual(@as(u64, 4), summary.files);
        try std.testing.expectEqual(@as(u64, 3), summary.links);
        var buf: [8]u8 = undefined;
        try std.testing.expectEqualStrings("one", try readFile(dest, "a", &buf));
        try std.testing.expectEqualStrings("two", try readFile(dest, "b", &buf));
        try std.testing.expectEqualStrings("new", try readFile(dest, "x", &buf));
        try std.testing.expectEqualStrings("in", try readFile(dest, "d/f", &buf));
        const st = try dest.statFile(io, "x", .{ .follow_symlinks = false });
        try std.testing.expectEqual(std.Io.File.Kind.file, st.kind);
        try tmp.dir.deleteTree(io, "dest");
    }
}

test "a hard link names the file its target held at its entry, whatever takes the name later" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "a" }, .contents = "v1" },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "a" } },
        // Through a hard link, and one whose own name a file takes later.
        .{ .entry = .{ .name = "i", .kind = .hardlink, .link = "h" } },
        .{ .entry = .{ .name = "a" }, .contents = "v2" },
        .{ .entry = .{ .name = "j", .kind = .hardlink, .link = "a" } },
        .{ .entry = .{ .name = "k", .kind = .hardlink, .link = "h" } },
        .{ .entry = .{ .name = "h" }, .contents = "v3" },
        // Made at the end, before the hard link that takes `a` again.
        .{ .entry = .{ .name = "l", .kind = .hardlink, .link = "a" } },
        .{ .entry = .{ .name = "a", .kind = .hardlink, .link = "h" } },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        try tmp.dir.createDirPath(io, "dest");
        const dest = try tmp.dir.openDir(io, "dest", .{});
        defer dest.close(io);
        const summary = try extractTar(dest, archive, .{ .place = place });
        try std.testing.expectEqual(@as(u64, 6), summary.links);
        var buf: [8]u8 = undefined;
        for ([_][2][]const u8{ .{ "i", "v1" }, .{ "k", "v1" }, .{ "j", "v2" }, .{ "l", "v2" }, .{ "h", "v3" }, .{ "a", "v3" } }) |want| {
            try std.testing.expectEqualStrings(want[1], try readFile(dest, want[0], &buf));
        }
        try tmp.dir.deleteTree(io, "dest");
    }
}

test "links of one name are made in the archive's order, a symbolic one over a hard one and the other way" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "f" }, .contents = "data" },
        .{ .entry = .{ .name = "s", .kind = .hardlink, .link = "f" } },
        .{ .entry = .{ .name = "s", .kind = .symlink, .link = "g" } },
        .{ .entry = .{ .name = "h", .kind = .symlink, .link = "g" } },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "f" } },
        // A link takes the file before a symbolic link takes its name.
        .{ .entry = .{ .name = "f", .kind = .symlink, .link = "h" } },
    });
    defer gpa.free(archive);
    _ = try extractTar(tmp.dir, archive, .{});
    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("g", buf[0..try tmp.dir.readLink(io, "s", &buf)]);
    const st = try tmp.dir.statFile(io, "h", .{ .follow_symlinks = false });
    try std.testing.expectEqual(std.Io.File.Kind.file, st.kind);
    try std.testing.expectEqualStrings("data", try readFile(tmp.dir, "h", &buf));
    try std.testing.expectEqualStrings("h", buf[0..try tmp.dir.readLink(io, "f", &buf)]);
}

test "a zip's symbolic link over a written file is made only where it stays inside: zip and 7z carry no hard links" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
    for ([_][]const u8{ "../a", "../../x" }) |target| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
        defer zw.deinit();
        try zw.add(.{ .entry = .{ .name = "a/b" } }, "data");
        try zw.add(.{ .entry = .{ .name = "a/b", .kind = .symlink, .link = target } }, "");
        try zw.finish("");
        var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
        defer archive.deinit();
        try tmp.dir.createDirPath(std.testing.io, "dest");
        const dest = try tmp.dir.openDir(std.testing.io, "dest", .{});
        defer dest.close(std.testing.io);
        const result = hold.extract(std.testing.io, gpa, dest, .{ .zip = &archive }, .{});
        if (std.mem.eql(u8, target, "../a")) {
            _ = try result;
            var buf: [8]u8 = undefined;
            const len = try dest.readLink(std.testing.io, "a/b", &buf);
            // Windows keeps the target with its own separator: `..\a`.
            if (@import("builtin").target.os.tag == .windows) std.mem.replaceScalar(u8, buf[0..len], '\\', '/');
            try std.testing.expectEqualStrings("../a", buf[0..len]);
        } else try std.testing.expectError(error.UnsafeLink, result);
        try tmp.dir.deleteTree(std.testing.io, "dest");
    }
}

test "devices and FIFOs are refused unless skipped" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = "null", .kind = .character_device, .device = .{ .major = 1, .minor = 3 } } }});
    defer gpa.free(archive);
    try std.testing.expectError(error.Special, extractTar(tmp.dir, archive, .{}));
    const s = try extractTar(tmp.dir, archive, .{ .specials = .skip });
    try std.testing.expectEqual(@as(u64, 1), s.skipped);
}

test "the total bound stops an extraction at its limit" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = "big" }, .contents = "0123456789" }});
    defer gpa.free(archive);
    try std.testing.expectError(error.LimitExceeded, extractTar(tmp.dir, archive, .{ .total = .fromRaw(5) }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "big", .{}));
}

test "the names and link targets an extraction keeps are held to the bound on a directory" {
    const gpa = std.testing.allocator;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "d/", .kind = .directory } },
        .{ .entry = .{ .name = "d/f" }, .contents = "data" },
        .{ .entry = .{ .name = "l", .kind = .symlink, .link = "d/f" } },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "d/f" } },
    });
    defer gpa.free(archive);
    // `d`, `d/f`, the symbolic link's name and target, and the hard link's
    // name: its target is a name kept already.
    const kept = 1 + 3 + 4 + 1;
    for ([_]u64{ kept, kept - 1 }) |bound| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
        var in: std.Io.Reader = .fixed(archive);
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .limits = .{ .directory = .fromRaw(bound) } });
        defer tr.deinit();
        var diagnostic: hold.Diagnostic = .{};
        const result = hold.extract(std.testing.io, gpa, tmp.dir, .{ .tar = &tr }, .{ .level = .data, .diagnostic = &diagnostic });
        if (bound == kept) {
            try std.testing.expectEqual(@as(u64, 2), (try result).links);
            continue;
        }
        try std.testing.expectError(error.LimitExceeded, result);
        try std.testing.expectEqual(@as(u64, 3), diagnostic.entry);
        try std.testing.expectEqual(hold.Diagnostic.Reason.directory_limit, diagnostic.reason);
    }
}

test "a zip extracts through its central directory" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "dir/a.txt", .mtime = hold.Entry.seconds(1_600_000_000) } }, "zipped hello");
    try zw.add(.{ .entry = .{ .name = "link", .kind = .symlink, .link = "dir/a.txt" } }, "");
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    const s = try hold.extract(std.testing.io, gpa, tmp.dir, .{ .zip = &archive }, .{});
    try std.testing.expectEqual(@as(u64, 1), s.files);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("zipped hello", try readFile(tmp.dir, "link", &buf));
}

test "durable extraction spans batches: every file, link and directory lands" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var items: std.ArrayList(Item) = .empty;
    defer items.deinit(gpa);
    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    // More files than three batches hold, in nested directories made on
    // the way, with links to some of them.
    const count = hold.Extract.batch_len * 3 + 5;
    for (0..count) |i| {
        const n = try gpa.print("d{d}/e{d}/f{d}", .{ i % 4, i % 3, i });
        try names.append(gpa, n);
        try items.append(gpa, .{ .entry = .{ .name = n }, .contents = n });
    }
    try items.append(gpa, .{ .entry = .{ .name = "d0/", .kind = .directory, .mode = 0o750 } });
    try items.append(gpa, .{ .entry = .{ .name = "d0/e0/soft", .kind = .symlink, .link = "f0" } });
    try items.append(gpa, .{ .entry = .{ .name = "hard", .kind = .hardlink, .link = "d1/e1/f1" } });
    const archive = try tarOf(gpa, items.items);
    defer gpa.free(archive);
    const s = try extractTar(tmp.dir, archive, .{ .level = .data });
    try std.testing.expectEqual(@as(u64, count), s.files);
    try std.testing.expectEqual(@as(u64, 2), s.links);
    var buf: [64]u8 = undefined;
    for (names.items) |n| try std.testing.expectEqualStrings(n, try readFile(tmp.dir, n, &buf));
    try std.testing.expectEqualStrings("d0/e0/f0", try readFile(tmp.dir, "d0/e0/soft", &buf));
    try std.testing.expectEqualStrings("d1/e1/f1", try readFile(tmp.dir, "hard", &buf));
}

test "a durable extraction with the archive's modes sets those its owner cannot read or enter" {
    if (@import("builtin").target.os.tag == .windows) return error.SkipZigTest;
    // The superuser opens a directory whatever its mode.
    if (std.posix.system.geteuid() == 0) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dirs = [_]struct { name: []const u8, mode: u32 }{
        .{ .name = "a", .mode = 0o600 },
        .{ .name = "a/b", .mode = 0o700 },
        .{ .name = "d", .mode = 0o311 },
    };
    // Entered and read again, so that the tests' directory is removed.
    defer for (dirs) |d| tmp.dir.setFilePermissions(io, d.name, .fromMode(0o755), .{}) catch {}; // what is left is a test's scratch
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = dirs[0].name, .kind = .directory, .mode = dirs[0].mode } },
        .{ .entry = .{ .name = dirs[1].name, .kind = .directory, .mode = dirs[1].mode } },
        .{ .entry = .{ .name = dirs[2].name, .kind = .directory, .mode = dirs[2].mode } },
        .{ .entry = .{ .name = "d/f" }, .contents = "data" },
        // Its directory is in the batch before the modes are set.
        .{ .entry = .{ .name = "a/b/h", .kind = .hardlink, .link = "d/f" } },
    });
    defer gpa.free(archive);
    const summary = try extractTar(tmp.dir, archive, .{ .mode = .exact_unsafe, .level = .data });
    try std.testing.expectEqual(@as(u64, 3), summary.directories);
    for ([_]usize{ 0, 2 }) |i| {
        const st = try tmp.dir.statFile(io, dirs[i].name, .{});
        try std.testing.expectEqual(dirs[i].mode, @as(u32, @intCast(st.permissions.toMode() & 0o7777)));
    }
}

test "a failed extraction publishes nothing of its open batch" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "first" }, .contents = "kept back" },
        .{ .entry = .{ .name = "../out" }, .contents = "refused" },
    });
    defer gpa.free(archive);
    try std.testing.expectError(error.UnsafeName, extractTar(tmp.dir, archive, .{ .level = .data }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "first", .{}));
    // No temp is left behind either.
    var it = tmp.dir.iterate();
    try std.testing.expectEqual(@as(?std.Io.Dir.Entry, null), try it.next(std.testing.io));
}

test "a 7z extracts, its solid folder read once in order" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const testdata = @import("testdata");
    const bytes = for (testdata.sevenz) |c| {
        if (std.mem.eql(u8, c.name, "sevenz/7zz-deflate.7z")) break c.archive;
    } else unreachable; // unreachable: the index has it
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{});
    defer archive.deinit();
    const s = try hold.extract(std.testing.io, gpa, tmp.dir, .{ .sevenz = &archive }, .{ .level = .data });
    try std.testing.expectEqual(@as(u64, 4), s.files);
    try std.testing.expectEqual(@as(u64, 1), s.links);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("hello\n", try readFile(tmp.dir, "dir/a.txt", &buf));
    try std.testing.expectEqualStrings("hello\n", try readFile(tmp.dir, "link", &buf));
}

test "a cancel inside a 7z packed stream's own reader ends the extraction as Canceled, its file discarded" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const testdata = @import("testdata");
    const bytes = for (testdata.sevenz) |c| {
        if (std.mem.eql(u8, c.name, "sevenz/7zz-deflate.7z")) break c.archive;
    } else unreachable; // unreachable: the index has it
    var src = std.testing.tmpDir(.{});
    defer src.cleanup();
    try src.dir.writeFile(io, .{ .sub_path = "a.7z", .data = bytes });
    const file = try src.dir.openFile(io, "a.7z", .{});
    defer file.close(io);
    // The archive's reads go through `fio`; the extraction's own through
    // `io`, so the cancel lands only on a read of the packed stream.
    const fio = try shakedown.FaultIo.init(gpa, io, .{});
    defer fio.deinit();
    var file_buffer: [4096]u8 = undefined;
    var fr = file.reader(fio.io(), &file_buffer);
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .file = &fr }, .{});
    defer archive.deinit();
    // The header is read; the next positional read is a packed stream's,
    // through a reader of its own, not `fr`.
    try fio.setPlan(&.{.{ .at = .{ .nth = .{ .call = .fileReadPositional, .n = 1 } }, .fault = .cancel }});
    try std.testing.expectError(error.Canceled, hold.extract(io, gpa, tmp.dir, .{ .sevenz = &archive }, .{ .level = .data }));
    try std.testing.expectEqual(@as(usize, 1), fio.fired().len);
    try std.testing.expectEqual(@as(?std.Io.File.Reader.Error, null), fr.err);
    // Nothing published and no temp left behind: the directory made for
    // the first file is all there is.
    var it = tmp.dir.iterate();
    while (try it.next(io)) |e| {
        try std.testing.expectEqualStrings("dir", e.name);
        try std.testing.expectEqual(std.Io.File.Kind.directory, e.kind);
        var d = try tmp.dir.openDir(io, "dir", .{ .iterate = true });
        defer d.close(io);
        var inside = d.iterate();
        try std.testing.expectEqual(@as(?std.Io.Dir.Entry, null), try inside.next(io));
    }
}

test "more directories than stay open: each still extracts, links across them too" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var items: std.ArrayList(Item) = .empty;
    defer items.deinit(gpa);
    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    // Files round-robin over 100 directories two deep, then hard links
    // from the last directories to the first.
    for (0..300) |i| {
        const n = try gpa.print("a{d}/b/f{d}", .{ i % 100, i });
        try names.append(gpa, n);
        try items.append(gpa, .{ .entry = .{ .name = n }, .contents = n });
    }
    for (0..20) |i| {
        const n = try gpa.print("a{d}/b/h{d}", .{ 99 - i, i });
        try names.append(gpa, n);
        try items.append(gpa, .{ .entry = .{ .name = n, .kind = .hardlink, .link = names.items[i] } });
    }
    const archive = try tarOf(gpa, items.items);
    defer gpa.free(archive);
    const s = try extractTar(tmp.dir, archive, .{ .level = .data });
    try std.testing.expectEqual(@as(u64, 300), s.files);
    try std.testing.expectEqual(@as(u64, 20), s.links);
    var buf: [64]u8 = undefined;
    for (names.items[0..300]) |n| try std.testing.expectEqualStrings(n, try readFile(tmp.dir, n, &buf));
    try std.testing.expectEqualStrings(names.items[0], try readFile(tmp.dir, names.items[300], &buf));
}

test "in place, the fast mode: each file under its own name, a later entry of a name and a link there replaced, never followed" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "dest");
    try tmp.dir.createDirPath(io, "outside");
    const dest = try tmp.dir.openDir(io, "dest", .{});
    defer dest.close(io);
    const links = try linksAllowed(dest);
    // The destination holds a link out at a file's name.
    if (links) try dest.symLink(io, "../outside/f", "f", .{});
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "d/a" }, .contents = "first" },
        .{ .entry = .{ .name = "f" }, .contents = "mine" },
        .{ .entry = .{ .name = "d/a" }, .contents = "second" },
    });
    defer gpa.free(archive);
    const summary = try extractTar(dest, archive, .{ .place = .in_place });
    try std.testing.expectEqual(@as(u64, 3), summary.files);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("second", try readFile(dest, "d/a", &buf));
    try std.testing.expectEqualStrings("mine", try readFile(dest, "f", &buf));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "outside/f", .{}));
    // No temp beside the names.
    var d = try dest.openDir(io, "d", .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    try std.testing.expectEqualStrings("a", (try it.next(io)).?.name);
    try std.testing.expectEqual(@as(?std.Io.Dir.Entry, null), try it.next(io));
}

test "in place, a failed extraction removes the files of its open batch" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "first" }, .contents = "written in place" },
        .{ .entry = .{ .name = "../out" }, .contents = "refused" },
    });
    defer gpa.free(archive);
    try std.testing.expectError(error.UnsafeName, extractTar(tmp.dir, archive, .{ .place = .in_place }));
    var it = tmp.dir.iterate();
    try std.testing.expectEqual(@as(?std.Io.Dir.Entry, null), try it.next(std.testing.io));
}

test "a failed extraction's diagnostic names the entry, counted from zero, and why" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Reason = hold.Diagnostic.Reason;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var diagnostic: hold.Diagnostic = .{};
    {
        const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = "../x" } }});
        defer gpa.free(archive);
        try std.testing.expectError(error.UnsafeName, extractTar(tmp.dir, archive, .{ .diagnostic = &diagnostic }));
        try std.testing.expectEqual(@as(u64, 0), diagnostic.entry);
        try std.testing.expectEqual(Reason.unsafe_name, diagnostic.reason);
    }
    {
        // A file where the entry's directory goes.
        try tmp.dir.writeFile(io, .{ .sub_path = "taken", .data = "" });
        const archive = try tarOf(gpa, &.{ .{ .entry = .{ .name = "a" } }, .{ .entry = .{ .name = "taken/b" } }, .{ .entry = .{ .name = "c" } } });
        defer gpa.free(archive);
        try std.testing.expectError(error.ThroughLink, extractTar(tmp.dir, archive, .{ .diagnostic = &diagnostic }));
        try std.testing.expectEqual(@as(u64, 1), diagnostic.entry);
        try std.testing.expectEqual(Reason.through_link, diagnostic.reason);
    }
    {
        // A link's parent is found after the last entry, and is the link's
        // still.
        const archive = try tarOf(gpa, &.{ .{ .entry = .{ .name = "a" } }, .{ .entry = .{ .name = "taken/l", .kind = .symlink, .link = "a" } }, .{ .entry = .{ .name = "c" } } });
        defer gpa.free(archive);
        try std.testing.expectError(error.ThroughLink, extractTar(tmp.dir, archive, .{ .diagnostic = &diagnostic }));
        try std.testing.expectEqual(@as(u64, 1), diagnostic.entry);
        try std.testing.expectEqual(Reason.through_link, diagnostic.reason);
    }
    // A zip entry's changed contents, through the directory.
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "z" }, .method = .stored }, "first");
    try zw.add(.{ .entry = .{ .name = "y" }, .method = .stored }, "contents");
    try zw.finish("");
    const bytes = out.written();
    bytes[std.mem.find(u8, bytes, "contents").?] ^= 1;
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = bytes }, .{});
    defer archive.deinit();
    try std.testing.expectError(error.Corrupt, hold.extract(io, gpa, tmp.dir, .{ .zip = &archive }, .{ .diagnostic = &diagnostic }));
    try std.testing.expectEqual(@as(u64, 1), diagnostic.entry);
    try std.testing.expectEqual(Reason.crc_mismatch, diagnostic.reason);
}

test "a zip link whose target is longer than any path is refused without its contents held" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const zeros = try gpa.alloc(u8, 4 << 20);
    defer gpa.free(zeros);
    @memset(zeros, 0);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    // A symbolic link by its attributes, its contents a file's.
    try zw.add(.{ .entry = .{ .name = "l" }, .method = .deflate, .external = 0o120777 << 16 }, zeros);
    try zw.finish("");
    for ([_]hold.Extract.Links{ .contained, .refuse, .any_unsafe }) |links| {
        var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
        defer archive.deinit();
        var counting: shakedown.alloc.Counting = .init(gpa);
        var diagnostic: hold.Diagnostic = .{};
        try std.testing.expectError(error.UnsafeLink, hold.extract(std.testing.io, counting.allocator(), tmp.dir, .{ .zip = &archive }, .{ .links = links, .diagnostic = &diagnostic }));
        try std.testing.expectEqual(hold.Diagnostic.Reason.unsafe_link, diagnostic.reason);
        try std.testing.expect(counting.peak_bytes < 2 << 20);
    }
}

/// `n` directories of the name `c`, each in the one before: `c/c/`.
inline fn nested(comptime c: u8, comptime n: usize) *const [2 * n]u8 {
    comptime {
        var path: [2 * n]u8 = @splat('/');
        for (0..n) |i| path[2 * i] = c;
        const done = path;
        return &done;
    }
}

test "a hard link between two deep directories links the file it names" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Each directory's ancestors are more than half of those kept open.
    const a = nested('a', 33);
    const b = nested('b', 33);
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = a ++ "x" }, .contents = "right" },
        .{ .entry = .{ .name = b ++ "x" }, .contents = "wrong" },
        .{ .entry = .{ .name = b ++ "y", .kind = .hardlink, .link = a ++ "x" } },
    });
    defer gpa.free(archive);
    const summary = try extractTar(tmp.dir, archive, .{});
    try std.testing.expectEqual(@as(u64, 1), summary.links);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("right", try readFile(tmp.dir, b ++ "y", &buf));
}

test "a hard link to its own name, or to one that is the file already, leaves the file" {
    const gpa = std.testing.allocator;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "d/f" }, .contents = "data" },
        .{ .entry = .{ .name = "d/f", .kind = .hardlink, .link = "d/f" } },
        .{ .entry = .{ .name = "./d//f", .kind = .hardlink, .link = "d/f" } },
        .{ .entry = .{ .name = "g", .kind = .hardlink, .link = "d/f" } },
        .{ .entry = .{ .name = "g", .kind = .hardlink, .link = "d/f" } },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const summary = try extractTar(tmp.dir, archive, .{ .place = place });
        try std.testing.expectEqual(@as(u64, 4), summary.links);
        var buf: [16]u8 = undefined;
        try std.testing.expectEqualStrings("data", try readFile(tmp.dir, "d/f", &buf));
        try std.testing.expectEqualStrings("data", try readFile(tmp.dir, "g", &buf));
    }
}

test "a tar link whose target is refused is refused at its entry, and one longer than any path always is" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // One global record gives every link the target.
    const target = try gpa.alloc(u8, 512 * 1024);
    defer gpa.free(target);
    @memset(target, 'x');
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.global(.{ .entry = .{ .name = "g" }, .records = &.{.{ .key = "linkpath", .value = target }} });
    try tw.add(.{ .entry = .{ .name = "a" } }, "data");
    for (0..64) |_| try tw.add(.{ .entry = .{ .name = "l", .kind = .symlink, .link = "a" } }, "");
    try tw.finish();
    for ([_]hold.Extract.Links{ .contained, .any_unsafe }) |links| {
        var in: std.Io.Reader = .fixed(out.written());
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
        defer tr.deinit();
        var counting: shakedown.alloc.Counting = .init(gpa);
        var diagnostic: hold.Diagnostic = .{};
        try std.testing.expectError(error.UnsafeLink, hold.extract(std.testing.io, counting.allocator(), tmp.dir, .{ .tar = &tr }, .{ .links = links, .diagnostic = &diagnostic }));
        try std.testing.expectEqual(@as(u64, 1), diagnostic.entry);
        try std.testing.expectEqual(hold.Diagnostic.Reason.unsafe_link, diagnostic.reason);
        try std.testing.expect(counting.peak_bytes < 2 << 20);
    }

    // Refused before the entries after it are read, this one a device.
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "l", .kind = .symlink, .link = "../x" } },
        .{ .entry = .{ .name = "null", .kind = .character_device } },
    });
    defer gpa.free(archive);
    try std.testing.expectError(error.UnsafeLink, extractTar(tmp.dir, archive, .{}));
}

test "a time past what Windows holds is given a file and a directory as the nearest it does" {
    if (@import("builtin").target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]i64{ -std.math.maxInt(i64), std.math.maxInt(i64) }) |s| {
        const t = hold.Entry.seconds(s);
        const archive = try tarOf(gpa, &.{
            .{ .entry = .{ .name = "d/", .kind = .directory, .mtime = t } },
            .{ .entry = .{ .name = "d/f", .mtime = t, .atime = t }, .contents = "data" },
        });
        defer gpa.free(archive);
        const summary = try extractTar(tmp.dir, archive, .{});
        try std.testing.expectEqual(@as(u64, 1), summary.files);
    }
}

test "a directory named twice keeps its last entry's time and mode, whatever the order" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const first = hold.Entry.seconds(1_000_000_000);
    const last = hold.Entry.seconds(1_600_000_000);
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "d/e/", .kind = .directory, .mode = 0o700, .mtime = first } },
        .{ .entry = .{ .name = "d/", .kind = .directory, .mode = 0o700, .mtime = first } },
        .{ .entry = .{ .name = "d/e/f" }, .contents = "data" },
        .{ .entry = .{ .name = "d/", .kind = .directory, .mode = 0o755, .mtime = last } },
        .{ .entry = .{ .name = "d/e", .kind = .directory, .mode = 0o755, .mtime = last } },
    });
    defer gpa.free(archive);
    _ = try extractTar(tmp.dir, archive, .{});
    for ([_][]const u8{ "d", "d/e" }) |path| {
        const st = try tmp.dir.statFile(std.testing.io, path, .{});
        try std.testing.expectEqual(last.nanoseconds, st.mtime.nanoseconds);
        if (@import("builtin").target.os.tag != .windows)
            try std.testing.expectEqual(@as(u32, 0o755), @as(u32, @intCast(st.permissions.toMode() & 0o7777)));
    }
}

/// Drops leading components, and passes over a name.
const Choice = struct {
    strip: usize = 0,
    without: []const u8 = "",
    /// Given instead of every name.
    as: ?[]const u8 = null,

    pub fn choose(c: Choice, entry: hold.Entry, buffer: *[hold.name.max_len]u8) ?[]const u8 {
        if (std.mem.eql(u8, entry.name, c.without)) return null;
        const name = c.as orelse return hold.name.strip(entry.name, c.strip);
        @memcpy(buffer[0..name.len], name);
        return buffer[0..name.len];
    }
};

fn chooseTar(gpa: std.mem.Allocator, dir: std.Io.Dir, archive: []const u8, options: hold.Extract.Options, choice: Choice) hold.Extract.Error!hold.Extract.Summary {
    var in: std.Io.Reader = .fixed(archive);
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    return hold.extractChosen(std.testing.io, gpa, dir, .{ .tar = &tr }, options, choice);
}

test "chosen entries extract under the names given, and hard links follow their files there" {
    const gpa = std.testing.allocator;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "p-1/", .kind = .directory } },
        .{ .entry = .{ .name = "p-1/early", .kind = .hardlink, .link = "p-1/src/a" } },
        .{ .entry = .{ .name = "p-1/src/a" }, .contents = "one" },
        .{ .entry = .{ .name = "p-1/src/b" }, .contents = "two" },
        .{ .entry = .{ .name = "p-1/late", .kind = .hardlink, .link = "./p-1/src/a" } },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const summary = try chooseTar(gpa, tmp.dir, archive, .{ .place = place }, .{ .strip = 1, .without = "p-1/src/b" });
        try std.testing.expectEqual(@as(u64, 1), summary.files);
        try std.testing.expectEqual(@as(u64, 2), summary.links);
        // The leading directory, of which nothing is left, and the one passed over.
        try std.testing.expectEqual(@as(u64, 2), summary.skipped);
        var buf: [8]u8 = undefined;
        for ([_][]const u8{ "src/a", "early", "late" }) |path| try std.testing.expectEqualStrings("one", try readFile(tmp.dir, path, &buf));
        for ([_][]const u8{ "src/b", "p-1" }) |path| try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, path, .{}));
    }
}

test "a name a caller gives is checked as the archive's own, and a link from the place it is given" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{.{ .entry = .{ .name = "f" }, .contents = "x" }});
    defer gpa.free(archive);
    for ([_][]const u8{ "../f", "/tmp/f", "a/../../f", "C:f", "a\\f", "" }) |bad| {
        try std.testing.expectError(error.UnsafeName, chooseTar(gpa, tmp.dir, archive, .{}, .{ .as = bad }));
    }
    // Inside where the archive puts it, out from one directory higher.
    const linked = try tarOf(gpa, &.{.{ .entry = .{ .name = "a/b/l", .kind = .symlink, .link = "../../x" } }});
    defer gpa.free(linked);
    try std.testing.expectError(error.UnsafeLink, chooseTar(gpa, tmp.dir, linked, .{}, .{ .strip = 1 }));
}

test "an entry passed over is not judged, and no hard link finds its file" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const unsafe = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "../evil" }, .contents = "x" },
        .{ .entry = .{ .name = "f" }, .contents = "y" },
    });
    defer gpa.free(unsafe);
    const summary = try chooseTar(gpa, tmp.dir, unsafe, .{}, .{ .without = "../evil" });
    try std.testing.expectEqual(@as(u64, 1), summary.files);
    try std.testing.expectEqual(@as(u64, 1), summary.skipped);
    // The name was in the destination already: no link to what it holds.
    const linked = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "f" }, .contents = "z" },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "f" } },
    });
    defer gpa.free(linked);
    try std.testing.expectError(error.UnsafeLink, chooseTar(gpa, tmp.dir, linked, .{}, .{ .without = "f" }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "h", .{}));
}

test "names of the destination are kept or refused where asked, the archive's own still replaced" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "d/", .kind = .directory, .mode = 0o755, .mtime = hold.Entry.seconds(1_000_000_000) } },
        .{ .entry = .{ .name = "d/there" }, .contents = "new" },
        .{ .entry = .{ .name = "d/fresh" }, .contents = "one" },
        .{ .entry = .{ .name = "d/fresh" }, .contents = "two" },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "d/there" } },
        .{ .entry = .{ .name = "d/there" }, .contents = "newer" },
        .{ .entry = .{ .name = "e/f/g" }, .contents = "deep" },
        .{ .entry = .{ .name = "e/", .kind = .directory, .mtime = hold.Entry.seconds(1_000_000_000) } },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Place{ .rename, .in_place }) |place| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.createDirPath(io, "d");
        try tmp.dir.writeFile(io, .{ .sub_path = "d/there", .data = "old" });
        try std.testing.expectError(error.PathAlreadyExists, extractTar(tmp.dir, archive, .{ .existing = .refuse, .place = place }));
        var buf: [8]u8 = undefined;
        try std.testing.expectEqualStrings("old", try readFile(tmp.dir, "d/there", &buf));

        const summary = try extractTar(tmp.dir, archive, .{ .existing = .keep, .place = place });
        try std.testing.expectEqual(@as(u64, 2), summary.kept);
        try std.testing.expectEqual(@as(u64, 3), summary.files);
        try std.testing.expectEqualStrings("old", try readFile(tmp.dir, "d/there", &buf));
        try std.testing.expectEqualStrings("old", try readFile(tmp.dir, "h", &buf));
        try std.testing.expectEqualStrings("two", try readFile(tmp.dir, "d/fresh", &buf));
        // A directory that was there keeps its time; one made here has the archive's.
        const there = try tmp.dir.statFile(io, "d", .{});
        try std.testing.expect(there.mtime.nanoseconds != hold.Entry.seconds(1_000_000_000).nanoseconds);
        const made = try tmp.dir.statFile(io, "e", .{});
        try std.testing.expectEqual(hold.Entry.seconds(1_000_000_000).nanoseconds, made.mtime.nanoseconds);

        _ = try extractTar(tmp.dir, archive, .{ .place = place });
        try std.testing.expectEqualStrings("newer", try readFile(tmp.dir, "d/there", &buf));
    }
}

test "a link does not take a name that is kept" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "f" }, .contents = "new" },
        .{ .entry = .{ .name = "s", .kind = .symlink, .link = "f" } },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "f" } },
    });
    defer gpa.free(archive);
    for ([_][]const u8{ "s", "h" }) |path| try tmp.dir.writeFile(io, .{ .sub_path = path, .data = "old" });
    const summary = try extractTar(tmp.dir, archive, .{ .existing = .keep });
    try std.testing.expectEqual(@as(u64, 2), summary.kept);
    try std.testing.expectEqual(@as(u64, 0), summary.links);
    var buf: [8]u8 = undefined;
    for ([_][]const u8{ "s", "h" }) |path| {
        try std.testing.expectEqual(std.Io.File.Kind.file, (try tmp.dir.statFile(io, path, .{ .follow_symlinks = false })).kind);
        try std.testing.expectEqualStrings("old", try readFile(tmp.dir, path, &buf));
    }
}

/// Every entry, and files of the destination's own that come as the last is
/// asked about: after the links were read, before they are made.
const Intruder = struct {
    dir: std.Io.Dir,

    pub fn choose(c: Intruder, entry: hold.Entry, _: *[hold.name.max_len]u8) ?[]const u8 {
        if (std.mem.eql(u8, entry.name, "last")) for ([_][]const u8{ "s", "h" }) |path| {
            c.dir.writeFile(std.testing.io, .{ .sub_path = path, .data = "theirs" }) catch @panic("the test's directory is writable");
        };
        return entry.name;
    }
};

test "a cancel that reaches an extraction ends it, wherever it comes, and leaves no name of the extraction's own" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "s", .kind = .symlink, .link = "last" } },
        .{ .entry = .{ .name = "last" }, .contents = "x" },
    });
    defer gpa.free(archive);
    var n: u32 = 1;
    while (true) : (n += 1) {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
        const fio = try shakedown.FaultIo.init(gpa, io, .{
            .trace = .all,
            .plan = &.{.{ .at = .{ .nth = .{ .call = .checkCancel, .n = n } }, .fault = .cancel }},
        });
        defer fio.deinit();
        var in: std.Io.Reader = .fixed(archive);
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
        defer tr.deinit();
        const result = hold.extractChosen(fio.io(), gpa, tmp.dir, .{ .tar = &tr }, .{ .existing = .keep }, Intruder{ .dir = tmp.dir });
        // One that comes while cancels wait reaches no call.
        const reached = for (fio.trace().records()) |r| {
            if (r.event.outcome == .err and r.event.outcome.err == error.Canceled) break true;
        } else false;
        if (reached) try std.testing.expectError(error.Canceled, result) else _ = try result;
        var it = tmp.dir.iterate();
        while (try it.next(io)) |entry| try std.testing.expect(!std.mem.startsWith(u8, entry.name, ".hold-"));
        if (fio.fired().len == 0) break;
    }
    try std.testing.expect(n > 1);
}

test "a file that comes under a link's name before the link is made is kept or refused, and replaced only where asked" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "f" }, .contents = "new" },
        .{ .entry = .{ .name = "s", .kind = .symlink, .link = "f" } },
        .{ .entry = .{ .name = "h", .kind = .hardlink, .link = "f" } },
        .{ .entry = .{ .name = "last" }, .contents = "x" },
    });
    defer gpa.free(archive);
    for ([_]hold.Extract.Existing{ .keep, .refuse, .replace }) |existing| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        if (!try linksAllowed(tmp.dir)) return error.SkipZigTest;
        var in: std.Io.Reader = .fixed(archive);
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
        defer tr.deinit();
        const summary = hold.extractChosen(io, gpa, tmp.dir, .{ .tar = &tr }, .{ .existing = existing }, Intruder{ .dir = tmp.dir });
        switch (existing) {
            .keep => {
                try std.testing.expectEqual(@as(u64, 2), (try summary).kept);
                try std.testing.expectEqual(@as(u64, 0), (try summary).links);
            },
            .refuse => try std.testing.expectError(error.PathAlreadyExists, summary),
            .replace => try std.testing.expectEqual(@as(u64, 2), (try summary).links),
        }
        var buf: [8]u8 = undefined;
        for ([_][]const u8{ "s", "h" }) |path|
            try std.testing.expectEqualStrings(if (existing == .replace) "new" else "theirs", try readFile(tmp.dir, path, &buf));
        // No name but theirs and the archive's: a link not made is taken away.
        var it = tmp.dir.iterate();
        while (try it.next(io)) |entry| {
            for ([_][]const u8{ "f", "s", "h", "last" }) |name| {
                if (std.mem.eql(u8, entry.name, name)) break;
            } else return error.UnexpectedName;
        }
    }
}

test "memory running out anywhere in a chosen extraction is told, and nothing leaks" {
    const gpa = std.testing.allocator;
    const archive = try tarOf(gpa, &.{
        .{ .entry = .{ .name = "p/a" }, .contents = "one" },
        .{ .entry = .{ .name = "p/h", .kind = .hardlink, .link = "p/a" } },
        .{ .entry = .{ .name = "p/late", .kind = .hardlink, .link = "p/z" } },
        .{ .entry = .{ .name = "p/z" }, .contents = "two" },
    });
    defer gpa.free(archive);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator, dir: std.Io.Dir, bytes: []const u8) !void {
            try dir.createDirPath(std.testing.io, "dest");
            const dest = try dir.openDir(std.testing.io, "dest", .{});
            defer dest.close(std.testing.io);
            defer dir.deleteTree(std.testing.io, "dest") catch {}; // what is left is a test's scratch
            _ = try chooseTar(failing, dest, bytes, .{ .existing = .keep }, .{ .strip = 1 });
        }
    }.run, .{ tmp.dir, archive });
}
