//! Directories packed: what an extraction then makes of them, the same
//! bytes for the same tree, and what is refused or passed over.
const std = @import("std");
const builtin = @import("builtin");
const airlock = @import("airlock");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;

const Format = enum { tar, zip, zip_parallel, sevenz, cpio };

fn packTree(a: std.mem.Allocator, dir: std.Io.Dir, format: Format, options: hold.Pack.Options, chooser: anytype, summary: *hold.Pack.Summary) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    switch (format) {
        .tar => {
            var w: hold.tar.Writer = .init(&out.writer, &.{}, .{});
            summary.* = try hold.packChosen(io, a, dir, .{ .tar = &w }, options, chooser);
            try w.finish();
        },
        .zip => {
            var w: hold.zip.Writer = .init(a, &out.writer, .{});
            defer w.deinit();
            summary.* = try hold.packChosen(io, a, dir, .{ .zip = &w }, options, chooser);
            try w.finish("");
        },
        .zip_parallel => {
            var w: hold.zip.Writer = .init(a, &out.writer, .{});
            defer w.deinit();
            // Without tasks where the allocator is one that fails on purpose,
            // and not for several.
            var alone: std.Io.Threaded = .init_single_threaded;
            var q: hold.zip.Parallel = .init(&w, if (a.vtable == gpa.vtable) io else alone.io(), .{ .memory = .literal("1MiB") });
            defer q.deinit();
            summary.* = try hold.packChosen(io, a, dir, .{ .zip_parallel = &q }, options, chooser);
            try w.finish("");
        },
        .sevenz => {
            var w: hold.sevenz.Writer = .init(a, .{ .memory = &out }, .{ .method = .deflate });
            defer w.deinit();
            summary.* = try hold.packChosen(io, a, dir, .{ .sevenz = &w }, options, chooser);
            try w.finish();
        },
        .cpio => {
            var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{});
            summary.* = try hold.packChosen(io, a, dir, .{ .cpio = &w }, options, chooser);
            try w.finish();
        },
    }
    return out.toOwnedSlice();
}

const All = struct {
    pub fn choose(_: All, entry: hold.Entry, _: *[hold.name.max_len]u8) ?[]const u8 {
        return entry.name;
    }
};

/// The names an archive holds, one a line, a directory's ending in a `/`: a
/// cpio's has none.
fn list(bytes: []const u8) ![]u8 {
    var any: hold.Any = undefined;
    try any.open(io, gpa, .{ .memory = bytes }, .{});
    defer any.deinit();
    var walk: hold.Walk = .init(.{ .any = &any }, .{});
    defer walk.deinit();
    var names: std.Io.Writer.Allocating = .init(gpa);
    errdefer names.deinit();
    while (try walk.next()) |item| {
        const directory = item.entry.kind == .directory;
        try names.writer.print("{s}{s}\n", .{ std.mem.trimEnd(u8, item.entry.name, "/"), if (directory) "/" else "" });
    }
    return names.toOwnedSlice();
}

fn expectNames(want: []const u8, bytes: []const u8) !void {
    const got = try list(bytes);
    defer gpa.free(got);
    try std.testing.expectEqualStrings(want, got);
}

/// Written out of order, so that the order is the packing's.
fn tree(dir: std.Io.Dir) !void {
    try dir.createDirPath(io, "z/empty");
    try dir.createDirPath(io, "a");
    try dir.writeFile(io, .{ .sub_path = "z/two", .data = "two" });
    try dir.writeFile(io, .{ .sub_path = "b", .data = &@as([200_000]u8, @splat('b')) });
    try dir.writeFile(io, .{ .sub_path = "a/one", .data = "one" });
    try dir.writeFile(io, .{ .sub_path = "a/none", .data = "" });
}

test "a tree packs in the order of its names, and extracts to itself" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tree(tmp.dir);
    for (std.enums.values(Format)) |format| {
        var summary: hold.Pack.Summary = undefined;
        const bytes = try packTree(gpa, tmp.dir, format, .{}, All{}, &summary);
        defer gpa.free(bytes);
        try expectNames("a/\na/none\na/one\nb\nz/\nz/empty/\nz/two\n", bytes);
        try std.testing.expectEqual(@as(u64, 4), summary.files);
        try std.testing.expectEqual(@as(u64, 3), summary.directories);
        try std.testing.expectEqual(@as(u64, 200_006), summary.bytes);

        var to = std.testing.tmpDir(.{});
        defer to.cleanup();
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .memory = bytes }, .{});
        defer any.deinit();
        _ = try hold.extract(io, gpa, to.dir, .{ .any = &any }, .{});
        const room = try gpa.alloc(u8, 200_001);
        defer gpa.free(room);
        const big = try to.dir.readFile(io, "b", room);
        try std.testing.expectEqual(@as(usize, 200_000), big.len);
        try std.testing.expect(std.mem.allEqual(u8, big, 'b'));
        var buf: [8]u8 = undefined;
        try std.testing.expectEqualStrings("two", try to.dir.readFile(io, "z/two", &buf));
        try std.testing.expectEqual(std.Io.File.Kind.directory, (try to.dir.statFile(io, "z/empty", .{})).kind);
    }
}

test "two trees of the same names and contents pack to the same bytes, times and modes set aside" {
    var first = std.testing.tmpDir(.{ .iterate = true });
    defer first.cleanup();
    var second = std.testing.tmpDir(.{ .iterate = true });
    defer second.cleanup();
    try tree(first.dir);
    // Another order of making, another time, another umask's modes.
    try second.dir.createDirPath(io, "a");
    try second.dir.writeFile(io, .{ .sub_path = "a/none", .data = "" });
    try second.dir.writeFile(io, .{ .sub_path = "a/one", .data = "one" });
    try second.dir.writeFile(io, .{ .sub_path = "b", .data = &@as([200_000]u8, @splat('b')) });
    try second.dir.createDirPath(io, "z/empty");
    try second.dir.writeFile(io, .{ .sub_path = "z/two", .data = "two" });
    if (builtin.target.os.tag != .windows) try second.dir.setFilePermissions(io, "a/one", .fromMode(0o600), .{});
    const options: hold.Pack.Options = .{ .mode = .plain, .times = .{ .fixed = hold.Entry.seconds(1_600_000_000) }, .prefix = "p-1.2/" };
    for (std.enums.values(Format)) |format| {
        var summary: hold.Pack.Summary = undefined;
        const one = try packTree(gpa, first.dir, format, options, All{}, &summary);
        defer gpa.free(one);
        const two = try packTree(gpa, second.dir, format, options, All{}, &summary);
        defer gpa.free(two);
        try std.testing.expectEqualSlices(u8, one, two);
        try expectNames("p-1.2/a/\np-1.2/a/none\np-1.2/a/one\np-1.2/b\np-1.2/z/\np-1.2/z/empty/\np-1.2/z/two\n", one);
    }
}

test "a symbolic link packs as a link, never as what it points at" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.createDirPath(io, "out");
    try tmp.dir.writeFile(io, .{ .sub_path = "out/secret", .data = "secret" });
    const in = try tmp.dir.openDir(io, "in", .{ .iterate = true });
    defer in.close(io);
    in.symLink(io, "../out", "dir", .{ .is_directory = true }) catch |err| switch (err) {
        // Windows: a right not every account holds.
        error.PermissionDenied, error.AccessDenied => return error.SkipZigTest,
        else => |e| return e,
    };
    for (std.enums.values(Format)) |format| {
        var summary: hold.Pack.Summary = undefined;
        const bytes = try packTree(gpa, in, format, .{}, All{}, &summary);
        defer gpa.free(bytes);
        try std.testing.expectEqual(@as(u64, 1), summary.links);
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .memory = bytes }, .{});
        defer any.deinit();
        var walk: hold.Walk = .init(.{ .any = &any }, .{});
        defer walk.deinit();
        const item = (try walk.next()).?;
        try std.testing.expectEqual(hold.Entry.Kind.symlink, item.entry.kind);
        try std.testing.expectEqualStrings("../out", try walk.link(item.entry));
        try std.testing.expectEqual(@as(?hold.Walk.Item, null), try walk.next());

        try std.testing.expectError(error.Special, packTree(gpa, in, format, .{ .symlinks = .refuse }, All{}, &summary));
        const skipped = try packTree(gpa, in, format, .{ .symlinks = .skip }, All{}, &summary);
        defer gpa.free(skipped);
        try std.testing.expectEqual(@as(u64, 1), summary.skipped);
    }
}

test "a file of two names is a hard link in a tar and a cpio, and whole twice in a zip" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a", .data = "one" });
    airlock.hardLink(io, tmp.dir, "a", tmp.dir, "b") catch |err| switch (err) {
        error.HardLinksUnsupported => return error.SkipZigTest,
        else => |e| return e,
    };
    var summary: hold.Pack.Summary = undefined;
    const tar = try packTree(gpa, tmp.dir, .tar, .{ .prefix = "p/" }, All{}, &summary);
    defer gpa.free(tar);
    try std.testing.expectEqual(@as(u64, 1), summary.links);
    var in: std.Io.Reader = .fixed(tar);
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    _ = (try tr.next()).?;
    const second = (try tr.next()).?;
    try std.testing.expectEqual(hold.Entry.Kind.hardlink, second.kind);
    try std.testing.expectEqualStrings("p/a", second.link);
    const cpio = try packTree(gpa, tmp.dir, .cpio, .{}, All{}, &summary);
    defer gpa.free(cpio);
    try std.testing.expectEqual(@as(u64, 1), summary.links);
    var cpio_in: std.Io.Reader = .fixed(cpio);
    var cr: hold.cpio.Reader = .init(gpa, &cpio_in, &.{}, .{});
    defer cr.deinit();
    try std.testing.expectEqual(@as(u64, 3), (try cr.next()).?.size);
    try std.testing.expectEqualStrings("a", (try cr.next()).?.link);
    const zip = try packTree(gpa, tmp.dir, .zip, .{}, All{}, &summary);
    defer gpa.free(zip);
    try std.testing.expectEqual(@as(u64, 2), summary.files);
}

test "a directory not chosen is not entered, a chosen name is checked, and the archive itself is passed over" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tree(tmp.dir);
    const Without = struct {
        name: []const u8,
        as: []const u8 = "",
        pub fn choose(c: @This(), entry: hold.Entry, _: *[hold.name.max_len]u8) ?[]const u8 {
            if (!std.mem.eql(u8, entry.name, c.name)) return entry.name;
            return if (c.as.len == 0) null else c.as;
        }
    };
    var summary: hold.Pack.Summary = undefined;
    for (std.enums.values(Format)) |format| {
        const some = try packTree(gpa, tmp.dir, format, .{}, Without{ .name = "z/" }, &summary);
        defer gpa.free(some);
        try expectNames("a/\na/none\na/one\nb\n", some);
        const named = try packTree(gpa, tmp.dir, format, .{ .except = try airlock.FileId.ofPath(io, tmp.dir, "b", .{}) }, Without{ .name = "a/one", .as = "a/uno" }, &summary);
        defer gpa.free(named);
        try expectNames("a/\na/none\na/uno\nz/\nz/empty/\nz/two\n", named);
        for ([_][]const u8{ "../out", "/out", "a\\b", "." }) |bad| {
            var diagnostic: hold.Diagnostic = .{};
            try std.testing.expectError(error.UnsafeName, packTree(gpa, tmp.dir, format, .{ .diagnostic = &diagnostic }, Without{ .name = "b", .as = bad }, &summary));
            try std.testing.expectEqual(hold.Diagnostic.Reason.unsafe_name, diagnostic.reason);
            // After `a/`, `a/none` and `a/one`.
            try std.testing.expectEqual(@as(u64, 3), diagnostic.entry);
        }
    }
}

test "a file streams into a zip's and a 7z's entry through a reader of any buffer" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const text: [50_000]u8 = @splat('s');
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = &text });
    const f = try tmp.dir.openFile(io, "f", .{});
    defer f.close(io);
    for ([_]usize{ 0, 1, 512 }) |len| {
        var buffer: [512]u8 = undefined;
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
        defer zw.deinit();
        var from = f.reader(io, buffer[0..len]);
        _ = try from.interface.streamRemaining(try zw.begin(.{ .entry = .{ .name = "f" } }));
        try zw.end();
        try zw.finish("");
        try expectContents(&text, out.written());

        var packed_out: std.Io.Writer.Allocating = .init(gpa);
        defer packed_out.deinit();
        var w: hold.sevenz.Writer = .init(gpa, .{ .memory = &packed_out }, .{ .method = .deflate });
        defer w.deinit();
        var again = f.reader(io, buffer[0..len]);
        _ = try again.interface.streamRemaining(try w.begin(.{ .entry = .{ .name = "f" } }));
        try w.end();
        try w.finish();
        try expectContents(&text, packed_out.written());
    }
}

/// The contents of an archive's one entry.
fn expectContents(want: []const u8, bytes: []const u8) !void {
    var any: hold.Any = undefined;
    try any.open(io, gpa, .{ .memory = bytes }, .{});
    defer any.deinit();
    var walk: hold.Walk = .init(.{ .any = &any }, .{});
    defer walk.deinit();
    _ = (try walk.next()).?;
    const got = try (try walk.contents()).allocRemaining(gpa, .unlimited);
    defer gpa.free(got);
    try std.testing.expectEqualSlices(u8, want, got);
    try std.testing.expectEqual(@as(?hold.Walk.Item, null), try walk.next());
}

test "memory running out anywhere in a packing is told, and nothing leaks" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "d");
    try tmp.dir.writeFile(io, .{ .sub_path = "d/f", .data = "contents" });
    try tmp.dir.writeFile(io, .{ .sub_path = "g", .data = "more" });
    for (std.enums.values(Format)) |format| {
        try std.testing.checkAllAllocationFailures(gpa, struct {
            fn run(failing: std.mem.Allocator, dir: std.Io.Dir, how: Format) !void {
                var summary: hold.Pack.Summary = undefined;
                // An archive in memory fails to grow as a failed write.
                const bytes = packTree(failing, dir, how, .{}, All{}, &summary) catch |err| return switch (err) {
                    error.WriteFailed => error.OutOfMemory,
                    else => |e| e,
                };
                failing.free(bytes);
            }
        }.run, .{ tmp.dir, format });
    }
}
