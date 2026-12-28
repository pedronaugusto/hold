//! ar archives: the bytes the formats have, written out by hand here, both
//! kinds of long name, and what is refused.
const std = @import("std");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;

const magic = "!<arch>\n";

/// A header by hand: a name in its field, and a size.
inline fn member(comptime name: []const u8, comptime size: []const u8) *const [60]u8 {
    return comptime blk: {
        var b: [60]u8 = @splat(' ');
        @memcpy(b[0..name.len], name);
        @memcpy(b[16..17], "0");
        @memcpy(b[28..29], "0");
        @memcpy(b[34..35], "0");
        @memcpy(b[40..46], "100644");
        @memcpy(b[48..][0..size.len], size);
        @memcpy(b[58..60], "`\n");
        const final = b;
        break :blk &final;
    };
}

/// Each member as `name=contents`, one a line, or the error in the end.
fn read(bytes: []const u8, options: hold.ar.Reader.Options) ![]u8 {
    return readWith(gpa, bytes, options);
}

fn readWith(a: std.mem.Allocator, bytes: []const u8, options: hold.ar.Reader.Options) ![]u8 {
    var in: std.Io.Reader = .fixed(bytes);
    var r: hold.ar.Reader = .init(a, &in, &.{}, options);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    while (try r.next()) |e| {
        try std.testing.expectEqual(hold.Entry.Kind.file, e.kind);
        out.writer.print("{s}=", .{e.name}) catch return error.OutOfMemory;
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
    const got = try read(bytes, .{});
    defer gpa.free(got);
    try std.testing.expectEqualStrings(want, got);
}

fn write(names: []const []const u8, options: hold.ar.Writer.Options) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var w: hold.ar.Writer = .init(&out.writer, &.{}, options);
    // As many bytes as its place, so that some are padded.
    for (names, 0..) |name, i| try w.add(.{ .name = name }, "contents"[0..i]);
    try w.finish();
    return out.toOwnedSlice();
}

test "a member is written as a Debian package has it, and read back" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: hold.ar.Writer = .init(&out.writer, &.{}, .{});
    try w.add(.{ .name = "debian-binary", .mtime = hold.Entry.seconds(1_342_943_816) }, "2.0\n");
    try w.add(.{ .name = "odd", .mode = 0o4755, .uid = 1000, .gid = 100 }, "abc");
    try w.finish();
    try std.testing.expectEqualStrings(magic ++
        "debian-binary   1342943816  0     0     100644  4         `\n2.0\n" ++
        "odd             0           1000  100   104755  3         `\nabc\n", out.written());

    var in: std.Io.Reader = .fixed(out.written());
    var r: hold.ar.Reader = .init(gpa, &in, &.{}, .{});
    defer r.deinit();
    try std.testing.expectEqual(hold.Entry.seconds(1_342_943_816), (try r.next()).?.mtime.?);
    const odd = (try r.next()).?;
    try std.testing.expectEqual(@as(?u32, 0o4755), odd.mode);
    try std.testing.expectEqual(@as(?u64, 1000), odd.uid);
    try std.testing.expectEqual(@as(?u64, 100), odd.gid);
    try std.testing.expectEqual(null, try r.next());
    try std.testing.expectEqual(null, try r.next());
}

test "long names are written in a table or before the contents, and both read back" {
    const long = "a_name_longer_than_fifteen.o";
    const other = "another long name with spaces.o";
    const names = [_][]const u8{ long, "short.o", "with space", "sixteen_letters_", other, "#1" };
    const want = long ++ "=\nshort.o=c\nwith space=co\nsixteen_letters_=con\n" ++ other ++ "=cont\n#1=conte\n";

    const bsd = try write(&names, .{});
    defer gpa.free(bsd);
    try std.testing.expectEqualStrings(magic ++ "#1/28           0           0     0     100644  28        `\n" ++ long ++ "short.o         ", bsd[0 .. 8 + 60 + 28 + 16]);
    try expectRead(want, bsd);

    const gnu = try write(&names, .{ .long_names = .{ .gnu = &names } });
    defer gpa.free(gnu);
    // 30, 18, 33 and 4 bytes, and one of padding.
    const table = long ++ "/\nsixteen_letters_/\n" ++ other ++ "/\n#1/\n\n";
    try std.testing.expectEqualStrings(magic ++ "//" ++ @as([46]u8, @splat(' ')) ++ "85        `\n" ++ table ++ "/0              ", gnu[0 .. 8 + 60 + table.len + 16]);
    try std.testing.expect(std.mem.find(u8, gnu, "/48 ") != null);
    try expectRead(want, gnu);
}

test "the archive's index of symbols is no member, under any of its names" {
    try expectRead("a=one\n", magic ++
        member("/", "3") ++ "\x00\x00\x00\n" ++
        member("/SYM64/", "2") ++ "\x00\x00" ++
        member("__.SYMDEF SORTED", "2") ++ "\x00\x00" ++
        member("#1/20", "24") ++ "__.SYMDEF SORTED\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++
        member("a/", "3") ++ "one\n");
    try expectRead("", magic);
    // The last padding is one that writers leave out.
    try expectRead("a=one\n", magic ++ member("a", "3") ++ "one");
}

test "a header that lies is refused by name" {
    const Case = struct { hold.ar.Reader.NextError, []const u8 };
    for ([_]Case{
        .{ error.Truncated, "" },
        .{ error.Truncated, "!<arch>" },
        .{ error.Invalid, "!<thin>\n" },
        .{ error.Truncated, magic ++ "a/  " },
        .{ error.Truncated, magic ++ member("a/", "4") ++ "one" },
        .{ error.Invalid, magic ++ member("a/", "") },
        .{ error.Invalid, magic ++ member("a/", "-1") },
        .{ error.Invalid, magic ++ member("a/", "0x1") },
        .{ error.Invalid, magic ++ member("", "0") },
        .{ error.Invalid, magic ++ @as([60]u8, @splat(' ')) },
        // No table, past the table, and a name with no end in it.
        .{ error.Invalid, magic ++ member("/0", "0") },
        .{ error.Invalid, magic ++ member("//", "4") ++ "ab/\n" ++ member("/4", "0") },
        .{ error.Invalid, magic ++ member("//", "4") ++ "abcd" ++ member("/0", "0") },
        .{ error.Invalid, magic ++ member("/x", "0") },
        .{ error.Truncated, magic ++ member("//", "9999999") ++ "ab/\n" },
        // A name longer than its member, one of nothing, and one with a NUL.
        .{ error.Invalid, magic ++ member("#1/5", "4") ++ "abcd" },
        .{ error.Invalid, magic ++ member("#1/2", "2") ++ "\x00\x00" },
        .{ error.Invalid, magic ++ member("#1/3", "4") ++ "a\x00bc" },
        .{ error.Invalid, magic ++ member("#1/", "4") ++ "abcd" },
        .{ error.LimitExceeded, magic ++ member("#1/65", "100") },
        .{ error.LimitExceeded, magic ++ member("//", "129") },
    }) |case| {
        const got = read(case[1], .{ .limits = .{ .header = .fromRaw(64), .directory = .fromRaw(10_000_000) } });
        if (case[0] == error.LimitExceeded) {
            const tight = read(case[1], .{ .limits = .{ .header = .fromRaw(64), .directory = .fromRaw(128) } });
            try std.testing.expectError(error.LimitExceeded, tight);
            if (got) |text| gpa.free(text) else |_| {}
        } else try std.testing.expectError(case[0], got);
    }
}

test "what a member cannot be is refused before anything of it is written" {
    const long = "a_name_longer_than_fifteen.o";
    for ([_]hold.Entry{
        .{ .name = "" },
        .{ .name = "d/" },
        .{ .name = "a\nb" },
        .{ .name = "a\x00b" },
        .{ .name = "__.SYMDEF" },
        .{ .name = "a", .kind = .directory },
        .{ .name = "a", .uid = 1_000_000 },
        .{ .name = "a", .size = 10_000_000_000 },
        .{ .name = "a", .mtime = hold.Entry.seconds(-1) },
    }) |e| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var w: hold.ar.Writer = .init(&out.writer, &.{}, .{});
        try std.testing.expectError(error.Unrepresentable, w.begin(e));
        try w.finish();
        try std.testing.expectEqualStrings(magic, out.written());
    }
    var nowhere: std.Io.Writer.Discarding = .init(&.{});
    // A long name the table was not told of, and one out of its turn.
    var w: hold.ar.Writer = .init(&nowhere.writer, &.{}, .{ .long_names = .{ .gnu = &.{ long, long ++ "2" } } });
    try std.testing.expectError(error.Unrepresentable, w.begin(.{ .name = long ++ "2" }));
    try w.add(.{ .name = long }, "");
    try std.testing.expectError(error.Unrepresentable, w.begin(.{ .name = long }));
    try w.begin(.{ .name = "a", .size = 1 });
    try std.testing.expectError(error.WriteFailed, w.contents().writeAll("ab"));
    try std.testing.expectEqual(@as(?hold.ar.Writer.ContentsError, error.TooLong), w.body.failure);
}

test "an ar opens by its content and extracts, its names checked as any archive's" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]struct { []const u8, ?hold.Extract.Error }{
        .{ magic ++ member("a/", "3") ++ "one\n", null },
        .{ magic ++ member("#1/8", "11") ++ "../../upone\n", error.UnsafeName },
    }) |case| {
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .memory = case[0] }, .{});
        defer any.deinit();
        const summary = hold.extract(io, gpa, tmp.dir, .{ .any = &any }, .{});
        if (case[1]) |want| {
            try std.testing.expectError(want, summary);
        } else try std.testing.expectEqual(@as(u64, 1), (try summary).files);
    }
    var buffer: [8]u8 = undefined;
    try std.testing.expectEqualStrings("one", try tmp.dir.readFile(io, "a", &buffer));
}

test "memory running out while an ar is read is told, and nothing leaks" {
    const bytes = magic ++ member("//", "4") ++ "ab/\n" ++ member("/0", "1") ++ "x\n" ++ member("#1/4", "5") ++ "nameb";
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator, from: []const u8) !void {
            failing.free(try readWith(failing, from, .{}));
        }
    }.run, .{@as([]const u8, bytes)});
}
