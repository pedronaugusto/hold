const std = @import("std");
const hold = @import("../hold.zig");

test "a pax archive round-trips" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "a.txt", .size = 5, .mode = 0o644 } }, "hello");
    try tw.add(.{ .entry = .{ .name = "dir/", .kind = .directory } }, "");
    const long = "d/" ++ rep('x', 200);
    try tw.add(.{ .entry = .{ .name = long, .mtime = .{ .nanoseconds = 1_500_000_000 } }, .exact_times = true }, "long");
    try tw.finish();
    try std.testing.expectEqual(@as(usize, 0), out.written().len % 10240);

    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    const a = (try tr.next()).?;
    try std.testing.expectEqualStrings("a.txt", a.name);
    try std.testing.expectEqual(@as(u64, 5), a.size);
    var buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    _ = try tr.contents().streamRemaining(&w);
    try std.testing.expectEqualStrings("hello", w.buffered());
    const d = (try tr.next()).?;
    try std.testing.expectEqual(hold.Entry.Kind.directory, d.kind);
    const l = (try tr.next()).?;
    try std.testing.expectEqualStrings(long, l.name);
    try std.testing.expectEqual(@as(i96, 1_500_000_000), l.mtime.?.nanoseconds);
    try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
}

fn rep(comptime c: u8, comptime n: usize) [n]u8 {
    return @splat(c);
}

/// Writes the checksum of the header block at `at`, after a field of it was
/// changed.
fn sumHeader(bytes: []u8, at: usize) void {
    const block = bytes[at..][0..512];
    @memset(block[148..156], ' ');
    var sum: u32 = 0;
    for (block) |b| sum += b;
    _ = std.mem.print(block[148..156], "{o:0>6}\x00 ", .{sum}) catch unreachable; // unreachable: 512 bytes sum to six octal digits
}

test "pax sparse records on an entry without contents are passed over" {
    const gpa = std.testing.allocator;
    for ("234567V") |flag| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
        // A pax header, its records, then the entry's header at 1,024.
        try tw.add(.{ .entry = .{ .name = "a", .kind = .directory }, .records = &.{
            .{ .key = "GNU.sparse.major", .value = "1" },
            .{ .key = "GNU.sparse.minor", .value = "0" },
            .{ .key = "GNU.sparse.realsize", .value = "0" },
        } }, "");
        try tw.add(.{ .entry = .{ .name = "b" } }, "data");
        try tw.finish();
        const bytes = out.written();
        // A size that such an entry has no data for.
        bytes[1024 + 156] = flag;
        @memcpy(bytes[1024 + 124 ..][0..11], "00000001000");
        sumHeader(bytes, 1024);

        var in: std.Io.Reader = .fixed(bytes);
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
        defer tr.deinit();
        if (flag == '7') {
            // A file: it has contents, and the map is at their start.
            try std.testing.expectError(error.Invalid, tr.next());
            continue;
        }
        const a = (try tr.next()).?;
        try std.testing.expectEqualStrings("a", a.name);
        try std.testing.expectEqual(@as(u64, 0), a.size);
        try std.testing.expectEqualStrings("b", (try tr.next()).?.name);
        try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
    }
}

test "contents past the entry's size are TooLong, staged in the writer's buffer or not" {
    const gpa = std.testing.allocator;
    var staging: [64]u8 = undefined;
    for ([_][]u8{ &staging, &.{} }) |buffer| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var tw: hold.tar.Writer = .init(&out.writer, buffer, .{});
        try tw.begin(.{ .entry = .{ .name = "a", .size = 4 } });
        // Unstaged, the write itself is refused.
        if (buffer.len == 0) {
            try std.testing.expectError(error.WriteFailed, tw.contents().writeAll("five!"));
            try std.testing.expectEqual(@as(?hold.tar.Writer.ContentsError, error.TooLong), tw.body.failure);
        } else {
            try tw.contents().writeAll("five!");
            try std.testing.expectError(error.TooLong, tw.end());
        }
    }
}

test "raw names stand in the entry's own header, of any bytes, and a long one alone in a record" {
    const gpa = std.testing.allocator;
    const block = 512;
    for ([_][]const u8{ "caf\u{e9}", "latin-1 \xe9" }) |name| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{ .raw_names = true, .blocking_factor = 1 });
        try tw.add(.{ .entry = .{ .name = name, .kind = .symlink, .link = name, .uname = name, .gname = name } }, "");
        try tw.finish();
        // The entry's header, and the two blocks an archive ends with: no record.
        try std.testing.expectEqual(3 * block, out.written().len);
        for ([_]usize{ 0, 157, 265, 297 }) |field| try std.testing.expectEqualStrings(name, std.mem.sliceTo(out.written()[field..], 0));
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{ .raw_names = true, .blocking_factor = 1 });
    const long: [150]u8 = @splat(0xe9);
    try tw.add(.{ .entry = .{ .name = &long } }, "");
    try tw.finish();
    try std.testing.expect(std.mem.find(u8, out.written(), " path=" ++ &long ++ "\n") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "hdrcharset") == null);
}

test "a NUL is a symbolic link's alone, and only where names are raw" {
    const symlink: hold.Entry = .{ .name = "l", .kind = .symlink, .link = "to\x00more" };
    const hardlink: hold.Entry = .{ .name = "l", .kind = .hardlink, .link = "to\x00more" };
    const named: hold.Entry = .{ .name = "l\x00more", .kind = .symlink, .link = "to" };
    const cases = [_]struct { entry: hold.Entry, options: hold.tar.Writer.Options }{
        .{ .entry = symlink, .options = .{} },
        .{ .entry = symlink, .options = .{ .format = .ustar, .raw_names = true } },
        .{ .entry = symlink, .options = .{ .format = .gnu, .raw_names = true } },
        .{ .entry = hardlink, .options = .{ .raw_names = true } },
        .{ .entry = named, .options = .{ .raw_names = true } },
    };
    for (cases) |case| {
        var buffer: [1]u8 = undefined;
        var out: std.Io.Writer = .fixed(&buffer);
        var tw: hold.tar.Writer = .init(&out, &.{}, case.options);
        try std.testing.expectError(error.Unrepresentable, tw.begin(.{ .entry = case.entry }));
        try std.testing.expectEqual(0, out.end);
    }
}

test "finish flushes its output, or leaves that to the caller" {
    const Counted = struct {
        interface: std.Io.Writer,
        flushes: u32 = 0,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            w.end = 0;
            return std.Io.Writer.countSplat(data, splat);
        }

        fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
            const c: *@This() = @alignCast(@fieldParentPtr("interface", w));
            c.flushes += 1;
        }
    };
    for ([_]bool{ true, false }) |flushed| {
        var buffer: [64]u8 = undefined;
        var counted: Counted = .{ .interface = .{ .buffer = &buffer, .vtable = &.{ .drain = Counted.drain, .flush = Counted.flush } } };
        var tw: hold.tar.Writer = .init(&counted.interface, &.{}, .{ .flush = flushed });
        try tw.finish();
        try std.testing.expectEqual(@as(u32, @intFromBool(flushed)), counted.flushes);
    }
}

test "a pax name, link or owner that is no UTF-8 reads back as bytes of no encoding" {
    const gpa = std.testing.allocator;
    for ([_]hold.Entry{
        .{ .name = "caf\xe9" },
        .{ .name = "a", .kind = .symlink, .link = "caf\xe9" },
        .{ .name = "a", .uname = "ren\xe9" },
        .{ .name = "a", .gname = "ren\xe9" },
        .{ .name = "caf\xc3\xa9" },
    }, 0..) |e, i| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
        try tw.add(.{ .entry = e }, "");
        try tw.finish();
        var in: std.Io.Reader = .fixed(out.written());
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
        defer tr.deinit();
        const got = (try tr.next()).?;
        try std.testing.expectEqualStrings(e.name, got.name);
        try std.testing.expectEqualStrings(e.link, got.link);
        try std.testing.expectEqualStrings(e.uname, got.uname);
        try std.testing.expectEqualStrings(e.gname, got.gname);
        // The last is UTF-8, which a pax header says by saying nothing.
        try std.testing.expectEqual(@as(hold.Entry.Encoding, if (i == 4) .utf8 else .unspecified), got.encoding);
        var records = tr.records();
        var binary = false;
        while (records.next()) |rec| binary = binary or std.mem.eql(u8, rec.key, "hdrcharset");
        try std.testing.expectEqual(i != 4, binary);
    }
}

test "a sparse map in the data is read from an input with no buffer" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    // Four bytes at 2 of a file of eight.
    var stored: [512 + 4]u8 = @splat(0);
    @memcpy(stored[0..6], "1\n2\n4\n");
    @memcpy(stored[512..], "data");
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "a" }, .records = &.{
        .{ .key = "GNU.sparse.major", .value = "1" },
        .{ .key = "GNU.sparse.minor", .value = "0" },
        .{ .key = "GNU.sparse.realsize", .value = "8" },
    } }, &stored);
    try tw.finish();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.tar", .data = out.written() });
    const file = try tmp.dir.openFile(io, "a.tar", .{});
    defer file.close(io);
    var fr = file.reader(io, &.{});
    var tr: hold.tar.Reader = .init(gpa, &fr.interface, &.{}, .{});
    defer tr.deinit();
    try std.testing.expectEqual(@as(u64, 8), (try tr.next()).?.size);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("\x00\x00data\x00\x00", buf[0..try tr.contents().readSliceShort(&buf)]);
    try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
}

test "a file whose name ends in a slash is a directory in every dialect, without data whatever its size says" {
    const gpa = std.testing.allocator;
    const Format = hold.tar.Writer.Format;
    for ([_]Format{ .ustar, .gnu, .pax }) |format| {
        for ("0\x00") |flag| {
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{ .format = format });
            try tw.add(.{ .entry = .{ .name = "dir/", .kind = .directory } }, "");
            try tw.add(.{ .entry = .{ .name = "odd/", .kind = .directory } }, "");
            try tw.add(.{ .entry = .{ .name = "dir/f" } }, "file");
            try tw.finish();
            const bytes = out.written();
            // The headers of `dir/`, and of `odd/` after it, whose size field
            // counts data the archive does not have.
            @memcpy(bytes[512 + 124 ..][0..11], "00000000001");
            for ([_]usize{ 0, 512 }) |at| {
                bytes[at + 156] = flag;
                sumHeader(bytes, at);
            }
            var in: std.Io.Reader = .fixed(bytes);
            var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
            defer tr.deinit();
            for ([_][]const u8{ "dir/", "odd/" }) |name| {
                const d = (try tr.next()).?;
                try std.testing.expectEqualStrings(name, d.name);
                try std.testing.expectEqual(hold.Entry.Kind.directory, d.kind);
                try std.testing.expectEqual(@as(u64, 0), d.size);
            }
            const f = (try tr.next()).?;
            try std.testing.expectEqualStrings("dir/f", f.name);
            var buf: [8]u8 = undefined;
            try std.testing.expectEqualStrings("file", buf[0..try tr.contents().readSliceShort(&buf)]);
            try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
        }
    }
}

test "a pax length past an i64 is refused, an entry's size and a sparse file's" {
    const gpa = std.testing.allocator;
    const Record = hold.tar.Record;
    const largest: Record = .{ .key = "size", .value = "18446744073709551615" };
    // The headers' own length short of 2^64.
    const back: Record = .{ .key = "size", .value = "18446744073709550080" };
    const past: Record = .{ .key = "size", .value = "9223372036854775808" };
    const map: Record = .{ .key = "GNU.sparse.map", .value = "0,4" };
    const sparse: Record = .{ .key = "GNU.sparse.size", .value = "9223372036854775808" };
    for ([_][]const Record{ &.{largest}, &.{back}, &.{past}, &.{ map, sparse } }) |records| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
        try tw.add(.{ .entry = .{ .name = "a" }, .records = records }, "data");
        try tw.finish();
        var in: std.Io.Reader = .fixed(out.written());
        var diagnostic: hold.Diagnostic = .{};
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .diagnostic = &diagnostic });
        defer tr.deinit();
        try std.testing.expectError(error.Invalid, tr.next());
        try std.testing.expectEqual(hold.Diagnostic.Reason.pax_record, diagnostic.reason);
    }
    // The largest an i64 holds is an entry the archive ends inside.
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "a" }, .records = &.{.{ .key = "size", .value = "9223372036854775807" }} }, "data");
    try tw.finish();
    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    try std.testing.expectEqual(@as(u64, std.math.maxInt(i64)), (try tr.next()).?.size);
    try std.testing.expectError(error.Truncated, tr.next());
}

test "global pax records: each key once with its last value, an empty one removing it" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.global(.{ .entry = .{ .name = "g" }, .records = &.{
        .{ .key = "uname", .value = "first" },
        .{ .key = "comment", .value = "same" },
        .{ .key = "comment", .value = "same" },
        .{ .key = "uname", .value = "last" },
        .{ .key = "gname", .value = "group" },
    } });
    try tw.add(.{ .entry = .{ .name = "a" } }, "");
    try tw.global(.{ .entry = .{ .name = "g" }, .records = &.{
        .{ .key = "gname", .value = "" },
        .{ .key = "uname", .value = "second" },
        .{ .key = "never", .value = "" },
    } });
    try tw.add(.{ .entry = .{ .name = "b" } }, "");
    try tw.finish();

    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    const a = (try tr.next()).?;
    try std.testing.expectEqualStrings("last", a.uname);
    try std.testing.expectEqualStrings("group", a.gname);
    var it = tr.records();
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 3), count);
    const b = (try tr.next()).?;
    try std.testing.expectEqualStrings("second", b.uname);
    try std.testing.expectEqualStrings("", b.gname);
    it = tr.records();
    count = 0;
    while (it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "a global pax header as long as the limit is read in one pass, and costs the entries after it nothing" {
    const gpa = std.testing.allocator;
    // A key given again and again, and keys given once.
    var records: std.ArrayList(hold.tar.Record) = .empty;
    defer records.deinit(gpa);
    try records.appendNTimes(gpa, .{ .key = "a", .value = "b" }, 80_000);
    var keys: [40_000][5]u8 = undefined;
    for (&keys, 0..) |*key, i| {
        _ = std.mem.print(key, "{d:0>5}", .{i}) catch unreachable; // unreachable: five digits hold it
        try records.append(gpa, .{ .key = key, .value = "v" });
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.global(.{ .entry = .{ .name = "g" }, .records = records.items });
    const count = 2000;
    for (0..count) |_| try tw.add(.{ .entry = .{ .name = "f" } }, "");
    try tw.finish();

    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    var n: usize = 0;
    while (try tr.next()) |_| n += 1;
    try std.testing.expectEqual(@as(usize, count), n);
    var it = tr.records();
    n = 0;
    while (it.next()) |_| n += 1;
    try std.testing.expectEqual(@as(usize, 1 + keys.len), n);
}

test "a sparse map in a global pax header describes no entry after it" {
    const gpa = std.testing.allocator;
    var map: std.ArrayList(u8) = .empty;
    defer map.deinit(gpa);
    for (0..1000) |_| try map.appendSlice(gpa, "0,0,");
    try map.appendSlice(gpa, "0,0");
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    const sparse = [_]hold.tar.Record{
        .{ .key = "GNU.sparse.size", .value = "4" },
        .{ .key = "GNU.sparse.map", .value = map.items },
        .{ .key = "GNU.sparse.name", .value = "other" },
    };
    try tw.global(.{ .entry = .{ .name = "g" }, .records = &sparse });
    try tw.add(.{ .entry = .{ .name = "a" } }, "data");
    // An entry's own map is read.
    try tw.add(.{ .entry = .{ .name = "b" }, .records = &sparse }, "");
    try tw.finish();
    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    const a = (try tr.next()).?;
    try std.testing.expectEqualStrings("a", a.name);
    try std.testing.expectEqual(@as(usize, 0), tr.segments().len);
    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("data", buf[0..try tr.contents().readSliceShort(&buf)]);
    const b = (try tr.next()).?;
    try std.testing.expectEqualStrings("other", b.name);
    try std.testing.expectEqual(@as(u64, 4), b.size);
    try std.testing.expectEqual(@as(usize, 1001), tr.segments().len);
}

test "a global number or time longer than any writer's is refused, not read for every entry" {
    const gpa = std.testing.allocator;
    const zeros: [100]u8 = @splat('0');
    for ([_]hold.tar.Record{
        .{ .key = "mtime", .value = "1." ++ zeros },
        .{ .key = "uid", .value = zeros ++ "1" },
        .{ .key = "size", .value = &zeros },
    }) |record| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
        try tw.global(.{ .entry = .{ .name = "g" }, .records = &.{record} });
        try tw.add(.{ .entry = .{ .name = "a" } }, "");
        try tw.finish();
        var in: std.Io.Reader = .fixed(out.written());
        var diagnostic: hold.Diagnostic = .{};
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .diagnostic = &diagnostic });
        defer tr.deinit();
        try std.testing.expectError(error.Invalid, tr.next());
        try std.testing.expectEqual(hold.Diagnostic.Reason.pax_record, diagnostic.reason);
    }
}

test "a hard link's contents read back in pax, and are refused where no reader looks for them" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "a" } }, "data");
    try tw.add(.{ .entry = .{ .name = "b", .kind = .hardlink, .link = "a" } }, "data");
    try tw.add(.{ .entry = .{ .name = "c", .kind = .hardlink, .link = "a" } }, "");
    try tw.add(.{ .entry = .{ .name = "d" } }, "more");
    try tw.finish();
    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    for ([_][2][]const u8{ .{ "a", "data" }, .{ "b", "data" }, .{ "c", "" }, .{ "d", "more" } }) |want| {
        try std.testing.expectEqualStrings(want[0], (try tr.next()).?.name);
        var buf: [16]u8 = undefined;
        try std.testing.expectEqualStrings(want[1], buf[0..try tr.contents().readSliceShort(&buf)]);
    }
    try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());

    for ([_]hold.tar.Writer.Format{ .ustar, .gnu }) |format| {
        var refused: std.Io.Writer.Allocating = .init(gpa);
        defer refused.deinit();
        var other: hold.tar.Writer = .init(&refused.writer, &.{}, .{ .format = format });
        try std.testing.expectError(error.Unrepresentable, other.add(.{ .entry = .{ .name = "b", .kind = .hardlink, .link = "a" } }, "data"));
        try other.add(.{ .entry = .{ .name = "b", .kind = .hardlink, .link = "a" } }, "");
    }
}

test "a GNU entry refused after its long name writes nothing of itself" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{ .format = .gnu });
    const long = rep('x', 150);
    // An owner past its field, records only pax has, a hard link's contents.
    try std.testing.expectError(error.Unrepresentable, tw.add(.{ .entry = .{ .name = &long, .uname = &rep('u', 40) } }, ""));
    try std.testing.expectError(error.Unrepresentable, tw.add(.{ .entry = .{ .name = &long }, .records = &.{.{ .key = "a", .value = "b" }} }, ""));
    try std.testing.expectError(error.Unrepresentable, tw.add(.{ .entry = .{ .name = "h", .kind = .hardlink, .link = &long } }, "data"));
    try std.testing.expectError(error.Unrepresentable, tw.add(.{ .entry = .{ .name = "d/" } }, "data"));
    try std.testing.expectError(error.Unrepresentable, tw.add(.{ .entry = .{ .name = "d/" } }, ""));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
    try tw.add(.{ .entry = .{ .name = "short.txt", .kind = .symlink, .link = &long } }, "");
    try tw.add(.{ .entry = .{ .name = &long } }, "");
    try tw.finish();
    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    const short = (try tr.next()).?;
    try std.testing.expectEqualStrings("short.txt", short.name);
    try std.testing.expectEqualStrings(&long, short.link);
    try std.testing.expectEqualStrings(&long, (try tr.next()).?.name);
}

/// Two archives one after another: the first ends in a global header and a
/// long name that no entry follows, or in neither.
fn twoArchives(gpa: std.mem.Allocator, left_over: bool) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var first: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try first.global(.{ .entry = .{ .name = "g" }, .records = &.{.{ .key = "uname", .value = "first" }} });
    try first.add(.{ .entry = .{ .name = "a" } }, "one");
    if (left_over) {
        const at = out.written().len;
        try first.add(.{ .entry = .{ .name = &rep('x', 150) }, .records = &.{.{ .key = "path", .value = "nobody" }} }, "");
        // Its extended header alone: a header, and a block of records.
        out.shrinkRetainingCapacity(at + 2 * 512);
    }
    try out.writer.splatByteAll(0, 1024);
    var second: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try second.add(.{ .entry = .{ .name = "b" } }, "two");
    try second.finish();
    return out.toOwnedSlice();
}

test "archives one after another are read as one where asked for, each with its own global records" {
    const gpa = std.testing.allocator;
    for ([_]bool{ false, true }) |left_over| {
        const bytes = try twoArchives(gpa, left_over);
        defer gpa.free(bytes);
        for ([_]bool{ false, true }) |concatenated| {
            var in: std.Io.Reader = .fixed(bytes);
            var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .concatenated = concatenated });
            defer tr.deinit();
            const a = (try tr.next()).?;
            try std.testing.expectEqualStrings("a", a.name);
            try std.testing.expectEqualStrings("first", a.uname);
            if (concatenated) {
                // Its contents left unread.
                const b = (try tr.next()).?;
                try std.testing.expectEqualStrings("b", b.name);
                try std.testing.expectEqualStrings("", b.uname);
                var buf: [8]u8 = undefined;
                try std.testing.expectEqualStrings("two", buf[0..try tr.contents().readSliceShort(&buf)]);
            }
            for (0..2) |_| try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
        }
    }
}

test "an archive read as one of several may end in a header no entry follows" {
    const gpa = std.testing.allocator;
    const bytes = try twoArchives(gpa, true);
    defer gpa.free(bytes);
    // Up to the header before the second's contents.
    const second = std.mem.find(u8, bytes, "two").? - 512;
    var in: std.Io.Reader = .fixed(bytes[0..second]);
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .concatenated = true });
    defer tr.deinit();
    try std.testing.expectEqualStrings("a", (try tr.next()).?.name);
    try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
}

test "a hard link's size is no contents in an archive without pax records, whatever came before it" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var first: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try first.global(.{ .entry = .{ .name = "g" }, .records = &.{.{ .key = "uname", .value = "first" }} });
    try first.finish();
    const at = out.written().len;
    var second: hold.tar.Writer = .init(&out.writer, &.{}, .{ .format = .ustar });
    try second.add(.{ .entry = .{ .name = "h", .kind = .hardlink, .link = "b" } }, "");
    try second.add(.{ .entry = .{ .name = "c" } }, "two");
    try second.finish();
    // The size some writers give a link, and the header's sum again.
    const head = out.written()[at..][0..512];
    head[124..136].* = "00000000003\x00".*;
    @memset(head[148..156], ' ');
    var sum: u32 = 0;
    for (head) |byte| sum += byte;
    _ = try std.mem.print(head[148..156], "{o:0>6}\x00", .{sum});
    var in: std.Io.Reader = .fixed(out.written());
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .concatenated = true });
    defer tr.deinit();
    try std.testing.expectEqual(hold.Entry.Kind.hardlink, (try tr.next()).?.kind);
    try std.testing.expectEqualStrings("c", (try tr.next()).?.name);
    try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
}

test "bytes after an archive's end that are no header are padding, or refused where archives are concatenated" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "a" } }, "one");
    try tw.finish();
    const end = out.written().len;
    try out.writer.splatByteAll('x', 512);
    for ([_]bool{ false, true }) |concatenated| {
        var in: std.Io.Reader = .fixed(out.written());
        var diagnostic: hold.Diagnostic = .{};
        var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .concatenated = concatenated, .diagnostic = &diagnostic });
        defer tr.deinit();
        _ = (try tr.next()).?;
        if (concatenated) {
            for (0..2) |_| try std.testing.expectError(error.Invalid, tr.next());
            try std.testing.expectEqual(@as(u64, end), diagnostic.offset);
        } else try std.testing.expectEqual(@as(?hold.Entry, null), try tr.next());
    }
}

test "the entries of archives one after another are counted together" {
    const gpa = std.testing.allocator;
    const bytes = try twoArchives(gpa, false);
    defer gpa.free(bytes);
    var in: std.Io.Reader = .fixed(bytes);
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{ .concatenated = true, .limits = .{ .entries = .fromRaw(1) } });
    defer tr.deinit();
    _ = (try tr.next()).?;
    try std.testing.expectError(error.LimitExceeded, tr.next());
}
