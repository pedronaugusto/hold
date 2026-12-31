//! Archives opened by what they hold: every wrapper around a tar, what is
//! refused, and the bounds a compressed archive keeps.
const std = @import("std");
const warp = @import("warp");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;

/// Two files, the second of many blocks.
fn tarOf(contents: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var tw: hold.tar.Writer = .init(&out.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "p/a" } }, "one");
    try tw.add(.{ .entry = .{ .name = "p/b" } }, contents);
    try tw.finish();
    return out.toOwnedSlice();
}

fn zipOf() ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "p/a" } }, "one");
    try zw.finish("");
    return out.toOwnedSlice();
}

fn write(engine: anytype, comptime Codec: type, out: *std.Io.Writer, bytes: []const u8) !void {
    var staging: [16 * 1024]u8 = undefined;
    var w: Codec.Writer = .init(engine, out, &staging);
    try w.interface.writeAll(bytes);
    try w.finish();
}

fn compressed(how: hold.Any.Compression, bytes: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    switch (how) {
        .gzip => {
            var engine = try warp.Deflate.init(gpa, .{ .container = .gzip });
            defer engine.deinit();
            var staging: [16 * 1024]u8 = undefined;
            var w = try warp.Deflate.Writer.init(&engine, &out.writer, &staging);
            try w.interface.writeAll(bytes);
            try w.finish();
        },
        .zstd => {
            var engine = try warp.zstd.Compress.init(gpa, .{ .level = 1 });
            defer engine.deinit();
            try write(&engine, warp.zstd.Compress, &out.writer, bytes);
        },
        .xz => {
            var engine = try warp.xz.Compress.init(gpa, .{ .lzma = .preset(0, false) });
            defer engine.deinit();
            try write(&engine, warp.xz.Compress, &out.writer, bytes);
        },
        .lz4 => {
            var engine = try warp.lz4.Compress.init(gpa, .{});
            defer engine.deinit();
            try write(&engine, warp.lz4.Compress, &out.writer, bytes);
        },
        .bzip2 => {
            var engine = try warp.bzip2.Compress.init(gpa, .{ .level = 1 });
            defer engine.deinit();
            try write(&engine, warp.bzip2.Compress, &out.writer, bytes);
        },
    }
    return out.toOwnedSlice();
}

/// Reads every entry; what they hold in all.
fn readAll(any: *hold.Any) hold.Walk.Error!u64 {
    var walk: hold.Walk = .init(.{ .any = any }, .{});
    defer walk.deinit();
    var total: u64 = 0;
    while (try walk.next()) |_| {
        var buffer: [512]u8 = undefined;
        var sink: std.Io.Writer.Discarding = .init(&buffer);
        const r = try walk.contents();
        total += r.streamRemaining(&sink.writer) catch return walk.err();
    }
    return total;
}

fn openRead(input: hold.Any.Input, options: hold.Any.Options) (hold.Any.OpenError || hold.Walk.Error)!u64 {
    var any: hold.Any = undefined;
    try any.open(io, gpa, input, options);
    defer any.deinit();
    return readAll(&any);
}

const wrappers = [_]hold.Any.Compression{ .gzip, .zstd, .xz, .lz4, .bzip2 };

test "a tar opens by its content from memory, a file and a pipe, plain or compressed" {
    const contents: [80_000]u8 = @splat('a');
    const plain = try tarOf(&contents);
    defer gpa.free(plain);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]?hold.Any.Compression{ null, .gzip, .zstd, .xz, .lz4, .bzip2 }) |how| {
        const bytes = if (how) |h| try compressed(h, plain) else try gpa.dupe(u8, plain);
        defer gpa.free(bytes);
        try std.testing.expectEqual(contents.len + 3, try openRead(.{ .memory = bytes }, .{}));
        // A pipe whose reader has a buffer of its own, and one with next to none.
        for ([_]usize{ 1, 4096 }) |len| {
            const buffer = try gpa.alloc(u8, len);
            defer gpa.free(buffer);
            var fixed: std.Io.Reader = .fixed(bytes);
            var pipe = fixed.limited(.unlimited, buffer);
            try std.testing.expectEqual(contents.len + 3, try openRead(.{ .stream = &pipe.interface }, .{}));
        }
        try tmp.dir.writeFile(io, .{ .sub_path = "archive", .data = bytes });
        const file = try tmp.dir.openFile(io, "archive", .{});
        defer file.close(io);
        var buffer: [256]u8 = undefined;
        var reader = file.reader(io, &buffer);
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .file = &reader }, .{});
        defer any.deinit();
        try std.testing.expectEqual(how, any.compression);
        try std.testing.expectEqual(contents.len + 3, try readAll(&any));
    }
}

test "tars one after another open as one where asked for, compressed or not" {
    const one = try tarOf("one");
    defer gpa.free(one);
    const two = try std.mem.concat(gpa, u8, &.{ one, one });
    defer gpa.free(two);
    // Two gzip members decode as one stream.
    const member = try compressed(.gzip, one);
    defer gpa.free(member);
    const members = try std.mem.concat(gpa, u8, &.{ member, member });
    defer gpa.free(members);
    const alone = try openRead(.{ .memory = one }, .{});
    for ([_][]const u8{ two, members }) |bytes| {
        try std.testing.expectEqual(alone, try openRead(.{ .memory = bytes }, .{}));
        try std.testing.expectEqual(2 * alone, try openRead(.{ .memory = bytes }, .{ .concatenated = true }));
    }
}

test "a zip opens by its content, through its directory or forward" {
    const bytes = try zipOf();
    defer gpa.free(bytes);
    try std.testing.expectEqual(@as(u64, 3), try openRead(.{ .memory = bytes }, .{}));
    var pipe: std.Io.Reader = .fixed(bytes);
    try std.testing.expectEqual(@as(u64, 3), try openRead(.{ .stream = &pipe }, .{}));
}

test "what is no archive, one compressed twice, and one that must be seeked are refused by name" {
    var diagnostic: hold.Diagnostic = .{};
    for ([_][]const u8{ "", "text", &@as([1024]u8, @splat('x')) }) |bytes| {
        try std.testing.expectError(error.UnknownFormat, openRead(.{ .memory = bytes }, .{ .diagnostic = &diagnostic }));
        try std.testing.expectEqual(hold.Diagnostic.Reason.signature, diagnostic.reason);
    }
    const plain = try tarOf("two");
    defer gpa.free(plain);
    const zip = try zipOf();
    defer gpa.free(zip);
    for (std.enums.values(hold.Any.Compression)) |how| {
        // Compressed, and no archive.
        const text = try compressed(how, "just text");
        defer gpa.free(text);
        try std.testing.expectError(error.UnknownFormat, openRead(.{ .memory = text }, .{}));
    }
    for (wrappers) |how| {
        const once = try compressed(how, plain);
        defer gpa.free(once);
        const twice = try compressed(.gzip, once);
        defer gpa.free(twice);
        try std.testing.expectError(error.Unsupported, openRead(.{ .memory = twice }, .{}));
        const wrapped = try compressed(how, zip);
        defer gpa.free(wrapped);
        try std.testing.expectError(error.Unsupported, openRead(.{ .memory = wrapped }, .{}));
    }
    var pipe: std.Io.Reader = .fixed("7z\xbc\xaf\x27\x1c\x00\x04" ++ @as([24]u8, @splat(0)));
    try std.testing.expectError(error.Unsupported, openRead(.{ .stream = &pipe }, .{}));
}

test "an ar and a cpio of more entries than `Limits.entries` are refused at the one past it" {
    const Written = enum { ar, newc, odc };
    for (std.enums.values(Written)) |how| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        switch (how) {
            .ar => {
                var w: hold.ar.Writer = .init(&out.writer, &.{}, .{});
                for ([_][]const u8{ "a", "b", "c" }) |name| try w.add(.{ .name = name }, "x");
                try w.finish();
            },
            .newc, .odc => {
                var w: hold.cpio.Writer = .init(&out.writer, &.{}, .{ .format = if (how == .odc) .odc else .newc });
                for ([_][]const u8{ "a", "b", "c" }) |name| try w.add(.{ .entry = .{ .name = name } }, "x");
                try w.finish();
            },
        }
        const bytes = out.written();
        // Exactly as many pass.
        try std.testing.expectEqual(3, try openRead(.{ .memory = bytes }, .{ .limits = .{ .entries = .fromRaw(3) } }));

        var diagnostic: hold.Diagnostic = .{};
        const options: hold.Any.Options = .{ .limits = .{ .entries = .fromRaw(2) }, .diagnostic = &diagnostic };
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .memory = bytes }, options);
        defer any.deinit();
        var walk: hold.Walk = .init(.{ .any = &any }, .{});
        defer walk.deinit();
        for (0..2) |_| try std.testing.expect(try walk.next() != null);
        for (0..2) |_| try std.testing.expectError(error.LimitExceeded, walk.next());
        try std.testing.expectEqual(hold.Diagnostic.Reason.entries_limit, diagnostic.reason);

        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var again: hold.Any = undefined;
        try again.open(io, gpa, .{ .memory = bytes }, options);
        defer again.deinit();
        try std.testing.expectError(error.LimitExceeded, hold.extract(io, gpa, tmp.dir, .{ .any = &again }, .{}));
    }
}

test "a compressed archive decodes to no more than it is allowed, entries passed over counted" {
    const plain = try tarOf(&@as([1 << 20]u8, @splat(0)));
    defer gpa.free(plain);
    for (wrappers) |how| {
        const bytes = try compressed(how, plain);
        defer gpa.free(bytes);
        try std.testing.expect(bytes.len < 1 << 16);
        // Exactly its length passes.
        try std.testing.expectEqual((1 << 20) + 3, try openRead(.{ .memory = bytes }, .{ .decoded = .fromRaw(plain.len) }));
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .memory = bytes }, .{ .decoded = .fromRaw(1 << 18) });
        defer any.deinit();
        var diagnostic: hold.Diagnostic = .{};
        var walk: hold.Walk = .init(.{ .any = &any }, .{ .diagnostic = &diagnostic });
        defer walk.deinit();
        _ = try walk.next();
        _ = try walk.next();
        try std.testing.expectError(error.LimitExceeded, walk.next());
        try std.testing.expectEqual(hold.Diagnostic.Reason.entry_limit, diagnostic.reason);
    }
}

test "a compressed archive's own checksum is compared after its last entry, and a stream cut short told" {
    const plain = try tarOf("two");
    defer gpa.free(plain);
    const bytes = try compressed(.gzip, plain);
    defer gpa.free(bytes);
    // RFC 1952: the CRC-32 is the eight last bytes' first half.
    bytes[bytes.len - 8] ^= 1;
    try std.testing.expectError(error.Corrupt, openRead(.{ .memory = bytes }, .{}));
    bytes[bytes.len - 8] ^= 1;
    _ = try openRead(.{ .memory = bytes }, .{});
    try std.testing.expectError(error.Corrupt, openRead(.{ .memory = bytes[0 .. bytes.len - 4] }, .{}));
}

test "a compressed archive extracts, and what is wrong with its stream fails the extraction by name" {
    const plain = try tarOf("two");
    defer gpa.free(plain);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try compressed(.zstd, plain);
    defer gpa.free(bytes);
    {
        var any: hold.Any = undefined;
        try any.open(io, gpa, .{ .memory = bytes }, .{});
        defer any.deinit();
        const summary = try hold.extract(io, gpa, tmp.dir, .{ .any = &any }, .{});
        try std.testing.expectEqual(@as(u64, 2), summary.files);
        var buf: [8]u8 = undefined;
        try std.testing.expectEqualStrings("two", try tmp.dir.readFile(io, "p/b", &buf));
    }
    var any: hold.Any = undefined;
    try any.open(io, gpa, .{ .memory = bytes }, .{ .decoded = .fromRaw(1024) });
    defer any.deinit();
    try std.testing.expectError(error.LimitExceeded, hold.extract(io, gpa, tmp.dir, .{ .any = &any }, .{}));
}

test "memory running out while an archive is opened by its content is told, and nothing leaks" {
    const plain = try tarOf("two");
    defer gpa.free(plain);
    const zip = try zipOf();
    defer gpa.free(zip);
    const Run = struct {
        fn run(failing: std.mem.Allocator, bytes: []const u8) !void {
            var any: hold.Any = undefined;
            try any.open(io, failing, .{ .memory = bytes }, .{});
            defer any.deinit();
            try std.testing.expect(try readAll(&any) != 0);
        }
    };
    try std.testing.checkAllAllocationFailures(gpa, Run.run, .{zip});
    for (wrappers) |how| {
        const bytes = try compressed(how, plain);
        defer gpa.free(bytes);
        try std.testing.checkAllAllocationFailures(gpa, Run.run, .{bytes});
    }
}

fn fuzzed(_: void, smith: *std.testing.Smith) !void {
    var bytes: [4096]u8 = undefined;
    const n = smith.slice(&bytes);
    // Refused or read: within its bounds, and never a crash.
    _ = openRead(.{ .memory = bytes[0..n] }, .{ .limits = .{ .window = .literal("9MiB"), .entry = .literal("1MiB") }, .decoded = .literal("1MiB") }) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return,
    };
}

test "fuzz_test: archives opened by their content" {
    try std.testing.fuzz({}, fuzzed, .{ .corpus = &.{
        "PK\x05\x06" ++ @as([18]u8, @splat(0)),
        "BZh9\x17\x72\x45\x38\x50\x90\x00\x00\x00\x00",
        &@as([1024]u8, @splat(0)),
    } });
}
