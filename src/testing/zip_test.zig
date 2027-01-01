const std = @import("std");
const aegis = @import("aegis");
const hold = @import("../hold.zig");
const FailsAt = @import("FailsAt.zig");

fn readAll(gpa: std.mem.Allocator, archive: *hold.zip.Archive, record: hold.zip.Record) ![]u8 {
    var c: hold.zip.Archive.Contents = undefined;
    try archive.contents(&c, record, &.{}, .{});
    defer c.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    _ = try c.reader().streamRemaining(&out.writer);
    return out.toOwnedSlice();
}

/// The stored bytes of `record`'s entry in the archive `bytes`.
fn storedBytes(bytes: []u8, record: hold.zip.Record) []u8 {
    const at: usize = @intCast(record.offset);
    const name_len: usize = std.mem.readInt(u16, bytes[at + 26 ..][0..2], .little);
    const extra_len: usize = std.mem.readInt(u16, bytes[at + 28 ..][0..2], .little);
    return bytes[at + 30 + name_len + extra_len ..][0..@intCast(record.compressed)];
}

/// `plain` compressed by `method`, as an entry stores it.
fn compress(gpa: std.mem.Allocator, method: hold.zip.Method, plain: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "a" }, .method = method }, plain);
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    return gpa.dupe(u8, storedBytes(out.written(), archive.find("a").?));
}

/// An archive of one AE-2 entry "a", AES-256 under the password `hold`:
/// `compressed` by `method`, `size` bytes of contents.
fn encryptedZip(gpa: std.mem.Allocator, method: hold.zip.Method, compressed: []const u8, size: u64) ![]u8 {
    const HmacSha1 = std.crypto.auth.hmac.HmacSha1;
    const Aes256 = std.crypto.core.aes.Aes256;
    // Salt, verifier, ciphertext, MAC.
    const stored = try gpa.alloc(u8, 16 + 2 + compressed.len + 10);
    defer gpa.free(stored);
    @memset(stored[0..16], 7);
    var keys: [32 + 32 + 2]u8 = undefined;
    try std.crypto.pwhash.pbkdf2(&keys, "hold", stored[0..16], 1000, HmacSha1);
    stored[16..18].* = keys[64..66].*;
    const cipher: std.crypto.core.aes.AesEncryptCtx(Aes256) = .init(keys[0..32].*);
    const body = stored[18..][0..compressed.len];
    var keystream: [16]u8 = undefined;
    for (body, compressed, 0..) |*b, c, i| {
        if (i % 16 == 0) {
            var counter: [16]u8 = undefined;
            std.mem.writeInt(u128, &counter, i / 16 + 1, .little);
            cipher.encrypt(&keystream, &counter);
        }
        b.* = c ^ keystream[i % 16];
    }
    var mac: [HmacSha1.mac_length]u8 = undefined;
    HmacSha1.create(&mac, body, keys[32..64]);
    @memcpy(stored[18 + compressed.len ..], mac[0..10]);

    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const field = [_]u8{ 0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, @intCast(@backingInt(method)), 0 };
    const w = try zw.beginRaw(.{ .entry = .{ .name = "a" }, .method = .aes, .extra = &field }, .{ .crc = 0, .size = size, .compressed = stored.len });
    try w.writeAll(stored);
    try zw.end();
    try zw.finish("");
    const bytes = try out.toOwnedSlice();
    // The encrypted flag, in the local header and in the record.
    bytes[6] |= 1;
    bytes[std.mem.findLast(u8, bytes, "PK\x01\x02").? + 8] |= 1;
    return bytes;
}

test "a name without the UTF-8 flag: an MS-DOS host's code page 437 decoded, another host's bytes kept" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const t: std.Io.Timestamp = hold.Entry.seconds(1_600_000_000);
    // "Grüße" in code page 437, from MS-DOS and from Unix (a KOI8-R name
    // there would be the same bytes), and UTF-8 with no flag.
    try zw.add(.{ .entry = .{ .name = "Gr\x81\xe1e.txt", .mtime = t }, .made_by = 0x0014, .utf8 = false }, "dos");
    try zw.add(.{ .entry = .{ .name = "Gr\x81\xe1e.txt", .mtime = t }, .made_by = 0x031e, .utf8 = false }, "unix");
    try zw.add(.{ .entry = .{ .name = "Gr\u{fc}\u{df}e.txt", .mtime = t }, .made_by = 0x0014, .utf8 = false }, "utf8");
    try zw.finish("");

    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    var it = archive.iterate();
    const dos = it.next().?;
    try std.testing.expectEqualStrings("Gr\u{fc}\u{df}e.txt", dos.entry.name);
    try std.testing.expectEqual(hold.Entry.Encoding.utf8, dos.entry.encoding);
    try std.testing.expectEqualStrings("Gr\x81\xe1e.txt", dos.raw_name);
    const unix = it.next().?;
    try std.testing.expectEqualStrings("Gr\x81\xe1e.txt", unix.entry.name);
    try std.testing.expectEqual(hold.Entry.Encoding.unspecified, unix.entry.encoding);
    const utf8 = it.next().?;
    try std.testing.expectEqualStrings("Gr\u{fc}\u{df}e.txt", utf8.entry.name);
    try std.testing.expectEqual(hold.Entry.Encoding.utf8, utf8.entry.encoding);
    try std.testing.expect(archive.find("Gr\u{fc}\u{df}e.txt") != null);

    // Read forward, no record names a host: the bytes are kept.
    var in: std.Io.Reader = .fixed(out.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    const first = (try st.next()).?;
    try std.testing.expectEqualStrings("Gr\x81\xe1e.txt", first.entry.name);
    try std.testing.expectEqual(hold.Entry.Encoding.unspecified, first.entry.encoding);
}

test "a zip round-trips through every method warp has, streamed and in memory" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const t: std.Io.Timestamp = hold.Entry.seconds(1_600_000_000);
    try zw.add(.{ .entry = .{ .name = "a.txt", .mtime = t } }, "hello hello hello hello");
    try zw.add(.{ .entry = .{ .name = "s.txt", .mtime = t }, .method = .stored }, "stored");
    try zw.add(.{ .entry = .{ .name = "z.txt", .mtime = t }, .method = .zstd }, "zstd zstd zstd zstd");
    try zw.add(.{ .entry = .{ .name = "dir/", .kind = .directory, .mtime = t } }, "");
    try zw.add(.{ .entry = .{ .name = "link", .kind = .symlink, .link = "a.txt", .mtime = t } }, "");
    const w = try zw.begin(.{ .entry = .{ .name = "streamed.bin", .mtime = t } });
    for (0..100) |i| try w.print("line {d}\n", .{i});
    try zw.end();
    const z = try zw.begin(.{ .entry = .{ .name = "streamed.zst", .mtime = t }, .method = .zstd, .zip64 = .always });
    try z.writeAll("zstd streamed");
    try zw.end();
    try zw.add(.{ .entry = .{ .name = "d\u{e9}.txt", .mtime = t } }, "unicode");
    try zw.finish("comment");

    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(u64, 8), archive.len());
    try std.testing.expectEqualStrings("comment", archive.comment);
    const expect = [_]struct { name: []const u8, kind: hold.Entry.Kind, contents: []const u8 }{
        .{ .name = "a.txt", .kind = .file, .contents = "hello hello hello hello" },
        .{ .name = "s.txt", .kind = .file, .contents = "stored" },
        .{ .name = "z.txt", .kind = .file, .contents = "zstd zstd zstd zstd" },
        .{ .name = "dir/", .kind = .directory, .contents = "" },
        .{ .name = "link", .kind = .symlink, .contents = "a.txt" },
        .{ .name = "streamed.bin", .kind = .file, .contents = "" },
        .{ .name = "streamed.zst", .kind = .file, .contents = "zstd streamed" },
        .{ .name = "d\u{e9}.txt", .kind = .file, .contents = "unicode" },
    };
    var it = archive.iterate();
    var i: usize = 0;
    while (it.next()) |r| : (i += 1) {
        try std.testing.expectEqualStrings(expect[i].name, r.entry.name);
        try std.testing.expectEqual(expect[i].kind, r.entry.kind);
        try std.testing.expectEqual(t.nanoseconds, r.entry.mtime.?.nanoseconds);
        const got = try readAll(gpa, &archive, r);
        defer gpa.free(got);
        if (i == 5) {
            try std.testing.expect(std.mem.startsWith(u8, got, "line 0\nline 1\n"));
        } else try std.testing.expectEqualStrings(expect[i].contents, got);
    }
    try std.testing.expectEqual(hold.Entry.Encoding.utf8, archive.find("d\u{e9}.txt").?.entry.encoding);

    // The same archive read forward.
    var in: std.Io.Reader = .fixed(out.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    var n: usize = 0;
    while (try st.next()) |r| : (n += 1) {
        var sink_buffer: [256]u8 = undefined;
        var sink: std.Io.Writer.Discarding = .init(&sink_buffer);
        _ = st.contents().streamRemaining(&sink.writer) catch |e| {
            std.debug.print("{s}: {any}\n", .{ r.entry.name, st.err() });
            return e;
        };
    }
    try std.testing.expectEqual(@as(usize, 8), n);
}

test "overlapping entries are refused when the archive is opened" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "a" }, .method = .stored }, "aaaa");
    try zw.add(.{ .entry = .{ .name = "b" }, .method = .stored }, "bbbb");
    try zw.finish("");
    // Point the second central record at the first local header: both
    // entries now share the same data, as Fifield's bomb shares it.
    const bytes = out.written();
    const dir = std.mem.findLast(u8, bytes, "PK\x01\x02").?;
    std.mem.writeInt(u32, bytes[dir + 42 ..][0..4], 0, .little);
    var diag: hold.Diagnostic = .{};
    try std.testing.expectError(error.Overlap, hold.zip.Archive.open(gpa, .{ .memory = bytes }, .{ .diagnostic = &diag }));
    try std.testing.expectEqual(hold.Diagnostic.Reason.overlap, diag.reason);
}

test "an NTFS field too short for its reserved bytes holds no time, and the entry reads" {
    const gpa = std.testing.allocator;
    const t: std.Io.Timestamp = hold.Entry.seconds(1_600_000_000);
    for (0..4) |len| {
        var field: [7]u8 = @splat(0);
        field[0] = 0x0a;
        field[2] = @intCast(len);
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
        defer zw.deinit();
        try zw.add(.{ .entry = .{ .name = "a", .mtime = t }, .extended_time = false, .extra = field[0 .. 4 + len] }, "data");
        try zw.finish("");

        var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
        defer archive.deinit();
        // The DOS time stands.
        try std.testing.expectEqual(t.nanoseconds, archive.find("a").?.entry.mtime.?.nanoseconds);

        var in: std.Io.Reader = .fixed(out.written());
        var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
        defer st.deinit();
        try std.testing.expectEqual(t.nanoseconds, (try st.next()).?.entry.mtime.?.nanoseconds);
    }
}

test "an AES entry reads to its end by every method, and stays at it" {
    const gpa = std.testing.allocator;
    var password: aegis.SecretBytes = try .init(gpa, 4);
    defer password.deinit(gpa);
    try password.replace("hold");
    const plain = "sealed contents, sealed contents, sealed contents";
    for ([_]hold.zip.Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        const compressed = try compress(gpa, method, plain);
        defer gpa.free(compressed);
        const bytes = try encryptedZip(gpa, method, compressed, plain.len);
        defer gpa.free(bytes);
        var archive = try hold.zip.Archive.open(gpa, .{ .memory = bytes }, .{});
        defer archive.deinit();
        var c: hold.zip.Archive.Contents = undefined;
        try archive.contents(&c, archive.find("a").?, &.{}, .{ .password = &password });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings(plain, buf[0..try c.reader().readSliceShort(&buf)]);
        for (0..2) |_| try std.testing.expectEqual(@as(usize, 0), try c.reader().readSliceShort(&buf));
    }
}

/// Reads the entry `name` of the archive `bytes` to its end, or fails with
/// what was wrong with it.
fn readEntry(gpa: std.mem.Allocator, bytes: []const u8, name: []const u8) !void {
    var password: aegis.SecretBytes = try .init(gpa, 4);
    defer password.deinit(gpa);
    try password.replace("hold");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = bytes }, .{});
    defer archive.deinit();
    var c: hold.zip.Archive.Contents = undefined;
    try archive.contents(&c, archive.find(name).?, &.{}, .{ .password = &password });
    defer c.deinit();
    var sink_buffer: [256]u8 = undefined;
    var sink: std.Io.Writer.Discarding = .init(&sink_buffer);
    _ = c.reader().streamRemaining(&sink.writer) catch return c.err() orelse error.ReadFailed;
}

test "an AES entry's MAC is checked where its codec ends before it" {
    const gpa = std.testing.allocator;
    // 7-Zip's deflated entry, then a bit of its MAC changed.
    const original = for (@import("testdata").zip) |c| {
        if (std.mem.eql(u8, c.name, "zip/7zz-aes256.zip")) break c.archive;
    } else unreachable; // unreachable: the index has it
    const changed = try gpa.dupe(u8, original);
    defer gpa.free(changed);
    try readEntry(gpa, changed, "text.txt");
    {
        var archive = try hold.zip.Archive.open(gpa, .{ .memory = original }, .{});
        defer archive.deinit();
        const record = archive.find("text.txt").?;
        try std.testing.expectEqual(hold.zip.Method.deflate, record.method);
        const stored = storedBytes(changed, record);
        stored[stored.len - 1] ^= 1;
    }
    try std.testing.expectError(error.AuthenticationFailed, readEntry(gpa, changed, "text.txt"));

    // More after the DEFLATE stream than a reader stages: read through the
    // MAC too, so a bit of it changed is seen.
    const plain = "sealed contents, sealed contents, sealed contents";
    const deflated = try compress(gpa, .deflate, plain);
    defer gpa.free(deflated);
    const longer = try gpa.alloc(u8, deflated.len + 40 * 1024);
    defer gpa.free(longer);
    @memset(longer, 0);
    @memcpy(longer[0..deflated.len], deflated);
    const bytes = try encryptedZip(gpa, .deflate, longer, plain.len);
    defer gpa.free(bytes);
    try readEntry(gpa, bytes, "a");
    bytes[30 * 1024] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, readEntry(gpa, bytes, "a"));
}

test "a zip writer is released after an entry that failed, wherever it did" {
    const gpa = std.testing.allocator;
    const Method = hold.zip.Method;
    // Fewer contents than the header's size.
    for ([_]Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
        defer zw.deinit();
        const w = try zw.begin(.{ .entry = .{ .name = "a" }, .method = method, .size = 10 });
        try w.writeAll("short");
        try std.testing.expectError(error.TooShort, zw.end());
    }
    // An output with room for the 31-byte local header and little more: it
    // fails as the compressed bytes staged last are flushed.
    for ([_]Method{ .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        var space: [33]u8 = undefined;
        var out: std.Io.Writer = .fixed(&space);
        var zw: hold.zip.Writer = .init(gpa, &out, .{});
        defer zw.deinit();
        const w = try zw.begin(.{ .entry = .{ .name = "a" }, .method = method });
        try w.writeAll("contents");
        try std.testing.expectError(error.WriteFailed, zw.end());
    }
    // The same in `add`, with and without an entry before.
    for ([_]Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        for ([_]bool{ false, true }) |before| {
            var space: [256]u8 = undefined;
            var out: std.Io.Writer = .fixed(&space);
            var zw: hold.zip.Writer = .init(gpa, &out, .{});
            defer zw.deinit();
            if (before) {
                const w = try zw.begin(.{ .entry = .{ .name = "b" } });
                try w.writeAll("contents");
                try zw.end();
            }
            var noise: [300]u8 = undefined;
            var prng: std.Random.DefaultPrng = .init(0);
            prng.random().bytes(&noise);
            try std.testing.expectError(error.WriteFailed, zw.add(.{ .entry = .{ .name = "a" }, .method = method }, &noise));
        }
    }
}

test "an LZMA entry is led by its properties, and flagged as ending in a marker" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const plain: [5000]u8 = @splat('a');
    try zw.add(.{ .entry = .{ .name = "a" }, .method = .lzma }, &plain);
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    const record = archive.find("a").?;
    try std.testing.expectEqual(hold.zip.Method.lzma, record.method);
    // General purpose bit 1, and version 6.3 (APPNOTE 4.4.4, 4.4.3.2).
    try std.testing.expect(std.mem.readInt(u16, out.written()[6..8], .little) & 2 != 0);
    try std.testing.expectEqual(@as(u16, 63), record.needed);
    // Five bytes of properties: lc 3, lp 0, pb 2, and a dictionary of 6 KiB,
    // the least of LZMA2's sizes that holds the contents.
    try std.testing.expectEqualSlices(u8, &.{ 5, 0, 0x5d, 0, 0x18, 0, 0 }, storedBytes(out.written(), record)[2..9]);
    try readEntry(gpa, out.written(), "a");
}

test "an entry's local extra fields are read where the central record has others" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const field = "\xfe\xca\x02\x00hi";
    try zw.add(.{ .entry = .{ .name = "a" }, .extra = field, .central_extra = "" }, "data");
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    const record = archive.find("a").?;
    try std.testing.expectEqualStrings("", record.extra);
    var extra: std.ArrayList(u8) = .empty;
    defer extra.deinit(gpa);
    try std.testing.expectEqualStrings(field, (try archive.local(record, &extra)).extra);
}

test "an entry with no memory for its central record writes nothing, and the next one follows the last" {
    const gpa = std.testing.allocator;
    const long: [4000]u8 = @splat('n');
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var failing: std.testing.FailingAllocator = .init(gpa, .{});
    var zw: hold.zip.Writer = .init(failing.allocator(), &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "a" } }, "one");
    const len = out.written().len;
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expectError(error.OutOfMemory, zw.add(.{ .entry = .{ .name = &long }, .method = .stored, .comment = &long }, "two"));
    try std.testing.expectEqual(len, out.written().len);
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    try zw.add(.{ .entry = .{ .name = "c" } }, "three");
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(u64, 2), archive.len());
    var records = archive.iterate();
    try std.testing.expectEqualStrings("a", records.next().?.entry.name);
    try std.testing.expectEqualStrings("c", records.next().?.entry.name);
}

test "an entry whose central extra fields are longer than a record holds writes nothing" {
    const gpa = std.testing.allocator;
    const long: [0x10000]u8 = @splat(0);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    // Alone, and with the modification time the writer adds.
    for ([_][]const u8{ &long, long[0..0xffff] }) |extra| {
        const header: hold.zip.Writer.Header = .{ .entry = .{ .name = "a", .mtime = hold.Entry.seconds(1_600_000_000) }, .central_extra = extra };
        try std.testing.expectError(error.TooLarge, zw.add(header, "data"));
        try std.testing.expectError(error.TooLarge, zw.begin(header));
        try std.testing.expectEqual(@as(usize, 0), out.written().len);
    }
    try zw.add(.{ .entry = .{ .name = "b" } }, "data");
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(u64, 1), archive.len());
    try std.testing.expect(archive.find("b") != null);
}

test "an entry whose method warp has no encoder for writes nothing, and the next one is the first" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try std.testing.expectError(error.UnsupportedMethod, zw.begin(.{ .entry = .{ .name = "a" }, .method = .ppmd }));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
    const w = try zw.begin(.{ .entry = .{ .name = "b" } });
    try w.writeAll("contents");
    try zw.end();
    try zw.finish("");
    var in: std.Io.Reader = .fixed(out.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    try std.testing.expectEqualStrings("b", (try st.next()).?.entry.name);
    try std.testing.expectEqual(null, try st.next());
}

test "an entry that may take no ZIP64 field is refused where its offset needs one" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    // As after 4 GiB of entries.
    zw.offset = 0xffffffff;
    try std.testing.expectError(error.TooLarge, zw.add(.{ .entry = .{ .name = "a" }, .zip64 = .never }, "data"));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
    zw.offset = 0xfffffffe;
    try zw.add(.{ .entry = .{ .name = "a" }, .zip64 = .never }, "data");
}

test "a data descriptor of eight-byte sizes reads without a ZIP64 field in the local header" {
    // What a writer leaves that learns only at the entry's end that a size
    // needs ZIP64; past 4 GiB of contents, `zip.Writer` too.
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const w = try zw.begin(.{ .entry = .{ .name = "a" } });
    try w.writeAll("contents");
    try zw.end();
    const next_at = out.written().len;
    try zw.add(.{ .entry = .{ .name = "b" } }, "data");
    try zw.finish("");
    const bytes = out.written();
    // Signature, CRC-32, and two sizes of four bytes, each made eight.
    const sizes = bytes[next_at - 8 ..][0..8];
    var wide: std.Io.Writer.Allocating = .init(gpa);
    defer wide.deinit();
    try wide.writer.writeAll(bytes[0 .. next_at - 8]);
    for ([_][]const u8{ sizes[0..4], &.{ 0, 0, 0, 0 }, sizes[4..8], &.{ 0, 0, 0, 0 } }) |part| try wide.writer.writeAll(part);
    try wide.writer.writeAll(bytes[next_at..]);

    var in: std.Io.Reader = .fixed(wide.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    try std.testing.expectEqualStrings("a", (try st.next()).?.entry.name);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("contents", buf[0..try st.contents().readSliceShort(&buf)]);
    try std.testing.expectEqualStrings("b", (try st.next()).?.entry.name);
    try std.testing.expectEqual(null, try st.next());
}

test "contents stored as they stream, of a length known before them, have both their sizes in the local header" {
    const gpa = std.testing.allocator;
    const plain = "stored as they are";
    var password: aegis.SecretBytes = try .init(gpa, 4);
    defer password.deinit(gpa);
    try password.replace("hold");
    for ([_]bool{ false, true }) |sealed| for ([_]hold.zip.Writer.Zip64{ .auto, .always }) |zip64| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
        defer zw.deinit();
        const w = try zw.begin(.{ .entry = .{ .name = "a" }, .method = .stored, .size = plain.len, .zip64 = zip64, .encryption = if (sealed) .{ .password = &password, .strength = .aes256, .io = std.testing.io } else null });
        try w.writeAll(plain);
        try zw.end();
        const local = out.written();
        // AES-256 puts a salt of 16 bytes and a verifier of 2 before them, and a MAC of 10 after.
        const in_archive: u64 = plain.len + @as(u64, if (sealed) 28 else 0);
        if (zip64 == .always) {
            const extra = local[30 + "a".len + 4 ..];
            try std.testing.expectEqual(plain.len, std.mem.readInt(u64, extra[0..8], .little));
            try std.testing.expectEqual(in_archive, std.mem.readInt(u64, extra[8..16], .little));
        } else {
            try std.testing.expectEqual(in_archive, std.mem.readInt(u32, local[18..22], .little));
            try std.testing.expectEqual(plain.len, std.mem.readInt(u32, local[22..26], .little));
        }
    };
}

test "a zip is read forward from an input with no buffer, sizes in descriptors too" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const plain = "contents, contents, contents";
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    for ([_]hold.zip.Method{ .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        const w = try zw.begin(.{ .entry = .{ .name = "a" }, .method = method });
        try w.writeAll(plain);
        try zw.end();
        try zw.add(.{ .entry = .{ .name = "b" }, .method = method }, plain);
    }
    try zw.finish("");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.zip", .data = out.written() });
    const file = try tmp.dir.openFile(io, "a.zip", .{});
    defer file.close(io);
    var buffer: [16]u8 = undefined;
    for ([_][]u8{ &.{}, &buffer }) |input_buffer| {
        var fr = file.reader(io, input_buffer);
        var st: hold.zip.Stream = .init(gpa, &fr.interface, &.{}, .{});
        defer st.deinit();
        for ("ababababab") |name| {
            const e = (try st.next()).?;
            try std.testing.expectEqualStrings(&.{name}, e.entry.name);
            var buf: [64]u8 = undefined;
            try std.testing.expectEqualStrings(plain, buf[0..try st.contents().readSliceShort(&buf)]);
        }
        try std.testing.expectEqual(null, try st.next());
    }
}

test "contents read forward fill a buffer of just their size, and none for an empty entry" {
    const gpa = std.testing.allocator;
    const plain = "contents, contents, contents";
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    for ([_]hold.zip.Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| try zw.add(.{ .entry = .{ .name = "a" }, .method = method }, plain);
    try zw.add(.{ .entry = .{ .name = "a" } }, "");
    // Its size known only after it.
    for ([_]hold.zip.Method{ .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        const w = try zw.begin(.{ .entry = .{ .name = "a" }, .method = method });
        try w.writeAll(plain);
        try zw.end();
    }
    try zw.finish("");

    var in: std.Io.Reader = .fixed(out.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    for ([_][]const u8{ plain, plain, plain, plain, plain, plain, "", plain, plain, plain, plain, plain }) |want| {
        _ = (try st.next()).?;
        var buf: [plain.len]u8 = undefined;
        var w: std.Io.Writer = .fixed(buf[0..want.len]);
        try std.testing.expectEqual(want.len, try st.contents().streamRemaining(&w));
        try std.testing.expectEqualStrings(want, w.buffered());
    }
    try std.testing.expectEqual(null, try st.next());

    // One byte short of the contents, the buffer is what fails.
    in = .fixed(out.written());
    var again: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer again.deinit();
    _ = (try again.next()).?;
    var buf: [plain.len - 1]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try std.testing.expectError(error.WriteFailed, again.contents().streamRemaining(&w));
}

test "an entry whose compressed size runs past its stream's end is passed over whole, read forward" {
    const gpa = std.testing.allocator;
    const plain = "contents, contents, contents";
    const deflated = try compress(gpa, .deflate, plain);
    defer gpa.free(deflated);
    // More after the DEFLATE stream than the reader stages.
    const longer = try gpa.alloc(u8, deflated.len + 40 * 1024);
    defer gpa.free(longer);
    @memset(longer, 0);
    @memcpy(longer[0..deflated.len], deflated);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const w = try zw.beginRaw(.{ .entry = .{ .name = "a" } }, .{ .crc = @import("warp").crc32(0, plain), .size = plain.len, .compressed = longer.len });
    try w.writeAll(longer);
    try zw.end();
    try zw.add(.{ .entry = .{ .name = "b" } }, "data");
    try zw.finish("");

    var in: std.Io.Reader = .fixed(out.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    try std.testing.expectEqualStrings("a", (try st.next()).?.entry.name);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings(plain, buf[0..try st.contents().readSliceShort(&buf)]);
    try std.testing.expectEqualStrings("b", (try st.next()).?.entry.name);
    try std.testing.expectEqual(null, try st.next());
}

test "contents whose input failed stay a failed read, at their end and inside them" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    // Its sizes and CRC after it, in a data descriptor.
    const w = try zw.begin(.{ .entry = .{ .name = "a" }, .method = .deflate });
    try w.writeAll("contents before a descriptor");
    try zw.end();
    try zw.finish("");
    const bytes = out.written();
    // The central directory follows the descriptor, whose last bytes these are.
    const descriptor_end = std.mem.findLast(u8, bytes, "PK\x01\x02").?;
    const extra_len: usize = std.mem.readInt(u16, bytes[28..30], .little);
    for ([_]usize{ descriptor_end - 3, 30 + "a".len + extra_len + 5 }) |at| {
        var buffer: [64]u8 = undefined;
        var in: FailsAt = .init(bytes, at, &buffer);
        var st: hold.zip.Stream = .init(gpa, &in.interface, &.{}, .{});
        defer st.deinit();
        _ = (try st.next()).?;
        var got: [64]u8 = undefined;
        for (0..2) |_| {
            try std.testing.expectError(error.ReadFailed, st.contents().readSliceShort(&got));
            try std.testing.expectEqual(null, st.err());
        }
        for (0..2) |_| try std.testing.expectError(error.ReadFailed, st.next());
    }
}

test "an AES entry of two bytes that was changed says so, by every method" {
    const gpa = std.testing.allocator;
    for ([_]hold.zip.Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        const compressed = try compress(gpa, method, "hi");
        defer gpa.free(compressed);
        // Shorter than the longest frame header, all of which is looked for.
        if (method == .zstd) try std.testing.expect(compressed.len < 18);
        for ([_]usize{ 0, compressed.len - 1 }) |at| {
            const bytes = try encryptedZip(gpa, method, compressed, "hi".len);
            defer gpa.free(bytes);
            {
                var archive = try hold.zip.Archive.open(gpa, .{ .memory = bytes }, .{});
                defer archive.deinit();
                // Behind the salt and the verifier.
                storedBytes(bytes, archive.find("a").?)[16 + 2 + at] ^= 1;
            }
            const changed = readEntry(gpa, bytes, "a");
            switch (method) {
                .stored, .zstd => try std.testing.expectError(error.AuthenticationFailed, changed),
                // Their codec may find it first.
                else => if (changed) |_| return error.TestUnexpectedResult else |e| try std.testing.expect(e != error.ReadFailed),
            }
        }
    }
}

test "a zip read forward that ends inside a short entry is truncated, by every method" {
    const gpa = std.testing.allocator;
    for ([_]hold.zip.Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
        defer zw.deinit();
        try zw.add(.{ .entry = .{ .name = "a" }, .method = method }, "hi");
        try zw.finish("");
        const data_end = std.mem.findLast(u8, out.written(), "PK\x01\x02").?;
        var in: std.Io.Reader = .fixed(out.written()[0 .. data_end - 1]);
        var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
        defer st.deinit();
        var got: [8]u8 = undefined;
        if (st.next()) |_| {
            try std.testing.expectError(error.ReadFailed, st.contents().readSliceShort(&got));
            try std.testing.expectEqual(error.Truncated, st.err().?);
        } else |e| try std.testing.expectEqual(error.Truncated, e);
    }
}

test "an entry's bytes are read as the archive holds them, from memory and from a file" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const plain = "contents, contents, contents";
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    for ([_]hold.zip.Method{ .stored, .deflate, .zstd, .lzma, .xz, .bzip2 }) |method| try zw.add(.{ .entry = .{ .name = "a" }, .method = method }, plain);
    try zw.add(.{ .entry = .{ .name = "none" } }, "");
    try zw.finish("");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.zip", .data = out.written() });
    const file = try tmp.dir.openFile(io, "a.zip", .{});
    defer file.close(io);
    var file_buffer: [64]u8 = undefined;
    var fr = file.reader(io, &file_buffer);
    for ([_]hold.zip.Archive.Source{ .{ .memory = out.written() }, .{ .file = &fr } }) |source| {
        var archive = try hold.zip.Archive.open(gpa, source, .{});
        defer archive.deinit();
        var it = archive.iterate();
        while (it.next()) |record| {
            var raw: hold.zip.Archive.Raw = undefined;
            var buffer: [16]u8 = undefined;
            try archive.raw(&raw, record, &buffer);
            const got = try raw.reader().allocRemaining(gpa, .unlimited);
            defer gpa.free(got);
            try std.testing.expectEqualSlices(u8, storedBytes(out.written(), record), got);
            try std.testing.expectEqual(null, raw.err());
        }
    }
}

test "a copied entry keeps its header's fields, and one renamed no field of the old name" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var password: aegis.SecretBytes = try .init(gpa, 4);
    defer password.deinit(gpa);
    try password.replace("hold");
    // The Unicode path of an entry named "caf_", a field of no reader's, and
    // two bytes of padding.
    var path: [4 + 5 + 5]u8 = undefined;
    std.mem.writeInt(u16, path[0..2], 0x7075, .little);
    std.mem.writeInt(u16, path[2..4], 10, .little);
    path[4] = 1;
    std.mem.writeInt(u32, path[5..9], @import("warp").crc32(0, "caf_"), .little);
    path[9..14].* = "caf\u{e9}".*;
    const other = "\x34\x12\x03\x00abc";
    const joined = path ++ other.* ++ [_]u8{ 0, 0 };
    const extra: []const u8 = &joined;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const w = try zw.begin(.{
        .entry = .{ .name = "caf_", .mode = 0o600 },
        .made_by = 0x0a3f,
        // Later than any method here asks for.
        .needed = 63,
        .internal = 1,
        .dos = .{ .date = 0x5021, .time = 0x1234 },
        .extra = extra,
        .central_extra = other,
        .comment = "a comment",
        .encryption = .{ .password = &password, .io = io },
    });
    try w.writeAll("sealed contents, sealed contents");
    try zw.end();
    try zw.add(.{ .entry = .{ .name = "caf_" }, .extra = extra, .zip64 = .always }, "plain");
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();

    var copied: std.Io.Writer.Allocating = .init(gpa);
    defer copied.deinit();
    var cw: hold.zip.Writer = .init(gpa, &copied.writer, .{});
    defer cw.deinit();
    var it = archive.iterate();
    const sealed = it.next().?;
    const plain = it.next().?;
    try cw.copy(&archive, sealed, .{});
    try cw.copy(&archive, plain, .{});
    try cw.copy(&archive, plain, .{ .name = "\u{e9}t\u{e9}" });
    try cw.finish("");
    var again = try hold.zip.Archive.open(gpa, .{ .memory = copied.written() }, .{});
    defer again.deinit();
    var records = again.iterate();

    const first = records.next().?;
    inline for (.{ "method", "flags", "crc", "compressed", "made_by", "needed", "internal", "external", "dos_date", "dos_time", "encryption" }) |field|
        try std.testing.expectEqual(@field(sealed, field), @field(first, field));
    inline for (.{ "raw_name", "extra", "comment" }) |field| try std.testing.expectEqualStrings(@field(sealed, field), @field(first, field));
    var c: hold.zip.Archive.Contents = undefined;
    try again.contents(&c, first, &.{}, .{ .password = &password });
    defer c.deinit();
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("sealed contents, sealed contents", buf[0..try c.reader().readSliceShort(&buf)]);

    // ZIP64's field is of an archive and an entry that need it.
    const second = records.next().?;
    try std.testing.expectEqualStrings("caf\u{e9}", second.entry.name);
    try std.testing.expectEqualStrings(extra, second.extra);
    var local_extra: std.ArrayList(u8) = .empty;
    defer local_extra.deinit(gpa);
    try std.testing.expectEqualStrings(extra, (try again.local(second, &local_extra)).extra);

    const third = records.next().?;
    try std.testing.expectEqualStrings("\u{e9}t\u{e9}", third.entry.name);
    try std.testing.expectEqualStrings(other ++ "\x00\x00", third.extra);
    try std.testing.expect(third.flags & (1 << 11) != 0);
    try std.testing.expectEqual(null, records.next());
}

test "an entry with its sizes after it is copied so, and one renamed in ASCII is no longer said to be UTF-8" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const w = try zw.begin(.{ .entry = .{ .name = "\u{e9}t\u{e9}" } });
    try w.writeAll("contents, contents");
    try zw.end();
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    const old = archive.find("\u{e9}t\u{e9}").?;
    var copied: std.Io.Writer.Allocating = .init(gpa);
    defer copied.deinit();
    var cw: hold.zip.Writer = .init(gpa, &copied.writer, .{});
    defer cw.deinit();
    try cw.copy(&archive, old, .{});
    try cw.copy(&archive, old, .{ .name = "summer" });
    try cw.finish("");
    var again = try hold.zip.Archive.open(gpa, .{ .memory = copied.written() }, .{});
    defer again.deinit();
    try std.testing.expectEqual(old.flags, again.find("\u{e9}t\u{e9}").?.flags);
    try std.testing.expectEqual(old.flags & ~@as(u16, 1 << 11), again.find("summer").?.flags);
    // Forward, each entry ends where its descriptor does.
    var in: std.Io.Reader = .fixed(copied.written());
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    for ([_][]const u8{ "\u{e9}t\u{e9}", "summer" }) |name| {
        try std.testing.expectEqualStrings(name, (try st.next()).?.entry.name);
        var buf: [32]u8 = undefined;
        try std.testing.expectEqualStrings("contents, contents", buf[0..try st.contents().readSliceShort(&buf)]);
    }
    try std.testing.expectEqual(null, try st.next());
}

test "an entry whose local header disagrees is not copied, and the next one is" {
    const gpa = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    try zw.add(.{ .entry = .{ .name = "a" }, .method = .stored }, "one");
    try zw.add(.{ .entry = .{ .name = "b" }, .method = .stored }, "two");
    try zw.finish("");
    // The first local header's method.
    out.written()[8] = 8;
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    var copied: std.Io.Writer.Allocating = .init(gpa);
    defer copied.deinit();
    var cw: hold.zip.Writer = .init(gpa, &copied.writer, .{});
    defer cw.deinit();
    try std.testing.expectError(error.Invalid, cw.copy(&archive, archive.find("a").?, .{}));
    try std.testing.expectEqual(@as(usize, 0), copied.written().len);
    try cw.copy(&archive, archive.find("b").?, .{});
    const w = try cw.begin(.{ .entry = .{ .name = "c" } });
    try std.testing.expectError(error.EntryOpen, cw.copy(&archive, archive.find("b").?, .{}));
    try w.writeAll("three");
    try cw.end();
    try cw.finish("");
    try readEntry(gpa, copied.written(), "b");
    try readEntry(gpa, copied.written(), "c");
}
