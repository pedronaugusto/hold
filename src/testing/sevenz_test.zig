//! 7z read: entries out of order, damage refused, the header's bounds.
const std = @import("std");
const hold = @import("../hold.zig");
const testdata = @import("testdata");
const aegis = @import("aegis");
const shakedown = @import("shakedown");

fn case(name: []const u8) []const u8 {
    for (testdata.sevenz) |c| if (std.mem.eql(u8, c.name, name)) return c.archive;
    unreachable; // unreachable: the tests name cases the index has
}

fn readAll(archive: *hold.sevenz.Archive, item: hold.sevenz.Item, out: []u8) ![]u8 {
    const r = try archive.contents(item, &.{});
    var w: std.Io.Writer = .fixed(out);
    _ = r.streamRemaining(&w) catch return archive.err() orelse error.ReadFailed;
    return w.buffered();
}

test "7z: a solid folder's entries read in any order" {
    const gpa = std.testing.allocator;
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = case("sevenz/7zz-deflate.7z") }, .{});
    defer archive.deinit();
    const items = archive.entries();
    var buf: [64 * 1024]u8 = undefined;
    var first: [64 * 1024]u8 = undefined;
    // Last to first: each entry decodes its folder again up to it.
    var i = items.len;
    while (i > 0) {
        i -= 1;
        const it = items[i];
        if (it.entry.kind != .file) continue;
        const got = try readAll(&archive, it, &buf);
        try std.testing.expectEqual(it.entry.size, got.len);
    }
    // In order, and one entry left half read before the next.
    for (items) |it| {
        if (it.entry.kind != .file or it.entry.size < 10) continue;
        const r = try archive.contents(it, &.{});
        _ = try r.readSliceShort(first[0..5]);
    }
    for (items) |it| {
        if (it.entry.kind != .file) continue;
        _ = try readAll(&archive, it, &buf);
    }
}

test "7z: a changed byte fails its entry's CRC" {
    const gpa = std.testing.allocator;
    const original = case("sevenz/7zz-copy.7z");
    const bytes = try gpa.dupe(u8, original);
    defer gpa.free(bytes);
    // Copy stores the contents as they are: the first packed bytes are
    // the first file's.
    bytes[32] ^= 1;
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{});
    defer archive.deinit();
    var buf: [64 * 1024]u8 = undefined;
    var failed = false;
    for (archive.entries()) |it| {
        if (it.folder == null) continue;
        _ = readAll(&archive, it, &buf) catch |e| {
            try std.testing.expectEqual(error.CrcMismatch, e);
            failed = true;
            break;
        };
    }
    try std.testing.expect(failed);
}

test "7z: a changed header fails its CRC, a cut archive is truncated" {
    const gpa = std.testing.allocator;
    const original = case("sevenz/7zz-deflate.7z");
    const bytes = try gpa.dupe(u8, original);
    defer gpa.free(bytes);
    bytes[bytes.len - 3] ^= 1;
    try std.testing.expectError(error.Corrupt, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{}));
    try std.testing.expectError(error.Truncated, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = original[0 .. original.len - 1] }, .{}));
    try std.testing.expectError(error.Invalid, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = "7z" }, .{}));
}

test "7z: the header's bounds hold" {
    const gpa = std.testing.allocator;
    const bytes = case("sevenz/7zz-deflate.7z");
    try std.testing.expectError(error.LimitExceeded, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{ .limits = .{ .directory = .fromRaw(16) } }));
    try std.testing.expectError(error.LimitExceeded, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{ .limits = .{ .entries = .fromRaw(2) } }));
}

test "7z: an encrypted folder wants the password" {
    const gpa = std.testing.allocator;
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = case("sevenz/7zz-aes-deflate.7z") }, .{});
    defer archive.deinit();
    for (archive.entries()) |it| {
        if (it.folder == null) continue;
        try std.testing.expect(it.encrypted);
        try std.testing.expectError(error.PasswordRequired, archive.contents(it, &.{}));
    }
}

test "7z: a folder opened again takes the key derived before" {
    const gpa = std.testing.allocator;
    var password: aegis.SecretBytes = try .init(gpa, 4);
    defer password.deinit(gpa);
    try password.replace("hold");
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = case("sevenz/7zz-aes-deflate.7z") }, .{ .password = &password });
    defer archive.deinit();
    const first = for (archive.entries()) |it| {
        if (it.folder != null) break it;
    } else unreachable; // unreachable: the case has files with contents
    var out: [64 * 1024]u8 = undefined;
    const got = try readAll(&archive, first, &out);
    try std.testing.expectEqual(first.entry.size, got.len);
    // Changed where the archive keeps it, the key no longer decrypts.
    archive.key.?.secret.exposeMut().* = @splat(0);
    try std.testing.expectError(error.WrongPassword, readAll(&archive, first, &out));
}

test "7z: a cancel while a key is derived ends the call, and the next one derives it whole" {
    const gpa = std.testing.allocator;
    var password: aegis.SecretBytes = try .init(gpa, 4);
    defer password.deinit(gpa);
    try password.replace("hold");
    const fio = try shakedown.FaultIo.init(gpa, std.testing.io, .{});
    defer fio.deinit();
    // The second check for a cancel is past the first rounds. The memory
    // source asks for none of its own.
    const plan = [_]shakedown.IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .checkCancel, .n = 2 } }, .fault = .cancel }};
    var archive = try hold.sevenz.Archive.open(fio.io(), gpa, .{ .memory = case("sevenz/7zz-aes-deflate.7z") }, .{ .password = &password });
    defer archive.deinit();
    const first = for (archive.entries()) |it| {
        if (it.folder != null) break it;
    } else unreachable; // unreachable: the case has files with contents
    try fio.setPlan(&plan);
    try std.testing.expectError(error.Canceled, archive.contents(first, &.{}));
    try std.testing.expectEqual(@as(usize, 1), fio.fired().len);
    var out: [64 * 1024]u8 = undefined;
    const got = try readAll(&archive, first, &out);
    try std.testing.expectEqual(first.entry.size, got.len);
    // An encrypted header's key, as the archive opens.
    try fio.setPlan(&plan);
    try std.testing.expectError(error.Canceled, hold.sevenz.Archive.open(fio.io(), gpa, .{ .memory = case("sevenz/7zz-aes-header.7z") }, .{ .password = &password }));
}

/// One copied file "a" holding "abc", its header written by hand: the
/// fuzz target's seed.
const hand_header = "\x01\x04\x06\x00\x01\x09\x03\x00\x07\x0b\x01\x00\x01\x01\x00\x0c\x03\x00\x08\x0a\x01\xc2\x41\x24\x35\x00\x00\x05\x01\x11\x05\x00\x61\x00\x00\x00\x00\x00";

/// A 7z of `contents`, its packed streams one after another, then `header`.
fn sevenzOf(gpa: std.mem.Allocator, contents: []const u8, header: []const u8) ![]u8 {
    const crc32 = @import("warp").crc32;
    const bytes = try gpa.alloc(u8, 32 + contents.len + header.len);
    @memcpy(bytes[0..6], "7z\xbc\xaf\x27\x1c");
    bytes[6] = 0;
    bytes[7] = 4;
    std.mem.writeInt(u64, bytes[12..20], contents.len, .little);
    std.mem.writeInt(u64, bytes[20..28], header.len, .little);
    std.mem.writeInt(u32, bytes[28..32], crc32(0, header), .little);
    std.mem.writeInt(u32, bytes[8..12], crc32(0, bytes[12..32]), .little);
    @memcpy(bytes[32..][0..contents.len], contents);
    @memcpy(bytes[32 + contents.len ..], header);
    return bytes;
}

test "7z: a header written by hand reads" {
    const gpa = std.testing.allocator;
    const bytes = try sevenzOf(gpa, "abc", hand_header);
    defer gpa.free(bytes);
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{});
    defer archive.deinit();
    try std.testing.expectEqual(@as(usize, 1), archive.entries().len);
    const item = archive.entries()[0];
    try std.testing.expectEqualStrings("a", item.entry.name);
    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("abc", try readAll(&archive, item, &buf));
}

test "7z: BCJ2 reads its four packed streams side by side, from memory and from a file" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const bytes = case("sevenz/7zz-bcj2.7z");
    var from_memory = try hold.sevenz.Archive.open(io, gpa, .{ .memory = bytes }, .{});
    defer from_memory.deinit();
    var want: [32 * 1024]u8 = undefined;
    const plain = try readAll(&from_memory, from_memory.entries()[0], &want);
    try std.testing.expectEqual(@as(usize, 27328), plain.len);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "bcj2.7z", .data = bytes });
    const file = try tmp.dir.openFile(io, "bcj2.7z", .{});
    defer file.close(io);
    var file_buffer: [4096]u8 = undefined;
    var fr = file.reader(io, &file_buffer);
    var from_file = try hold.sevenz.Archive.open(io, gpa, .{ .file = &fr }, .{});
    defer from_file.deinit();
    var got: [32 * 1024]u8 = undefined;
    try std.testing.expectEqualSlices(u8, plain, try readAll(&from_file, from_file.entries()[0], &got));
}

test "7z: a changed BCJ2 call stream fails its entry as corrupt" {
    const gpa = std.testing.allocator;
    // libarchive's copy_1: BCJ2 over stored streams, packed in the order
    // main (24,220 bytes), call (1,132), jump, range. The call stream
    // zeroed, the calls' targets decode wrong, the bytes after them read
    // as other opcodes, and the code asks for more targets than there are.
    const bytes = try gpa.dupe(u8, case("libarchive/7zip_bcj2_copy_1.7z"));
    defer gpa.free(bytes);
    @memset(bytes[32 + 24220 ..][0..1132], 0);
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{});
    defer archive.deinit();
    var out: [32 * 1024]u8 = undefined;
    try std.testing.expectError(error.CorruptStream, readAll(&archive, archive.entries()[0], &out));
}

test "7z: an entry past others that fail to decode is Corrupt, and err says how they failed" {
    const gpa = std.testing.allocator;
    var password: aegis.SecretBytes = try .init(gpa, 5);
    defer password.deinit(gpa);
    try password.replace("wrong");
    var diagnostic: hold.Diagnostic = .{};
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = case("sevenz/7zz-aes-deflate.7z") }, .{ .password = &password, .diagnostic = &diagnostic });
    defer archive.deinit();
    // The last of the folder's five.
    var last: ?hold.sevenz.Item = null;
    for (archive.entries()) |it| {
        if (it.folder != null) last = it;
    }
    try std.testing.expectEqual(@as(u32, 4), last.?.stream);
    try std.testing.expectError(error.Corrupt, archive.contents(last.?, &.{}));
    try std.testing.expectEqual(hold.Diagnostic.Reason.codec, diagnostic.reason);
    try std.testing.expectEqual(@as(?hold.sevenz.Archive.Error, error.WrongPassword), archive.err());
}

test "7z: an input that fails before the entry asked for is ReadFailed, and the entry reads after it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.7z", .data = case("sevenz/7zz-deflate.7z") });
    const file = try tmp.dir.openFile(io, "a.7z", .{});
    defer file.close(io);
    const fio = try shakedown.FaultIo.init(gpa, io, .{});
    defer fio.deinit();
    var file_buffer: [4096]u8 = undefined;
    var fr = file.reader(fio.io(), &file_buffer);
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .file = &fr }, .{});
    defer archive.deinit();
    var last: ?hold.sevenz.Item = null;
    for (archive.entries()) |it| {
        if (it.folder != null) last = it;
    }
    try std.testing.expect(last.?.stream != 0);
    // The second read of the packed stream: its decoder is made, and the
    // entries before the last are being passed over.
    try fio.setPlan(&.{.{ .at = .{ .nth = .{ .call = .fileReadPositional, .n = 2 } }, .fault = .{ .fail = error.InputOutput } }});
    try std.testing.expectError(error.ReadFailed, archive.contents(last.?, &.{}));
    try std.testing.expectEqual(@as(usize, 1), fio.fired().len);
    try std.testing.expectEqual(@as(?hold.sevenz.Archive.Error, null), archive.err());
    var out: [64 * 1024]u8 = undefined;
    const got = try readAll(&archive, last.?, &out);
    try std.testing.expectEqual(last.?.entry.size, got.len);
}

test "7z: an entry reads after one whose input failed part of the way" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    // A folder of two stored entries, "a" of 65,536 bytes and "b" of three.
    const header = "\x01\x04\x06\x00\x01\x09\xc1\x03\x00\x00\x07\x0b\x01\x00\x01\x01\x00\x0c\xc1\x03\x00\x00" ++
        "\x08\x0d\x02\x09\xc1\x00\x00\x00\x00\x05\x02\x11\x09\x00\x61\x00\x00\x00\x62\x00\x00\x00\x00\x00";
    const contents = try gpa.alloc(u8, 65536 + 3);
    defer gpa.free(contents);
    @memset(contents, 'x');
    contents[65536..][0..3].* = "abc".*;
    const bytes = try sevenzOf(gpa, contents, header);
    defer gpa.free(bytes);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.7z", .data = bytes });
    const file = try tmp.dir.openFile(io, "a.7z", .{});
    defer file.close(io);
    const fio = try shakedown.FaultIo.init(gpa, io, .{});
    defer fio.deinit();
    var file_buffer: [4096]u8 = undefined;
    var fr = file.reader(fio.io(), &file_buffer);
    var archive = try hold.sevenz.Archive.open(io, gpa, .{ .file = &fr }, .{});
    defer archive.deinit();
    // The second read of the packed stream is within "a", whose reads of 251
    // bytes end inside what the first one gave.
    try fio.setPlan(&.{.{ .at = .{ .nth = .{ .call = .fileReadPositional, .n = 2 } }, .fault = .{ .fail = error.InputOutput } }});
    const a = try archive.contents(archive.entries()[0], &.{});
    var sink_buffer: [251]u8 = undefined;
    var sink: std.Io.Writer.Discarding = .init(&sink_buffer);
    try std.testing.expectError(error.ReadFailed, a.streamRemaining(&sink.writer));
    try std.testing.expectEqual(@as(usize, 1), fio.fired().len);
    try std.testing.expectEqual(@as(?hold.sevenz.Archive.Error, null), archive.err());
    var out: [8]u8 = undefined;
    try std.testing.expectEqualStrings("abc", try readAll(&archive, archive.entries()[1], &out));
}

/// Opens the 7z of `contents` and `header`, at most `entries` allowed.
fn openHand(contents: []const u8, header: []const u8, entries: u64) !void {
    const gpa = std.testing.allocator;
    const bytes = try sevenzOf(gpa, contents, header);
    defer gpa.free(bytes);
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{ .limits = .{ .entries = .fromRaw(entries) } });
    archive.deinit();
}

test "7z: a header's folders, substreams, packed streams and coders are held to the bound on entries" {
    // Five folders of a copied byte each, and no files.
    const copy = "\x01\x01\x00";
    const folders = "\x01\x04\x06\x00\x05\x09\x01\x01\x01\x01\x01\x00\x07\x0b\x05\x00" ++ copy ++ copy ++ copy ++ copy ++ copy ++ "\x0c\x01\x01\x01\x01\x01\x00\x00\x00";
    try openHand("abcde", folders, 5);
    try std.testing.expectError(error.LimitExceeded, openHand("abcde", folders, 4));
    // One folder of five substreams.
    const substreams = "\x01\x04\x06\x00\x01\x09\x05\x00\x07\x0b\x01\x00" ++ copy ++ "\x0c\x05\x00\x08\x0d\x05\x09\x01\x01\x01\x01\x00\x00\x00";
    try openHand("abcde", substreams, 5);
    try std.testing.expectError(error.LimitExceeded, openHand("abcde", substreams, 4));
    // Two folders of twenty copies in a chain, eight coders to an entry.
    const chain = comptime blk: {
        var f: []const u8 = "\x14";
        for (0..20) |_| f = f ++ "\x01\x00";
        for (0..19) |k| f = f ++ &[_]u8{ k, k + 1 };
        break :blk f;
    };
    const ones: [40]u8 = @splat(1);
    const coders = "\x01\x04\x06\x00\x02\x09\x01\x01\x00\x07\x0b\x02\x00" ++ chain ++ chain ++ "\x0c" ++ ones ++ "\x00\x00\x00";
    try openHand("ab", coders, 5);
    try std.testing.expectError(error.LimitExceeded, openHand("ab", coders, 4));
    // Forty packed streams, refused before their sizes are read.
    try std.testing.expectError(error.LimitExceeded, openHand("", "\x01\x04\x06\x00\x28\x09" ++ ones, 4));
}

test "7z: a folder's streams are held to 7-Zip's bound, of all its coders together" {
    // Copy coders of `n` in-streams and `n` out-streams each, every
    // out-stream but the last bound to the in-stream of its number.
    const folderOf = struct {
        fn of(comptime coders: u8, comptime n: u8) []const u8 {
            return comptime blk: {
                var f: []const u8 = "\x01\x04\x06\x00\x01\x09\x01\x00\x07\x0b\x01\x00" ++ &[_]u8{coders};
                for (0..coders) |_| f = f ++ &[_]u8{ 0x11, 0x00, n, n };
                const outs = coders * n;
                for (0..outs - 1) |i| f = f ++ &[_]u8{ i, i };
                const sizes: [outs]u8 = @splat(1);
                break :blk f ++ "\x0c" ++ sizes ++ "\x00\x00\x00";
            };
        }
    }.of;
    try openHand("a", folderOf(2, 32), 1 << 20);
    try std.testing.expectError(error.Invalid, openHand("a", folderOf(2, 33), 1 << 20));
}

test "7z: a header record given twice is refused, but for those passed over" {
    // `hand_header`, its records apart.
    const streams = "\x01\x04\x06\x00\x01\x09\x03\x00\x07\x0b\x01\x00\x01\x01\x00\x0c\x03\x00\x08";
    const crc = "\x0a\x01\xc2\x41\x24\x35";
    const files = "\x00\x00\x05\x01";
    const name = "\x11\x05\x00\x61\x00\x00\x00";
    const attributes = "\x15\x06\x01\x00\x20\x00\x00\x00";
    const dummy = "\x19\x01\x00";
    try openHand("abc", streams ++ crc ++ files ++ name ++ attributes ++ dummy ++ dummy ++ "\x00\x00", 1);
    try std.testing.expectError(error.Invalid, openHand("abc", streams ++ crc ++ crc ++ files ++ name ++ "\x00\x00", 1));
    try std.testing.expectError(error.Invalid, openHand("abc", streams ++ crc ++ files ++ name ++ name ++ "\x00\x00", 1));
    try std.testing.expectError(error.Invalid, openHand("abc", streams ++ crc ++ files ++ name ++ attributes ++ attributes ++ "\x00\x00", 1));
}

test "7z: a coder whose input is corrupt as the folder opens is a corrupt entry" {
    const gpa = std.testing.allocator;
    // One entry "a" of two bytes: zstd over what LZMA2 gives of two packed
    // bytes, the first a control byte LZMA2 has no meaning for.
    const header = "\x01\x04\x06\x00\x01\x09\x02\x00\x07\x0b\x01\x00\x02" ++
        "\x04\x04\xf7\x11\x01" ++ "\x21\x21\x01\x00" ++ "\x00\x01" ++
        "\x0c\x02\x20\x00\x00\x05\x01\x11\x05\x00\x61\x00\x00\x00\x00\x00";
    const bytes = try sevenzOf(gpa, "\x7f\x7f", header);
    defer gpa.free(bytes);
    var diagnostic: hold.Diagnostic = .{};
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{ .diagnostic = &diagnostic });
    defer archive.deinit();
    try std.testing.expectError(error.Corrupt, archive.contents(archive.entries()[0], &.{}));
    try std.testing.expectEqual(hold.Diagnostic.Reason.codec, diagnostic.reason);
}

/// A program of `len` bytes that holds 7z's signature, as one that looks for
/// it does, and the archive after it.
fn selfExtractor(gpa: std.mem.Allocator, magic: []const u8, len: usize, archive: []const u8) ![]u8 {
    const bytes = try gpa.alloc(u8, len + archive.len);
    @memset(bytes[0..len], 0x90);
    @memcpy(bytes[0..magic.len], magic);
    // Alone, and right before the archive.
    @memcpy(bytes[40..46], "7z\xbc\xaf\x27\x1c");
    @memcpy(bytes[len - 6 .. len], "7z\xbc\xaf\x27\x1c");
    @memcpy(bytes[len..], archive);
    return bytes;
}

test "7z: the archive behind a self-extractor's program is found wherever it starts" {
    const gpa = std.testing.allocator;
    const plain = case("sevenz/7zz-lzma2.7z");
    var want = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = plain }, .{});
    defer want.deinit();
    try std.testing.expectEqual(@as(u64, 0), want.base);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Either side of where a window of 16 KiB ends, and past several.
    for ([_]usize{ 100, 16 * 1024 - 32, 16 * 1024 - 31, 16 * 1024 - 1, 16 * 1024, 200_000 }) |len| {
        const bytes = try selfExtractor(gpa, "MZ", len, plain);
        defer gpa.free(bytes);
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "a.exe", .data = bytes });
        const file = try tmp.dir.openFile(std.testing.io, "a.exe", .{});
        defer file.close(std.testing.io);
        var buffer: [512]u8 = undefined;
        var fr = file.reader(std.testing.io, &buffer);
        for ([_]hold.sevenz.Archive.Source{ .{ .memory = bytes }, .{ .file = &fr } }) |source| {
            var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, source, .{});
            defer archive.deinit();
            try std.testing.expectEqual(@as(u64, len), archive.base);
            try std.testing.expectEqual(want.entries().len, archive.entries().len);
            var buf: [2][64 * 1024]u8 = undefined;
            for (want.entries(), archive.entries()) |x, y| {
                try std.testing.expectEqualStrings(x.entry.name, y.entry.name);
                try std.testing.expectEqualSlices(u8, try readAll(&want, x, &buf[0]), try readAll(&archive, y, &buf[1]));
            }
        }
    }
    for ([_][]const u8{ "\x7fELF", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe", "\xca\xfe\xba\xbe" }) |magic| {
        const bytes = try selfExtractor(gpa, magic, 1000, plain);
        defer gpa.free(bytes);
        var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{});
        defer archive.deinit();
        try std.testing.expectEqual(want.entries().len, archive.entries().len);
    }
}

test "7z: what is no program is not searched, and a program no further than asked" {
    const gpa = std.testing.allocator;
    const plain = case("sevenz/7zz-copy.7z");
    const Case = struct { magic: []const u8, program: hold.Limits.Bytes = .literal("8MiB") };
    for ([_]Case{
        .{ .magic = "PK\x03\x04" },
        .{ .magic = "MZ", .program = .fromRaw(0) },
        .{ .magic = "MZ", .program = .fromRaw(1000 + 31) },
    }) |c| {
        const bytes = try selfExtractor(gpa, c.magic, 1000, plain);
        defer gpa.free(bytes);
        var diagnostic: hold.Diagnostic = .{};
        try std.testing.expectError(error.Invalid, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{ .program = c.program, .diagnostic = &diagnostic }));
        try std.testing.expectEqual(hold.Diagnostic.Reason.signature, diagnostic.reason);
    }
    // A program that holds none, and one cut short inside the archive.
    const bytes = try selfExtractor(gpa, "MZ", 1000, plain);
    defer gpa.free(bytes);
    try std.testing.expectError(error.Invalid, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes[0..1000] }, .{}));
    try std.testing.expectError(error.Truncated, hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes[0 .. bytes.len - 1] }, .{}));
    var archive = try hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = bytes }, .{ .program = .fromRaw(1000 + 32) });
    defer archive.deinit();
    try std.testing.expectEqual(@as(u64, 1000), archive.base);
}
