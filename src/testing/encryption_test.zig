//! Encrypted zip entries: AES written and read back, what the headers tell,
//! and what is refused.
const std = @import("std");
const aegis = @import("aegis");
const hold = @import("../hold.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;

fn secret(words: []const u8) !aegis.SecretBytes {
    var s: aegis.SecretBytes = .empty;
    errdefer s.deinit(gpa);
    try s.appendSlice(gpa, words);
    return s;
}

fn read(archive: *hold.zip.Archive, name: []const u8, password: ?*const aegis.SecretBytes, buffer: []u8) ![]u8 {
    var c: hold.zip.Archive.Contents = undefined;
    try archive.contents(&c, archive.find(name).?, &.{}, .{ .password = password });
    defer c.deinit();
    var w: std.Io.Writer = .fixed(buffer);
    _ = c.reader().streamRemaining(&w) catch return c.err() orelse error.ReadFailed;
    return w.buffered();
}

const text: [3000]u8 = @splat('t');

test "an entry written encrypted opens with its password alone, streamed or whole, by either strength" {
    var password = try secret("correct horse");
    defer password.deinit(gpa);
    var wrong = try secret("incorrect horse");
    defer wrong.deinit(gpa);
    for ([_]hold.zip.Writer.Encryption{
        .{ .password = &password, .io = io },
        .{ .password = &password, .io = io, .strength = .aes128 },
    }) |encryption| {
        for ([_]hold.zip.Method{ .stored, .deflate, .zstd }) |method| {
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
            defer zw.deinit();
            try zw.add(.{ .entry = .{ .name = "whole" }, .method = method, .encryption = encryption }, &text);
            const w = try zw.begin(.{ .entry = .{ .name = "streamed" }, .method = method, .encryption = encryption });
            for (0..30) |i| try w.writeAll(text[i * 100 ..][0..100]);
            try zw.end();
            try zw.add(.{ .entry = .{ .name = "empty" }, .method = method, .encryption = encryption }, "");
            try zw.add(.{ .entry = .{ .name = "plain" }, .method = method }, &text);
            try zw.finish("");

            var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
            defer archive.deinit();
            var buffer: [4096]u8 = undefined;
            for ([_][]const u8{ "whole", "streamed" }) |name| {
                const record = archive.find(name).?;
                try std.testing.expectEqual(hold.zip.Record.Encryption.aes, record.encryption);
                try std.testing.expectEqual(method, record.method);
                // AE-2, which tells no CRC of what is inside.
                try std.testing.expectEqual(@as(u16, 2), record.aes.?.version);
                try std.testing.expectEqual(@backingInt(encryption.strength), record.aes.?.strength);
                try std.testing.expectEqual(@as(u32, 0), record.crc);
                try std.testing.expect(record.needed >= 51);
                try std.testing.expectEqualStrings(&text, try read(&archive, name, &password, &buffer));
                try std.testing.expectError(error.PasswordRequired, read(&archive, name, null, &buffer));
                // One wrong password in 65,536 passes the verifier, and fails
                // the MAC then.
                if (read(&archive, name, &wrong, &buffer)) |_| return error.Opened else |_| {}
            }
            try std.testing.expectEqualStrings("", try read(&archive, "empty", &password, &buffer));
            try std.testing.expectEqualStrings(&text, try read(&archive, "plain", null, &buffer));
        }
    }
}

test "two entries of one password and contents share no ciphertext, and a changed byte is told" {
    var password = try secret("correct horse");
    defer password.deinit(gpa);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    for ([_][]const u8{ "a", "b" }) |name|
        try zw.add(.{ .entry = .{ .name = name }, .method = .stored, .encryption = .{ .password = &password, .io = io } }, &text);
    try zw.finish("");
    var archive = try hold.zip.Archive.open(gpa, .{ .memory = out.written() }, .{});
    defer archive.deinit();
    const bytes = out.written();
    const length = text.len + 16 + 2 + 10;
    // Each entry's stored bytes end where what follows it starts: the other
    // entry, and the directory.
    const first = bytes[@intCast(archive.find("b").?.offset - length)..][0..length];
    const second = bytes[bytes.len - 22 - archive.directory.len - length ..][0..length];
    try std.testing.expect(!std.mem.eql(u8, first[0..16], second[0..16]));
    try std.testing.expect(!std.mem.eql(u8, first[18..34], second[18..34]));
    second[100] ^= 1;
    var buffer: [4096]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, read(&archive, "b", &password, &buffer));
    _ = try read(&archive, "a", &password, &buffer);
}

test "an entry there is no randomness for is refused before any of it is written" {
    var password = try secret("correct horse");
    defer password.deinit(gpa);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    const h: hold.zip.Writer.Header = .{ .entry = .{ .name = "a" }, .encryption = .{ .password = &password, .io = .failing } };
    try std.testing.expectError(error.EntropyUnavailable, zw.add(h, "contents"));
    try std.testing.expectError(error.EntropyUnavailable, zw.begin(h));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
    try zw.add(.{ .entry = .{ .name = "a" } }, "contents");
    try zw.finish("");
}

test "memory running out while an encrypted entry is written is told, and nothing leaks" {
    var password = try secret("correct horse");
    defer password.deinit(gpa);
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator, key: *const aegis.SecretBytes) !void {
            var buffer: [16 * 1024]u8 = undefined;
            var out: std.Io.Writer = .fixed(&buffer);
            var zw: hold.zip.Writer = .init(failing, &out, .{});
            defer zw.deinit();
            const h: hold.zip.Writer.Header = .{ .entry = .{ .name = "a" }, .encryption = .{ .password = key, .io = io } };
            try zw.add(h, &text);
            const w = try zw.begin(h);
            try w.writeAll(&text);
            try zw.end();
            try zw.finish("");
        }
    }.run, .{&password});
}
