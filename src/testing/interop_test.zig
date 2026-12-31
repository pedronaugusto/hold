//! Interop: every archive the rivals' own tools wrote reads to the entries
//! and bytes libarchive 3.8.9 reads from it, line for line of its
//! manifest; an archive libarchive refuses, hold refuses after the same
//! entries.
const std = @import("std");
const hold = @import("../hold.zig");
const testdata = @import("testdata");
const aegis = @import("aegis");
const xenoglyph = @import("xenoglyph");

/// FNV-1a over 64 bits, as the manifests' writer hashes contents.
const Fnv = struct {
    h: u64 = 0xcbf29ce484222325,
    n: u64 = 0,
    fn update(f: *Fnv, bytes: []const u8) void {
        for (bytes) |b| f.h = (f.h ^ b) *% 0x100000001b3;
        f.n += bytes.len;
    }
};

/// The contents' hash: stored runs read, holes passed over with `discard`
/// and hashed arithmetically (FNV-1a of n zeros multiplies by the prime
/// n times), so a 10 GiB sparse file costs its stored bytes.
fn hashContents(tr: *hold.tar.Reader, size: u64, fnv: *Fnv) !void {
    const r = tr.contents();
    const runs = tr.segments();
    var at: u64 = 0;
    for (runs) |run| {
        try zeros(r, fnv, run.offset - at);
        try stored(r, fnv, run.len);
        at = run.offset + run.len;
    }
    if (runs.len == 0) try stored(r, fnv, size) else try zeros(r, fnv, size - at);
    var probe: [1]u8 = undefined;
    if (try r.readSliceShort(&probe) != 0) return error.TooLong;
}

fn zeros(r: *std.Io.Reader, fnv: *Fnv, n: u64) !void {
    try r.discardAll64(n);
    var p: u64 = 0x100000001b3;
    var k = n;
    while (k != 0) : (k >>= 1) {
        if (k & 1 != 0) fnv.h *%= p;
        p *%= p;
    }
    fnv.n += n;
}

fn stored(r: *std.Io.Reader, fnv: *Fnv, n: u64) !void {
    var buf: [4096]u8 = undefined;
    var left = n;
    while (left != 0) {
        const want: usize = @intCast(@min(left, buf.len));
        try r.readSliceAll(buf[0..want]);
        fnv.update(buf[0..want]);
        left -= want;
    }
}

fn kindName(k: hold.Entry.Kind) []const u8 {
    return @tagName(k);
}

fn tarManifest(gpa: std.mem.Allocator, archive: []const u8, out: *std.Io.Writer) !void {
    var in: std.Io.Reader = .fixed(archive);
    var tr: hold.tar.Reader = .init(gpa, &in, &.{}, .{});
    defer tr.deinit();
    while (true) {
        const e = (tr.next() catch |err| {
            try out.print("error {s}\n", .{@errorName(err)});
            return;
        }) orelse return;
        var fnv: Fnv = .{};
        hashContents(&tr, e.size, &fnv) catch {
            try out.print("error {s}\n", .{@errorName(tr.err() orelse error.ReadFailed)});
            return;
        };
        const secs = @divFloor(e.mtime.?.nanoseconds, std.time.ns_per_s);
        try out.print("{s} {d} {o} {d} {x:0>16} {s}\t{s}\n", .{ kindName(e.kind), fnv.n, e.mode orelse 0, secs, fnv.h, e.name, e.link });
    }
}

test "tar: the rivals' archives read as libarchive reads them" {
    const gpa = std.testing.allocator;
    var failures: usize = 0;
    for (testdata.tar) |case| {
        var got: std.Io.Writer.Allocating = .init(gpa);
        defer got.deinit();
        try tarManifest(gpa, case.archive, &got.writer);
        if (!sameManifest(case.manifest, got.written())) {
            failures += 1;
            std.debug.print("\n== {s}\n-- libarchive\n{s}-- hold\n{s}", .{ case.name, case.manifest, got.written() });
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}

/// Line for line; an error line matches any error line, the two readers
/// naming their errors differently, and a `.hold` file's `# ` lines say
/// why it differs from libarchive's.
fn sameManifest(want: []const u8, got: []const u8) bool {
    var a = std.mem.splitScalar(u8, want, '\n');
    var b = std.mem.splitScalar(u8, got, '\n');
    while (true) {
        var x = a.next();
        while (x != null and std.mem.startsWith(u8, x.?, "# ")) x = a.next();
        const y = b.next();
        if (x == null or y == null) return x == null and y == null;
        if (std.mem.startsWith(u8, x.?, "error ") and std.mem.startsWith(u8, y.?, "error ")) {
            // A refused archive is one error to one reader and several to
            // the other: a run of error lines matches a run.
            while (a.peek()) |more| if (std.mem.startsWith(u8, more, "error ")) {
                _ = a.next();
            } else break;
            while (b.peek()) |more| if (std.mem.startsWith(u8, more, "error ")) {
                _ = b.next();
            } else break;
            continue;
        }
        // libarchive's macOS build gives names in NFD.
        if (!xenoglyph.normalize.equal(.nfc, x.?, y.?)) return false;
    }
}

/// The passwords of the corpus's encrypted entries, tried in order.
const passwords = [_][]const u8{ "hold", "password", "12345678" };

fn zipManifest(gpa: std.mem.Allocator, archive_bytes: []const u8, out: *std.Io.Writer) !void {
    var diag: hold.Diagnostic = .{};
    var archive = hold.zip.Archive.open(gpa, .{ .memory = archive_bytes }, .{ .diagnostic = &diag }) catch |err| {
        // No end record: libarchive reads such an archive forward, and so
        // does this test.
        if (err == error.Invalid and diag.reason == .trailer) return zipStreamManifest(gpa, archive_bytes, out);
        try out.print("error {s}\n", .{@errorName(err)});
        return;
    };
    defer archive.deinit();
    var secrets: [passwords.len]aegis.SecretBytes = undefined;
    for (&secrets, passwords) |*s, p| {
        s.* = try .init(gpa, p.len);
        try s.replace(p);
    }
    defer for (&secrets) |*s| s.deinit(gpa);
    var it = archive.iterate();
    var local_extra: std.ArrayList(u8) = .empty;
    defer local_extra.deinit(gpa);
    while (it.next()) |central| {
        const r = archive.local(central, &local_extra) catch |err| {
            try out.print("error {s}\n", .{@errorName(err)});
            continue;
        };
        var fnv: Fnv = .{};
        var link: std.Io.Writer.Allocating = .init(gpa);
        defer link.deinit();
        readZip(gpa, &archive, r, &secrets, &fnv, &link.writer) catch |err| {
            try out.print("error {s}\n", .{@errorName(err)});
            continue;
        };
        try zipLine(out, r.entry, fnv, link.written());
    }
}

/// `bytes` with every entry copied into a new archive; null where hold does
/// not open it, or refuses one entry's local header.
fn copyZip(gpa: std.mem.Allocator, bytes: []const u8) !?[]u8 {
    var archive = hold.zip.Archive.open(gpa, .{ .memory = bytes }, .{}) catch return null;
    defer archive.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zw: hold.zip.Writer = .init(gpa, &out.writer, .{});
    defer zw.deinit();
    var it = archive.iterate();
    while (it.next()) |record| zw.copy(&archive, record, .{}) catch |err| switch (err) {
        error.Invalid => return null,
        else => |e| return e,
    };
    try zw.finish(archive.comment);
    return try out.toOwnedSlice();
}

test "zip: the rivals' archives, copied entry by entry, read as they did" {
    const gpa = std.testing.allocator;
    var passed: usize = 0;
    for (testdata.zip) |case| {
        const copied = try copyZip(gpa, case.archive) orelse {
            passed += 1;
            continue;
        };
        defer gpa.free(copied);
        var want: std.Io.Writer.Allocating = .init(gpa);
        defer want.deinit();
        var got: std.Io.Writer.Allocating = .init(gpa);
        defer got.deinit();
        try zipManifest(gpa, case.archive, &want.writer);
        try zipManifest(gpa, copied, &got.writer);
        std.testing.expectEqualStrings(want.written(), got.written()) catch |err| {
            std.debug.print("== {s}\n", .{case.name});
            return err;
        };
    }
    // Most are copied whole.
    try std.testing.expect(passed < testdata.zip.len / 4);
}

/// A zip entry's line as libarchive writes it: an entry with no mode gets
/// libarchive's 0664 or 0775, and a directory's name ends in `/`.
fn zipLine(out: *std.Io.Writer, e: hold.Entry, fnv: Fnv, link: []const u8) !void {
    const secs = @divFloor(e.mtime.?.nanoseconds, std.time.ns_per_s);
    const mode = e.mode orelse @as(u32, if (e.kind == .directory) 0o775 else 0o664);
    const slash = if (e.kind == .directory and !std.mem.endsWith(u8, e.name, "/")) "/" else "";
    try out.print("{s} {d} {o} {d} {x:0>16} {s}{s}\t{s}\n", .{ kindName(e.kind), fnv.n, mode, secs, fnv.h, e.name, slash, link });
}

fn zipStreamManifest(gpa: std.mem.Allocator, archive_bytes: []const u8, out: *std.Io.Writer) !void {
    var in: std.Io.Reader = .fixed(archive_bytes);
    var st: hold.zip.Stream = .init(gpa, &in, &.{}, .{});
    defer st.deinit();
    while (true) {
        const r = (st.next() catch |err| {
            try out.print("error {s}\n", .{@errorName(err)});
            return;
        }) orelse return;
        var fnv: Fnv = .{};
        var link: std.Io.Writer.Allocating = .init(gpa);
        defer link.deinit();
        var buf: [4096]u8 = undefined;
        while (true) {
            const n = st.contents().readSliceShort(&buf) catch {
                try out.print("error {s}\n", .{@errorName(st.err() orelse error.ReadFailed)});
                return;
            };
            if (r.entry.kind == .symlink) try link.writer.writeAll(buf[0..n]) else fnv.update(buf[0..n]);
            if (n < buf.len) break;
        }
        try zipLine(out, r.entry, fnv, link.written());
    }
}

/// An entry's contents into the hash, or a symbolic link's into `link`.
fn readZip(gpa: std.mem.Allocator, archive: *hold.zip.Archive, r: hold.zip.Record, secrets: []const aegis.SecretBytes, fnv: *Fnv, link: *std.Io.Writer) !void {
    _ = gpa;
    var c: hold.zip.Archive.Contents = undefined;
    var tried: usize = 0;
    while (true) {
        archive.contents(&c, r, &.{}, .{ .password = if (r.encryption != .none) &secrets[tried] else null }) catch |err| switch (err) {
            error.WrongPassword => {
                tried += 1;
                if (tried == secrets.len) return err;
                continue;
            },
            else => return err,
        };
        break;
    }
    defer c.deinit();
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = c.reader().readSliceShort(&buf) catch return c.err() orelse error.ReadFailed;
        if (r.entry.kind == .symlink) try link.writeAll(buf[0..n]) else fnv.update(buf[0..n]);
        if (n < buf.len) break;
    }
}

test "zip: the rivals' archives read as libarchive reads them" {
    const gpa = std.testing.allocator;
    var failures: usize = 0;
    for (testdata.zip) |case| {
        var got: std.Io.Writer.Allocating = .init(gpa);
        defer got.deinit();
        try zipManifest(gpa, case.archive, &got.writer);
        if (!sameManifest(case.manifest, got.written())) {
            failures += 1;
            std.debug.print("\n== {s}\n-- libarchive\n{s}-- hold\n{s}", .{ case.name, case.manifest, got.written() });
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}

/// A 7z archive's manifest, with each password tried in turn until none
/// is wrong.
fn sevenzManifest(gpa: std.mem.Allocator, archive_bytes: []const u8, out: *std.Io.Writer) !void {
    var secrets: [passwords.len]aegis.SecretBytes = undefined;
    for (&secrets, passwords) |*s, p| {
        s.* = try .init(gpa, p.len);
        try s.replace(p);
    }
    defer for (&secrets) |*s| s.deinit(gpa);
    for (&secrets, 0..) |*secret, i| {
        var attempt: std.Io.Writer.Allocating = .init(gpa);
        defer attempt.deinit();
        const wrong = try sevenzWith(gpa, archive_bytes, secret, &attempt.writer);
        if (!wrong or i + 1 == secrets.len) return out.writeAll(attempt.written());
    }
}

/// The manifest with one password; whether it was wrong anywhere.
fn sevenzWith(gpa: std.mem.Allocator, archive_bytes: []const u8, password: *const aegis.SecretBytes, out: *std.Io.Writer) !bool {
    var archive = hold.sevenz.Archive.open(std.testing.io, gpa, .{ .memory = archive_bytes }, .{ .password = password }) catch |err| {
        try out.print("error {s}\n", .{@errorName(err)});
        return err == error.WrongPassword;
    };
    defer archive.deinit();
    var wrong = false;
    for (archive.entries()) |item| {
        var fnv: Fnv = .{};
        var link: std.Io.Writer.Allocating = .init(gpa);
        defer link.deinit();
        readSevenz(&archive, item, &fnv, &link.writer) catch |err| {
            if (err == error.WrongPassword) wrong = true;
            try out.print("error {s}\n", .{@errorName(err)});
            continue;
        };
        const e = item.entry;
        const secs = if (e.mtime) |t| @divFloor(t.nanoseconds, std.time.ns_per_s) else 0;
        try out.print("{s} {d} {o} {d} {x:0>16} {s}\t{s}\n", .{ kindName(e.kind), fnv.n, e.mode.?, secs, fnv.h, e.name, link.written() });
    }
    return wrong;
}

fn readSevenz(archive: *hold.sevenz.Archive, item: hold.sevenz.Item, fnv: *Fnv, link: *std.Io.Writer) !void {
    const r = try archive.contents(item, &.{});
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = r.readSliceShort(&buf) catch return archive.err() orelse error.ReadFailed;
        if (item.entry.kind == .symlink) try link.writeAll(buf[0..n]) else fnv.update(buf[0..n]);
        if (n < buf.len) break;
    }
}

test "7z: the rivals' archives read as libarchive reads them" {
    const gpa = std.testing.allocator;
    var failures: usize = 0;
    for (testdata.sevenz) |case| {
        var got: std.Io.Writer.Allocating = .init(gpa);
        defer got.deinit();
        try sevenzManifest(gpa, case.archive, &got.writer);
        if (!sameManifest(case.manifest, got.written())) {
            failures += 1;
            std.debug.print("\n== {s}\n-- libarchive\n{s}-- hold\n{s}", .{ case.name, case.manifest, got.written() });
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}

/// The manifest of an archive of any format, told by what it holds and read
/// forward.
fn walkManifest(gpa: std.mem.Allocator, archive: []const u8, out: *std.Io.Writer) !void {
    var any: hold.Any = undefined;
    any.open(std.testing.io, gpa, .{ .memory = archive }, .{}) catch |err| return out.print("error {s}\n", .{@errorName(err)});
    defer any.deinit();
    var walk: hold.Walk = .init(.{ .any = &any }, .{});
    defer walk.deinit();
    while (true) {
        const item = (walk.next() catch |err| return out.print("error {s}\n", .{@errorName(err)})) orelse return;
        const e = item.entry;
        var fnv: Fnv = .{};
        if (e.kind == .file) stored(try walk.contents(), &fnv, e.size) catch return out.print("error {s}\n", .{@errorName(walk.err())});
        const link = walk.link(e) catch |err| return out.print("error {s}\n", .{@errorName(err)});
        const secs = if (e.mtime) |t| @divFloor(t.nanoseconds, std.time.ns_per_s) else 0;
        try out.print("{s} {d} {o} {d} {x:0>16} {s}\t{s}\n", .{ kindName(e.kind), fnv.n, e.mode orelse 0, secs, fnv.h, e.name, if (e.kind == .symlink) link else e.link });
    }
}

test "ar, cpio and a tar by bzip2: other tools' archives read as libarchive reads them" {
    const gpa = std.testing.allocator;
    var failures: usize = 0;
    for ([_][]const testdata.Case{ &testdata.ar, &testdata.cpio, &testdata.compressed }) |cases| for (cases) |case| {
        var got: std.Io.Writer.Allocating = .init(gpa);
        defer got.deinit();
        try walkManifest(gpa, case.archive, &got.writer);
        if (!sameManifest(case.manifest, got.written())) {
            failures += 1;
            std.debug.print("\n== {s}\n-- libarchive\n{s}-- hold\n{s}", .{ case.name, case.manifest, got.written() });
        }
    };
    try std.testing.expectEqual(@as(usize, 0), failures);
}
