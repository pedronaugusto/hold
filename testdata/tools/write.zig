//! Writes archives in every dialect hold writes, for the rivals' readers to
//! check (`bay interop-write`): `write <dir>` leaves <dir>/<dialect>.tar and
//! the like, <dir>/tree with the files it packs, and prints, for each archive,
//! the manifest libarchive must read from it. The encrypted zips, whose
//! password is `hold`, have none: they hold what deflate.zip does.
const std = @import("std");
const aegis = @import("aegis");
const hold = @import("hold");

const File = struct { entry: hold.Entry, contents: []const u8 = "" };

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const dir = try std.Io.Dir.cwd().createDirPathOpen(io, args[1], .{});
    defer dir.close(io);

    var big: [300 * 1024]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(1);
    prng.random().bytes(&big);
    const long_dir = "d/" ++ rep('x', 140);
    const long_name = long_dir ++ "/" ++ rep('y', 120) ++ ".txt";
    const t: std.Io.Timestamp = .{ .nanoseconds = 1_600_000_000_500_000_000 };
    const files = [_]File{
        .{ .entry = .{ .name = "d/", .kind = .directory, .mode = 0o755, .mtime = t } },
        .{ .entry = .{ .name = "d/a.txt", .mode = 0o644, .mtime = t }, .contents = "hello\n" },
        .{ .entry = .{ .name = "d/empty", .mode = 0o600, .mtime = t } },
        .{ .entry = .{ .name = "run.sh", .mode = 0o755, .mtime = t }, .contents = "#!/bin/sh\n" },
        .{ .entry = .{ .name = "big.bin", .mode = 0o644, .mtime = t }, .contents = &big },
        .{ .entry = .{ .name = "link", .kind = .symlink, .link = "d/a.txt", .mode = 0o777, .mtime = t } },
        .{ .entry = .{ .name = "hard", .kind = .hardlink, .link = "d/a.txt", .mode = 0o644, .mtime = t } },
        .{ .entry = .{ .name = long_dir ++ "/", .kind = .directory, .mode = 0o755, .mtime = t } },
        .{ .entry = .{ .name = long_name, .mode = 0o644, .mtime = t }, .contents = "long\n" },
        .{ .entry = .{ .name = "d\u{e9}.txt", .mode = 0o644, .mtime = t }, .contents = "unicode\n" },
        .{ .entry = .{ .name = "owner", .mode = 0o644, .uid = 3_000_000, .gid = 3_000_001, .uname = "a-rather-long-user-name-past-32-bytes", .gname = "g", .mtime = t }, .contents = "x" },
        .{ .entry = .{ .name = "old", .mode = 0o644, .mtime = hold.Entry.seconds(-86400) }, .contents = "1969\n" },
    };

    var out_buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buffer);
    for ([_]hold.tar.Writer.Format{ .ustar, .pax, .gnu }) |format| {
        const name = try gpa.print("{s}.tar", .{@tagName(format)});
        defer gpa.free(name);
        const file = try dir.createFile(io, name, .{});
        defer file.close(io);
        var fw_buffer: [64 * 1024]u8 = undefined;
        var fw = file.writer(io, &fw_buffer);
        var tw: hold.tar.Writer = .init(&fw.interface, &.{}, .{ .format = format });
        try stdout.interface.print("== {s}\n", .{name});
        for (files) |f| {
            tw.add(.{ .entry = f.entry, .exact_times = true }, f.contents) catch |e| switch (e) {
                // ustar holds no long name, large id or negative time.
                error.Unrepresentable => continue,
                else => return e,
            };
            try line(&stdout.interface, f);
        }
        try tw.finish();
        try fw.interface.flush();
    }
    try writeZips(gpa, io, dir, &stdout.interface, &files);
    try writeSealed(gpa, io, dir, &files);
    try writeAppended(gpa, io, dir, &stdout.interface, &files);
    try writeParallel(gpa, io, dir, &stdout.interface, &files);
    try writeSevenz(gpa, io, dir, &stdout.interface, &files);
    try writeSparse(io, dir, &stdout.interface);
    try writeCpios(io, dir, &stdout.interface, &files);
    try writeArs(io, dir, &stdout.interface, &files);
    try writePacked(gpa, io, dir, &stdout.interface, &big);
    try stdout.interface.flush();
}

/// An entry's line of a manifest.
fn line(out: *std.Io.Writer, f: File) !void {
    const e = f.entry;
    const contents = if (e.kind == .file) f.contents else "";
    var h: u64 = 0xcbf29ce484222325;
    for (contents) |c| h = (h ^ c) *% 0x100000001b3;
    try out.print("{s} {d} {o} {d} {x:0>16} {s}\t{s}\n", .{ @tagName(e.kind), contents.len, e.mode.?, @divFloor(e.mtime.?.nanoseconds, std.time.ns_per_s), h, e.name, e.link });
}

/// Whether zip and 7z hold the entry: neither has hard links, and no reader
/// takes a time before 1970 from both.
fn plain(e: hold.Entry) bool {
    return e.kind != .hardlink and e.mtime.?.nanoseconds >= 0;
}

/// The same entries as zip: DEFLATE in memory, stored, zstd, LZMA, xz, bzip2,
/// streamed with data descriptors, and with ZIP64's fields forced.
fn writeZips(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, files: []const File) !void {
    const Variant = struct { name: []const u8, method: hold.zip.Method, streamed: bool = false, zip64: hold.zip.Writer.Zip64 = .auto };
    const variants = [_]Variant{
        .{ .name = "deflate.zip", .method = .deflate },
        .{ .name = "stored.zip", .method = .stored },
        .{ .name = "zstd.zip", .method = .zstd },
        .{ .name = "lzma.zip", .method = .lzma },
        .{ .name = "xz.zip", .method = .xz },
        .{ .name = "bzip2.zip", .method = .bzip2 },
        .{ .name = "bzip2-streamed.zip", .method = .bzip2, .streamed = true },
        .{ .name = "lzma-streamed.zip", .method = .lzma, .streamed = true },
        .{ .name = "streamed.zip", .method = .deflate, .streamed = true },
        .{ .name = "zip64.zip", .method = .deflate, .streamed = true, .zip64 = .always },
    };
    for (variants) |v| {
        const file = try dir.createFile(io, v.name, .{});
        defer file.close(io);
        var fw_buffer: [64 * 1024]u8 = undefined;
        var fw = file.writer(io, &fw_buffer);
        var zw: hold.zip.Writer = .init(gpa, &fw.interface, .{});
        defer zw.deinit();
        try out.print("== {s}\n", .{v.name});
        for (files) |f| {
            if (!plain(f.entry)) continue;
            const h: hold.zip.Writer.Header = .{ .entry = f.entry, .method = v.method, .zip64 = v.zip64 };
            if (v.streamed and f.entry.kind == .file) {
                const w = try zw.begin(h);
                try w.writeAll(f.contents);
                try zw.end();
            } else try zw.add(h, f.contents);
            try line(out, f);
        }
        try zw.finish("hold");
        try fw.interface.flush();
    }
}

/// A file being written: made in place, since its writer borrows its buffer.
const Target = struct {
    file: std.Io.File,
    writer: std.Io.File.Writer,
    buffer: [64 * 1024]u8,

    fn create(t: *Target, io: std.Io, dir: std.Io.Dir, name: []const u8) !*std.Io.Writer {
        t.file = try dir.createFile(io, name, .{});
        t.writer = t.file.writer(io, &t.buffer);
        return &t.writer.interface;
    }
};

/// Encrypted with WinZip AES, password `hold`: by either strength, whole and
/// streamed.
fn writeSealed(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, files: []const File) !void {
    var password: aegis.SecretBytes = .empty;
    defer password.deinit(gpa);
    try password.appendSlice(gpa, "hold");
    const variants = [_]struct { []const u8, hold.zip.Method, hold.zip.Writer.Encryption }{
        .{ "aes256.zip", .deflate, .{ .password = &password, .io = io } },
        .{ "aes128.zip", .stored, .{ .password = &password, .io = io, .strength = .aes128 } },
    };
    for (variants) |v| {
        var t: Target = undefined;
        const w = try t.create(io, dir, v[0]);
        defer t.file.close(io);
        var zw: hold.zip.Writer = .init(gpa, w, .{});
        defer zw.deinit();
        for (files, 0..) |f, i| {
            if (!plain(f.entry)) continue;
            const file = f.entry.kind == .file;
            const h: hold.zip.Writer.Header = .{ .entry = f.entry, .method = v[1], .encryption = if (file) v[2] else null };
            if (file and i % 2 == 0) {
                const to = try zw.begin(h);
                try to.writeAll(f.contents);
                try zw.end();
            } else try zw.add(h, f.contents);
        }
        try zw.finish("");
        try w.flush();
    }
}

/// The first half of the entries written, and the rest added to it on disk.
fn writeAppended(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, files: []const File) !void {
    const name = "appended.zip";
    const half = files.len / 2;
    try out.print("== {s}\n", .{name});
    {
        var t: Target = undefined;
        const w = try t.create(io, dir, name);
        defer t.file.close(io);
        var zw: hold.zip.Writer = .init(gpa, w, .{});
        defer zw.deinit();
        for (files[0..half]) |f| if (plain(f.entry)) {
            try zw.add(.{ .entry = f.entry }, f.contents);
            try line(out, f);
        };
        try zw.finish("hold");
        try w.flush();
    }
    var a: hold.zip.Append = undefined;
    try a.open(io, gpa, dir, name, .{});
    defer a.deinit();
    for (files[half..]) |f| if (plain(f.entry)) {
        try a.writer.add(.{ .entry = f.entry }, f.contents);
        try line(out, f);
    };
    try a.finish(null);
}

fn writeParallel(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, files: []const File) !void {
    const name = "parallel.zip";
    try out.print("== {s}\n", .{name});
    var t: Target = undefined;
    const w = try t.create(io, dir, name);
    defer t.file.close(io);
    var zw: hold.zip.Writer = .init(gpa, w, .{});
    defer zw.deinit();
    var p: hold.zip.Parallel = .init(&zw, io, .{});
    defer p.deinit();
    for (files) |f| if (plain(f.entry)) {
        try p.add(.{ .entry = f.entry }, f.contents);
        try line(out, f);
    };
    try p.drain();
    try zw.finish("hold");
    try w.flush();
}

/// A 7z by each method: lzma2.7z, lzma.7z, zstd.7z, deflate.7z,
/// bzip2.7z, copy.7z.
fn writeSevenz(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, files: []const File) !void {
    for (std.enums.values(hold.sevenz.Writer.Method)) |method| {
        var name_buffer: [16]u8 = undefined;
        const name = try std.mem.print(&name_buffer, "{s}.7z", .{@tagName(method)});
        try out.print("== {s}\n", .{name});
        var t: Target = undefined;
        _ = try t.create(io, dir, name);
        defer t.file.close(io);
        // Solid folders small enough for there to be several.
        var w: hold.sevenz.Writer = .init(gpa, .{ .file = &t.writer }, .{ .method = method, .solid = .literal("64KiB") });
        defer w.deinit();
        for (files) |f| if (plain(f.entry)) {
            try w.add(.{ .entry = f.entry }, f.contents);
            try line(out, f);
        };
        try w.finish();
    }
}

/// A file of a megabyte with holes before, between and after its data.
fn writeSparse(io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer) !void {
    const name = "sparse.tar";
    const runs = [_]hold.tar.Writer.Segment{ .{ .offset = 64 * 1024, .len = 512 }, .{ .offset = 512 * 1024, .len = 6 } };
    const data = "first" ++ @as([507]u8, @splat(0)) ++ "second";
    var whole: [1 << 20]u8 = @splat(0);
    whole[64 * 1024 ..][0..5].* = "first".*;
    whole[512 * 1024 ..][0..6].* = "second".*;
    const e: hold.Entry = .{ .name = "holes", .mode = 0o644, .mtime = hold.Entry.seconds(1_600_000_000), .size = whole.len };
    var t: Target = undefined;
    const w = try t.create(io, dir, name);
    defer t.file.close(io);
    var tw: hold.tar.Writer = .init(w, &.{}, .{});
    try tw.add(.{ .entry = e, .sparse = &runs }, data);
    try tw.finish();
    try w.flush();
    try out.print("== {s}\n", .{name});
    try line(out, .{ .entry = e, .contents = &whole });
}

/// newc.cpio and odc.cpio. The hard link is d/a.txt's second name.
fn writeCpios(io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, files: []const File) !void {
    for (std.enums.values(hold.cpio.Writer.Format)) |format| {
        var name_buffer: [16]u8 = undefined;
        const name = try std.mem.print(&name_buffer, "{s}.cpio", .{@tagName(format)});
        try out.print("== {s}\n", .{name});
        var t: Target = undefined;
        const w = try t.create(io, dir, name);
        defer t.file.close(io);
        var cw: hold.cpio.Writer = .init(w, &.{}, .{ .format = format });
        var linked: u32 = 0;
        for (files) |f| {
            var h: hold.cpio.Writer.Header = .{ .entry = f.entry };
            if (std.mem.eql(u8, f.entry.name, "d/a.txt")) {
                linked = cw.next_inode;
                h.links = 2;
            } else if (f.entry.kind == .hardlink) {
                h = .{ .entry = f.entry, .links = 2, .inode = linked };
                h.entry.kind = .file;
            }
            cw.add(h, f.contents) catch |e| switch (e) {
                // No time before 1970, and in odc no large owner.
                error.Unrepresentable => continue,
                else => return e,
            };
            // A directory's name has no `/` there.
            var read = f;
            read.entry.name = std.mem.trimEnd(u8, f.entry.name, "/");
            try line(out, read);
        }
        try cw.finish();
        try w.flush();
    }
}

/// bsd.ar and gnu.ar, by how they keep a long name.
fn writeArs(io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, files: []const File) !void {
    const long = "a member of a rather long name.txt";
    const e: hold.Entry = .{ .name = long, .mode = 0o600, .mtime = hold.Entry.seconds(1_600_000_000) };
    for ([_]struct { []const u8, hold.ar.Writer.LongNames }{ .{ "bsd.ar", .bsd }, .{ "gnu.ar", .{ .gnu = &.{long} } } }) |v| {
        try out.print("== {s}\n", .{v[0]});
        var t: Target = undefined;
        const w = try t.create(io, dir, v[0]);
        defer t.file.close(io);
        var aw: hold.ar.Writer = .init(w, &.{}, .{ .long_names = v[1] });
        for (files) |f| {
            // Files alone, of one directory, and owners of six digits.
            if (f.entry.kind != .file or std.mem.findScalar(u8, f.entry.name, '/') != null) continue;
            aw.add(f.entry, f.contents) catch |err| switch (err) {
                error.Unrepresentable => continue,
                else => return err,
            };
            try line(out, f);
        }
        try aw.add(e, "odd");
        try line(out, .{ .entry = e, .contents = "odd" });
        try aw.finish();
        try w.flush();
    }
}

/// `<dir>/tree`, packed into packed.tar, packed.zip, packed.7z and
/// packed.cpio under `p/`, one time and plain modes for all.
fn writePacked(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, out: *std.Io.Writer, big: []const u8) !void {
    const time = hold.Entry.seconds(1_600_000_000);
    const tree = try dir.createDirPathOpen(io, "tree", .{ .open_options = .{ .iterate = true } });
    defer tree.close(io);
    try tree.createDirPath(io, "d");
    try tree.writeFile(io, .{ .sub_path = "big.bin", .data = big });
    try tree.writeFile(io, .{ .sub_path = "d/a.txt", .data = "hello\n" });
    const packed_files = [_]File{
        .{ .entry = .{ .name = "p/big.bin", .mode = 0o644, .mtime = time }, .contents = big },
        .{ .entry = .{ .name = "p/d/", .kind = .directory, .mode = 0o755, .mtime = time } },
        .{ .entry = .{ .name = "p/d/a.txt", .mode = 0o644, .mtime = time }, .contents = "hello\n" },
    };
    const options: hold.Pack.Options = .{ .prefix = "p/", .mode = .plain, .times = .{ .fixed = time } };
    for ([_][]const u8{ "packed.tar", "packed.zip", "packed.7z", "packed.cpio" }, 0..) |name, i| {
        var t: Target = undefined;
        const w = try t.create(io, dir, name);
        defer t.file.close(io);
        switch (i) {
            0 => {
                var tw: hold.tar.Writer = .init(w, &.{}, .{});
                _ = try hold.pack(io, gpa, tree, .{ .tar = &tw }, options);
                try tw.finish();
            },
            1 => {
                var zw: hold.zip.Writer = .init(gpa, w, .{});
                defer zw.deinit();
                _ = try hold.pack(io, gpa, tree, .{ .zip = &zw }, options);
                try zw.finish("");
            },
            2 => {
                var sw: hold.sevenz.Writer = .init(gpa, .{ .file = &t.writer }, .{});
                defer sw.deinit();
                _ = try hold.pack(io, gpa, tree, .{ .sevenz = &sw }, options);
                try sw.finish();
            },
            else => {
                var cw: hold.cpio.Writer = .init(w, &.{}, .{});
                _ = try hold.pack(io, gpa, tree, .{ .cpio = &cw }, options);
                try cw.finish();
            },
        }
        try w.flush();
        try out.print("== {s}\n", .{name});
        for (packed_files) |f| {
            var read = f;
            if (i == 3) read.entry.name = std.mem.trimEnd(u8, f.entry.name, "/");
            try line(out, read);
        }
    }
}

fn rep(comptime c: u8, comptime n: usize) [n]u8 {
    return @splat(c);
}
