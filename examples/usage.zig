//! README.md's Usage, built and run by the tests.
const std = @import("std");
const hold = @import("hold");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    // --- README:usage ---
    // Write a tar archive: pax where a name or number needs it.
    var archive: std.Io.Writer.Allocating = .init(gpa);
    defer archive.deinit();
    var tw: hold.tar.Writer = .init(&archive.writer, &.{}, .{});
    try tw.add(.{ .entry = .{ .name = "hello.txt", .mode = 0o644 } }, "hello, world\n");
    try tw.finish();

    // Read it back, an entry at a time.
    var input: std.Io.Reader = .fixed(archive.written());
    var tr: hold.tar.Reader = .init(gpa, &input, &.{}, .{});
    defer tr.deinit();
    while (try tr.next()) |entry| {
        var buffer: [64]u8 = undefined;
        var contents: std.Io.Writer = .fixed(&buffer);
        _ = try tr.contents().streamRemaining(&contents);
        std.debug.assert(std.mem.eql(u8, entry.name, "hello.txt"));
        std.debug.assert(std.mem.eql(u8, contents.buffered(), "hello, world\n"));
    }
    // --- README:usage ---
    // Compiled with the rest and not run: it writes files.
    _ = &extractProject;
    _ = &packProject;
    _ = &appendNotes;
}

fn appendNotes(io: std.Io, gpa: std.mem.Allocator, dir: std.Io.Dir) !void {
    // --- README:append ---
    var append: hold.zip.Append = undefined;
    try append.open(io, gpa, dir, "notes.zip", .{});
    defer append.deinit();
    try append.writer.add(.{ .entry = .{ .name = "today.txt" } }, "a line\n");
    try append.finish(null);
    // --- README:append ---
}

fn packProject(io: std.Io, gpa: std.mem.Allocator, dir: std.Io.Dir, output: *std.Io.Writer) !void {
    // --- README:pack ---
    var zw: hold.zip.Writer = .init(gpa, output, .{});
    defer zw.deinit();
    _ = try hold.pack(io, gpa, dir, .{ .zip = &zw }, .{ .prefix = "project-1.2/" });
    try zw.finish("");
    // --- README:pack ---
}

fn extractProject(io: std.Io, gpa: std.mem.Allocator, dir: std.Io.Dir, file: *std.Io.File.Reader) !hold.Extract.Summary {
    // --- README:extract ---
    // A .tar.gz, a .zip or any other: what it is is read from its first bytes.
    var archive: hold.Any = undefined;
    try archive.open(io, gpa, .{ .file = file }, .{ .decoded = .literal("1GiB") });
    defer archive.deinit();

    // Everything under `docs/`, without the directory the archive wraps it all
    // in, and nothing over a file that is there already.
    const Docs = struct {
        pub fn choose(_: @This(), entry: hold.Entry, _: *[hold.name.max_len]u8) ?[]const u8 {
            const name = hold.name.strip(entry.name, 1) orelse return null;
            return if (std.mem.startsWith(u8, name, "docs/")) name else null;
        }
    };
    const summary = try hold.extractChosen(io, gpa, dir, .{ .any = &archive }, .{ .existing = .keep }, Docs{});
    // --- README:extract ---
    return summary;
}
