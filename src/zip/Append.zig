//! Entries added to a zip archive that is there already. The archive is
//! never written into: its bytes up to the central directory go into a new
//! file beside it, shared with it where the filesystem can, the new entries
//! follow, then one directory of both, and the new file takes the old one's
//! name in one step. Stopped anywhere before that, the old archive is as it
//! was.
const Append = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const aegis = @import("aegis");
const airlock = @import("airlock");
const format = @import("format.zig");
const Archive = @import("Archive.zig");
const Writer = @import("Writer.zig");
const Limits = @import("../Limits.zig");
const Diagnostic = @import("../Diagnostic.zig");
const platform = @import("../platform.zig");

pub const Options = struct {
    /// What the old archive may declare: it is opened as `zip.Archive` opens
    /// it.
    limits: Limits = .{},
    diagnostic: ?*Diagnostic = null,
    writer: Writer.Options = .{},
    /// How durable the new archive is before it takes the old one's name.
    level: airlock.Level = .data,
};

/// What the new entries are written with, as with any other `zip.Writer`,
/// and what `hold.pack` is given. `finish` finishes it: not its own.
writer: Writer,
/// Private.
io: Io,
gpa: Allocator,
options: Options,
/// Private: the old archive's directory and comment. Its file is closed.
archive: Archive,
/// Private: the new file, and what writes to it.
pending: airlock.Pending,
file: Io.File.Writer,
buffer: [16 * 1024]u8,

pub const OpenError = Archive.OpenError || Io.File.OpenError || Io.File.StatError || airlock.CreateError || airlock.CopyFromError;

pub const FinishError = Writer.EndError || Io.File.SetLengthError || airlock.Pending.CommitError || error{ EntryOpen, OutOfMemory };

/// Opens the archive `sub_path` of `dir` to be added to, in place: `a` must
/// not move until `deinit`. A symbolic link there is refused
/// (`error.SymLinkLoop`): it is a link that would be replaced, and not the
/// archive. An archive appended to twice at once keeps the entries of the one
/// finished last; a caller that may do so holds a lock of its own.
pub fn open(a: *Append, io: Io, gpa: Allocator, dir: Io.Dir, sub_path: []const u8, options: Options) OpenError!void {
    const old = dir.openFile(io, sub_path, .{ .follow_symlinks = false }) catch |err| return platform.noFollow(io, dir, sub_path, err);
    defer old.close(io);
    var reader = old.reader(io, &a.buffer);
    a.io = io;
    a.gpa = gpa;
    a.options = options;
    a.archive = try .open(gpa, .{ .file = &reader }, .{ .limits = options.limits, .diagnostic = options.diagnostic });
    errdefer a.archive.deinit();
    // The old file is closed when this returns, and only its directory read.
    a.archive.source = .{ .memory = "" };
    const directory = a.archive.directoryStart();
    a.pending = try airlock.create(io, dir, sub_path, .{});
    errdefer a.pending.discard(io);
    _ = try a.pending.copyFrom(io, old, .{ .size = (try old.stat(io)).size });
    a.file = a.pending.file().writer(io, &a.buffer);
    a.file.seekTo(directory) catch |e| switch (e) {
        error.WriteFailed => aegis.assert.never("nothing is buffered before the first entry"),
        else => |known| return known,
    };
    a.writer = .init(gpa, &a.file.interface, options.writer);
    // Offsets are counted from where the archive starts, after any program
    // before it.
    a.writer.offset = directory - a.archive.base;
}

/// Releases everything; before `finish` has succeeded, the new file with it,
/// and the old archive stays.
pub fn deinit(a: *Append) void {
    a.writer.deinit();
    a.pending.discard(a.io);
    a.archive.deinit();
    a.* = undefined;
}

/// The archive as it was: its entries can be listed and looked for. Their
/// contents are read by opening the file, and not through this.
pub fn before(a: *const Append) *const Archive {
    return &a.archive;
}

/// Writes the directory, of the old entries and the new, and publishes the
/// archive. An old entry whose name a new one has is left out of it; its
/// contents stay in the file, read by nothing. `comment` replaces the
/// archive's, which null keeps. After an error the old archive is as it was,
/// unless airlock's `error.PublishedNotDurable` says that the new one has
/// its name already.
pub fn finish(a: *Append, comment: ?[]const u8) FinishError!void {
    try a.merge();
    try a.writer.finish(comment orelse a.archive.comment);
    // A copy of the old archive may be longer than the new one is.
    try a.file.end();
    _ = try a.pending.commit(a.io, .{ .level = a.options.level });
}

/// The old records that stay, before the new ones in the writer's
/// directory: byte for byte, since their offsets have not changed.
fn merge(a: *Append) error{ EntryOpen, OutOfMemory }!void {
    if (a.writer.current != null) return error.EntryOpen;
    const added = &a.writer.directory;
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(a.gpa);
    var at: usize = 0;
    while (at < added.items.len) {
        const c = format.Central.parse(added.items[at..][0..format.central_len]);
        try names.put(a.gpa, added.items[at + format.central_len ..][0..c.name_len], {});
        at += format.central_len + @as(usize, c.name_len) + c.extra_len + c.comment_len;
    }
    var merged: std.ArrayList(u8) = .empty;
    errdefer merged.deinit(a.gpa);
    try merged.ensureTotalCapacityPrecise(a.gpa, a.archive.directory.len + added.items.len);
    var kept: u64 = 0;
    var it = a.archive.iterate();
    var start: usize = 0;
    while (it.next()) |record| {
        const bytes = a.archive.directory[start..it.at];
        start = it.at;
        if (names.contains(record.entry.name)) continue;
        merged.appendSliceAssumeCapacity(bytes);
        kept += 1;
    }
    merged.appendSliceAssumeCapacity(added.items);
    added.deinit(a.gpa);
    added.* = merged;
    a.writer.count += kept;
}
