//! A directory's tree written into an archive, for every format hold
//! writes. Names go in sorted, so the same tree makes the same archive;
//! links are written as links and never followed; and no name goes in that
//! an extraction would refuse.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const builtin = @import("builtin");
const aegis = @import("aegis");
const airlock = @import("airlock");
const Entry = @import("Entry.zig");
const Diagnostic = @import("Diagnostic.zig");
const name_ = @import("name.zig");
const platform = @import("platform.zig");
const TarWriter = @import("tar/Writer.zig");
const ZipWriter = @import("zip/Writer.zig");
const ZipParallel = @import("zip/Parallel.zig");
const SevenzWriter = @import("sevenz/Writer.zig");
const CpioWriter = @import("cpio/Writer.zig");

/// The archive written into. It stays open: other entries may go before
/// and after the tree, and the caller finishes it.
pub const Sink = union(enum) {
    tar: *TarWriter,
    zip: *ZipWriter,
    /// The same zip, its files compressed side by side: each that fits in
    /// `zip.Parallel.Options.memory` is read whole and compressed in a task.
    /// All are written when the packing is done.
    zip_parallel: *ZipParallel,
    sevenz: *SevenzWriter,
    cpio: *CpioWriter,
};

pub const Options = struct {
    /// What every name starts with: `project-1.2/`. It makes no entry of its
    /// own.
    prefix: []const u8 = "",
    symlinks: Symlinks = .store,
    specials: Specials = .refuse,
    mode: Mode = .exact,
    /// tar and cpio only: write each file's owner and group, by number. Off, a tar
    /// says nothing of whose files these were, and a cpio that they are the
    /// superuser's.
    owners: bool = false,
    /// A tar in the pax format only: a file with holes is written as its data
    /// and where that is, and extracts with its holes. Off, and in every other
    /// archive, a hole is the zeros it reads as; a filesystem that does not
    /// say where a file's holes are has none.
    sparse: bool = false,
    times: Times = .file,
    /// zip only: how files are compressed, and warp's level for it. Stored
    /// files are read back through the zip's directory and not forward, as
    /// theirs is the one contents a forward reader finds no end to.
    method: ZipWriter.Method = .deflate,
    level: ?i32 = null,
    /// zip only: files and symbolic links encrypted with a password.
    encryption: ?ZipWriter.Encryption = null,
    /// A file passed over wherever it is met: the archive itself, when it is
    /// being written inside the tree.
    except: ?airlock.FileId = null,
    /// Told the entry at fault, counted from zero over those written.
    diagnostic: ?*Diagnostic = null,
};

pub const Symlinks = enum {
    /// Written with the target they have, wherever it points: what may be
    /// made of it is the extraction's to say.
    store,
    skip,
    /// A symbolic link is `error.Special`.
    refuse,
};

pub const Specials = enum {
    /// A device, a FIFO, a socket or anything else that is no file is
    /// `error.Special`. None is opened, but for one that takes a file's
    /// place between the two being asked about: a FIFO's open then waits for
    /// its writer, or for a cancel.
    refuse,
    skip,
};

pub const Mode = enum {
    /// The permission bits a file has.
    exact,
    /// 0o755 for a directory and for a file its owner may run, 0o644 for any
    /// other: the same whatever the umask they were made under.
    plain,
};

pub const Times = union(enum) {
    /// Each file's own modification time.
    file,
    /// This one for all, so that two packings of the same contents are the
    /// same bytes.
    fixed: Io.Timestamp,
};

/// What a packing wrote.
pub const Summary = struct {
    files: u64 = 0,
    directories: u64 = 0,
    links: u64 = 0,
    /// What was passed over: not chosen, `except`, or skipped by its kind.
    skipped: u64 = 0,
    bytes: u64 = 0,
};

pub const Error = error{
    /// A name an extraction would refuse (`name.check`), the prefix
    /// included: one with a backslash, or past `name.max_len`.
    UnsafeName,
    /// A special file, or a symbolic link, where they are refused; or a file
    /// that became one between being listed and being opened.
    Special,
    /// A file was longer or shorter than its entry says by the time it was
    /// read. The archive has a header for what it was, and is lost.
    FileChanged,
    OutOfMemory,
} || Io.Dir.OpenError || Io.Dir.Iterator.Error || Io.Dir.StatFileError || Io.Dir.ReadLinkError || Io.File.OpenError || Io.File.Reader.Error || Io.File.SeekError || airlock.StatError ||
    TarWriter.BeginError || TarWriter.EndError || ZipWriter.BeginError || ZipWriter.EndError || SevenzWriter.BeginError || SevenzWriter.EndError || CpioWriter.BeginError || CpioWriter.EndError;

/// Writes everything under `dir`, opened to be iterated, into `sink`. The
/// directory itself makes no entry. In a tar or a cpio, a file met under a
/// second name is a hard link to the first; the other formats hold it twice.
pub fn pack(io: Io, gpa: Allocator, dir: Io.Dir, sink: Sink, options: Options) Error!Summary {
    return packChosen(io, gpa, dir, sink, options, Every{});
}

/// `pack` of what `chooser` chooses, each under the name it gives, by the
/// protocol of `hold.extractChosen`: the entry's name is its path under
/// `dir`, a directory's ending in `/`, before `Options.prefix`. A directory
/// passed over is not entered.
pub fn packChosen(io: Io, gpa: Allocator, dir: Io.Dir, sink: Sink, options: Options, chooser: anytype) Error!Summary {
    const buffers = try gpa.create(Buffers);
    defer gpa.destroy(buffers);
    var p: Packer = .{ .io = io, .gpa = gpa, .sink = sink, .options = options, .buffers = buffers, .names = .init(gpa) };
    defer p.deinit();
    try p.enter(.{ .lent = .of(dir) }, 0);
    while (p.stack.items.len != 0) {
        const top = p.stack.items[p.stack.items.len - 1];
        if (top.next == top.names.len) {
            p.leave();
            continue;
        }
        try io.checkCancel();
        const base = top.names[top.next];
        top.next += 1;
        p.path.shrinkRetainingCapacity(top.path_len);
        try p.path.appendSlice(gpa, base);
        const here = top.dir.get();
        const found = try p.describe(here, base) orelse {
            p.summary.skipped += 1;
            continue;
        };
        var buffer: [name_.max_len]u8 = undefined;
        const chosen = chooser.choose(found.entry, &buffer) orelse {
            p.summary.skipped += 1;
            continue;
        };
        try p.write(here, base, found, chosen);
        p.at += 1;
    }
    switch (sink) {
        .zip_parallel => |q| try q.drain(),
        .tar, .zip, .sevenz, .cpio => {},
    }
    return p.summary;
}

/// Every file under its own name.
const Every = struct {
    fn choose(_: Every, entry: Entry, _: *[name_.max_len]u8) ?[]const u8 {
        return entry.name;
    }
};

const Buffers = struct {
    contents: [64 * 1024]u8,
    link: [Io.Dir.max_path_bytes]u8,
    raw: [name_.max_len]u8,
    /// A checked name, and the `/` a directory's ends in.
    checked: [name_.max_len + 1]u8,
};

/// The caller's own directory, or one opened here, and so closed here.
const Folder = union(enum) {
    lent: aegis.own.Unowned(Io.Dir),
    ours: aegis.own.Dir,

    fn get(folder: *Folder) Io.Dir {
        return switch (folder.*) {
            .lent => |dir| dir.get(),
            .ours => |*dir| dir.borrow().*,
        };
    }

    fn deinit(folder: *Folder, io: Io) void {
        switch (folder.*) {
            .lent => {},
            .ours => |*dir| dir.deinit(io),
        }
    }
};

/// A directory being written: its names in order, and the next of them.
const Frame = struct {
    dir: Folder,
    /// Holds the names and the frame itself.
    arena: std.heap.ArenaAllocator.State,
    names: []const []const u8,
    next: usize = 0,
    /// The directory's own path, its `/` included.
    path_len: usize,
};

const Found = struct { entry: Entry, stat: Io.File.Stat };

/// A file as it went in: its name, and its number in a cpio.
const Written = struct { name: []const u8, inode: u32 };

const Packer = struct {
    io: Io,
    gpa: Allocator,
    sink: Sink,
    options: Options,
    buffers: *Buffers,
    stack: std.ArrayList(*Frame) = .empty,
    path: std.ArrayList(u8) = .empty,
    /// The files with more than one name that went in.
    written: std.AutoHashMapUnmanaged(airlock.FileId, Written) = .empty,
    /// cpio: how many names the file at hand has, and its number in the
    /// archive where it went in under another.
    links: u32 = 1,
    inode: ?u32 = null,
    names: std.heap.ArenaAllocator,
    /// The data of the sparse file at hand.
    runs: std.ArrayList(TarWriter.Segment) = .empty,
    /// The entry at hand, counted from zero.
    at: u64 = 0,
    summary: Summary = .{},

    fn deinit(p: *Packer) void {
        while (p.stack.items.len != 0) p.leave();
        p.stack.deinit(p.gpa);
        p.path.deinit(p.gpa);
        p.written.deinit(p.gpa);
        p.runs.deinit(p.gpa);
        p.names.deinit();
    }

    fn fail(p: *Packer, reason: Diagnostic.Reason, e: anytype) @TypeOf(e) {
        Diagnostic.set(p.options.diagnostic, p.at, 0, reason);
        return e;
    }

    /// Lists `folder`, whose path is `path`'s first `path_len` bytes, and
    /// puts it on the stack, which closes it where it is ours; after an error
    /// it is still the caller's.
    fn enter(p: *Packer, folder: Folder, path_len: usize) Error!void {
        var arena: std.heap.ArenaAllocator = .init(p.gpa);
        errdefer arena.deinit();
        const frame = try arena.allocator().create(Frame);
        frame.* = .{ .dir = folder, .arena = undefined, .names = undefined, .path_len = path_len };
        var names: std.ArrayList([]const u8) = .empty;
        var it = frame.dir.get().iterate();
        while (try it.next(p.io)) |entry| try names.append(arena.allocator(), try arena.allocator().dupe(u8, entry.name));
        std.mem.sortUnstable([]const u8, names.items, {}, before);
        frame.names = names.items;
        frame.arena = arena.state;
        try p.stack.append(p.gpa, frame);
    }

    /// Byte order, whatever the locale: the order is part of the archive.
    fn before(_: void, a: []const u8, b: []const u8) bool {
        return std.mem.lessThan(u8, a, b);
    }

    fn leave(p: *Packer) void {
        const frame = p.stack.pop().?;
        frame.dir.deinit(p.io);
        // The frame is in it.
        frame.arena.promote(p.gpa).deinit();
    }

    /// The entry `base` of `dir` makes, named by `path`; null for one that is
    /// skipped. A link is asked about and not what it points at.
    fn describe(p: *Packer, dir: Io.Dir, base: []const u8) Error!?Found {
        const stat = try dir.statFile(p.io, base, .{ .follow_symlinks = false });
        const kind: Entry.Kind = switch (stat.kind) {
            .file => .file,
            .directory => .directory,
            .sym_link => switch (p.options.symlinks) {
                .store => .symlink,
                .skip => return null,
                .refuse => return p.fail(.special, error.Special),
            },
            else => switch (p.options.specials) {
                .skip => return null,
                .refuse => return p.fail(.special, error.Special),
            },
        };
        if (kind == .file) if (p.options.except) |except| {
            if (except.eql(try airlock.FileId.ofPath(p.io, dir, base, .{ .follow_symlinks = false }))) return null;
        };
        if (kind == .directory) try p.path.append(p.gpa, '/');
        var e: Entry = .{
            .kind = kind,
            .name = p.path.items,
            .size = if (kind == .file) stat.size else 0,
            .mode = p.modeOf(kind, stat.permissions),
            .mtime = switch (p.options.times) {
                .file => stat.mtime,
                .fixed => |t| t,
            },
        };
        if (kind == .symlink) {
            const target = p.buffers.link[0..try dir.readLink(p.io, base, &p.buffers.link)];
            // Windows keeps its own separator in a link; an archive has one.
            if (builtin.target.os.tag == .windows) std.mem.replaceScalar(u8, target, '\\', '/');
            e.link = target;
        }
        if (p.options.owners and builtin.target.os.tag != .windows) {
            const owner = try airlock.stat(p.io, dir, base, .{ .follow_symlinks = false });
            e.uid = owner.uid;
            e.gid = owner.gid;
        }
        return .{ .entry = e, .stat = stat };
    }

    fn modeOf(p: *const Packer, kind: Entry.Kind, permissions: Io.File.Permissions) ?u32 {
        if (!@hasDecl(Io.File.Permissions, "toMode")) return null;
        if (kind == .symlink) return null;
        const mode: u32 = @intCast(permissions.toMode() & 0o7777);
        return switch (p.options.mode) {
            .exact => mode,
            .plain => if (kind == .directory or mode & 0o100 != 0) 0o755 else 0o644,
        };
    }

    /// Writes what was found under `chosen`, and enters a directory.
    fn write(p: *Packer, dir: Io.Dir, base: []const u8, found: Found, chosen: []const u8) Error!void {
        var e = found.entry;
        const name = try p.nameOf(chosen, e.kind);
        e.name = name orelse "";
        switch (e.kind) {
            .directory => {
                if (name != null) {
                    try p.add(e, null);
                    p.summary.directories += 1;
                }
                const below = dir.openDir(p.io, base, .{ .iterate = true, .follow_symlinks = false }) catch |err| return platform.noFollow(p.io, dir, base, err);
                errdefer below.close(p.io);
                try p.enter(.{ .ours = .init(below) }, p.path.items.len);
            },
            .symlink => {
                if (name == null) return p.fail(.unsafe_name, error.UnsafeName);
                try p.add(e, null);
                p.summary.links += 1;
            },
            else => {
                if (name == null) return p.fail(.unsafe_name, error.UnsafeName);
                if (try p.linked(dir, base, found.stat, &e)) {
                    try p.add(e, null);
                    p.summary.links += 1;
                    return;
                }
                try p.file(dir, base, e);
            },
        }
    }

    /// The prefix and `chosen`, checked as an extraction checks a name: null
    /// where that is the root of the archive itself.
    fn nameOf(p: *Packer, chosen: []const u8, kind: Entry.Kind) Error!?[]const u8 {
        const prefix = p.options.prefix;
        const raw = &p.buffers.raw;
        if (prefix.len > raw.len or chosen.len > raw.len - prefix.len) return p.fail(.unsafe_name, error.UnsafeName);
        @memcpy(raw[0..prefix.len], prefix);
        @memcpy(raw[prefix.len..][0..chosen.len], chosen);
        const buffer = &p.buffers.checked;
        const checked = (name_.check(raw[0 .. prefix.len + chosen.len], buffer[0..name_.max_len]) catch return p.fail(.unsafe_name, error.UnsafeName)) orelse return null;
        if (kind != .directory) return checked;
        buffer[checked.len] = '/';
        return buffer[0 .. checked.len + 1];
    }

    /// In a tar or a cpio, whether the file went in under another name
    /// already: then `e` is a hard link to that. A file with one name costs no
    /// lookup.
    fn linked(p: *Packer, dir: Io.Dir, base: []const u8, stat: Io.File.Stat, e: *Entry) Error!bool {
        p.links = 1;
        p.inode = null;
        const inode: u32 = switch (p.sink) {
            .tar => 0,
            .cpio => |w| w.next_inode,
            .zip, .zip_parallel, .sevenz => return false,
        };
        if (stat.nlink < 2) return false;
        p.links = std.math.lossyCast(u32, stat.nlink);
        const id = try airlock.FileId.ofPath(p.io, dir, base, .{ .follow_symlinks = false });
        const slot = try p.written.getOrPut(p.gpa, id);
        if (!slot.found_existing) {
            errdefer p.written.removeByPtr(slot.key_ptr);
            slot.value_ptr.* = .{ .name = try p.names.allocator().dupe(u8, e.name), .inode = inode };
            return false;
        }
        e.kind = .hardlink;
        e.link = slot.value_ptr.name;
        p.inode = slot.value_ptr.inode;
        e.size = 0;
        return true;
    }

    /// The file `base` with its contents: opened without following a link,
    /// and its length asked of what was opened.
    fn file(p: *Packer, dir: Io.Dir, base: []const u8, entry: Entry) Error!void {
        const f = dir.openFile(p.io, base, .{ .follow_symlinks = false }) catch |err| switch (platform.noFollow(p.io, dir, base, err)) {
            error.SymLinkLoop => return p.fail(.special, error.Special),
            else => |other| return other,
        };
        defer f.close(p.io);
        const stat = try f.stat(p.io);
        if (stat.kind != .file) return p.fail(.special, error.Special);
        var e = entry;
        e.size = stat.size;
        var reader = f.reader(p.io, &p.buffers.contents);
        try p.add(e, &reader);
        p.summary.files += 1;
        p.summary.bytes += e.size;
    }

    /// One entry into the archive, its contents from `contents`.
    fn add(p: *Packer, e: Entry, contents: ?*Io.File.Reader) Error!void {
        switch (p.sink) {
            .tar => |w| {
                if (contents) |r| if (try p.holes(r.file, w.options.format, e.size)) return p.sparse(w, e, r);
                try w.begin(.{ .entry = e });
                if (contents) |r| try p.copy(r, w.contents(), e.size);
                try w.end();
            },
            .zip => |w| {
                const h = p.zipHeader(e);
                if (try p.empty(contents, e.size)) return w.add(h, "");
                try p.stream(w, h, contents.?);
            },
            .zip_parallel => |q| {
                const h = p.zipHeader(e);
                if (try p.empty(contents, e.size)) return q.add(h, "");
                const room = try q.room(h) orelse return p.stream(q.writer, h, contents.?);
                var into: Io.Writer = .fixed(room);
                try p.copy(contents.?, &into, e.size);
                q.start();
            },
            .sevenz => |w| {
                const out = try w.begin(.{ .entry = e, .size = if (e.kind == .symlink) e.link.len else e.size });
                (if (contents) |r| p.copy(r, out, e.size) else out.writeAll(e.link)) catch |err| switch (err) {
                    // The writer's own, a folder's memory among them.
                    error.WriteFailed => return w.failure orelse error.WriteFailed,
                    else => |known| return known,
                };
                try w.end();
            },
            .cpio => |w| {
                var h: CpioWriter.Header = .{ .entry = e };
                if (e.kind == .file or e.kind == .hardlink) {
                    h.entry.kind = .file;
                    h.links = p.links;
                    h.inode = p.inode;
                }
                try w.begin(h);
                if (contents) |r| try p.copy(r, w.contents(), e.size);
                try w.end();
            },
        }
    }

    /// Whether `f` is written as a sparse file: it has holes, and its data's
    /// places are then in `runs`.
    fn holes(p: *Packer, f: Io.File, format: TarWriter.Format, size: u64) Error!bool {
        if (!p.options.sparse or format != .pax) return false;
        p.runs.clearRetainingCapacity();
        var at: u64 = 0;
        while (at < size) {
            const start = switch (platform.seek(f.handle, .data, at)) {
                .at => |n| n,
                .none => break,
                .unknown => return false,
            };
            if (start >= size) break;
            const end = switch (platform.seek(f.handle, .hole, start)) {
                // In whole blocks, as an archive's runs are.
                .at => |n| @min(n +| (start -% n) % 512, size),
                .none => size,
                .unknown => return false,
            };
            // A file written to between the two questions.
            if (start < at or end <= start) return p.fail(.size_mismatch, error.FileChanged);
            try p.runs.append(p.gpa, .{ .offset = start, .len = end - start });
            at = end;
        }
        // Whole, where one run is all of it.
        return size != 0 and !(p.runs.items.len == 1 and p.runs.items[0].len == size);
    }

    fn sparse(p: *Packer, w: *TarWriter, e: Entry, r: *Io.File.Reader) Error!void {
        try w.begin(.{ .entry = e, .sparse = p.runs.items });
        for (p.runs.items) |run| {
            r.seekTo(run.offset) catch |err| switch (err) {
                error.EndOfStream => return p.fail(.size_mismatch, error.FileChanged),
                error.ReadFailed => return r.err orelse error.Unexpected,
                else => |known| return known,
            };
            try p.copyRun(r, w.contents(), run.len);
        }
        if ((try r.file.stat(p.io)).size != e.size) return p.fail(.size_mismatch, error.FileChanged);
        try w.end();
    }

    fn zipHeader(p: *const Packer, e: Entry) ZipWriter.Header {
        return .{ .entry = e, .size = e.size, .level = p.options.level, .method = p.options.method, .encryption = p.options.encryption };
    }

    /// Whether an entry has no contents to compress. A file is seen to have
    /// none: its sizes go in its header, as a forward reader needs a stored
    /// entry's.
    fn empty(p: *Packer, contents: ?*Io.File.Reader, size: u64) Error!bool {
        const r = contents orelse return true;
        if (size != 0) return false;
        var nowhere: Io.Writer = .failing;
        try p.copy(r, &nowhere, 0);
        return true;
    }

    fn stream(p: *Packer, w: *ZipWriter, h: ZipWriter.Header, contents: *Io.File.Reader) Error!void {
        const out = try w.begin(h);
        try p.copy(contents, out, h.entry.size);
        try w.end();
    }

    /// The next `len` bytes, whatever follows them: through the file
    /// reader's buffer, as the writer's may have no room to be read into.
    fn copyRun(p: *Packer, r: *Io.File.Reader, w: *Io.Writer, len: u64) Error!void {
        var left = len;
        var since: usize = 0;
        while (left != 0) {
            const held = r.interface.peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => return p.fail(.size_mismatch, error.FileChanged),
                error.ReadFailed => return r.err orelse error.Unexpected,
            };
            const bytes = held[0..@min(held.len, left)];
            try w.writeAll(bytes);
            r.interface.toss(bytes.len);
            left -= bytes.len;
            since += bytes.len;
            // A coarse step: one cancel check a MiB.
            if (since >= 1 << 20) {
                try p.io.checkCancel();
                since = 0;
            }
        }
    }

    /// Exactly `size` bytes, and the file's end after them.
    fn copy(p: *Packer, r: *Io.File.Reader, w: *Io.Writer, size: u64) Error!void {
        try p.copyRun(r, w, size);
        if (r.interface.peekGreedy(1)) |_| {
            return p.fail(.size_mismatch, error.FileChanged);
        } else |err| switch (err) {
            error.EndOfStream => {},
            error.ReadFailed => return r.err orelse error.Unexpected,
        }
    }
};
