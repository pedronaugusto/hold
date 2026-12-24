//! Extraction into a directory, for every format, with the hostile-input
//! rules on (docs/design.md): names checked, parents opened a component at a
//! time without following links, files written through airlock (a temp
//! beside the name, published by rename, `batch_len` at a time under one
//! barrier; or in place, the fast mode), links created after every file (a hard one before a
//! later entry replaces the file it names) and only where they stay inside, the last entry of a
//! name the one that stands, specials refused, permissions as Python's `data` filter leaves
//! them, every byte bounded.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const builtin = @import("builtin");
const aegis = @import("aegis");
const airlock = @import("airlock");
const Entry = @import("Entry.zig");
const Limits = @import("Limits.zig");
const Diagnostic = @import("Diagnostic.zig");
const name_ = @import("name.zig");
const time = @import("time.zig");
const TarReader = @import("tar/Reader.zig");
const ZipArchive = @import("zip/Archive.zig");
const ZipStream = @import("zip/Stream.zig");
const SevenzArchive = @import("sevenz/Archive.zig");

/// The archive to extract, already opened.
pub const Source = union(enum) {
    tar: *TarReader,
    zip: *ZipArchive,
    zip_stream: *ZipStream,
    /// Its password, for AES folders, is the archive's own (`open`'s).
    sevenz: *SevenzArchive,

    /// The limits the archive was opened with.
    fn limits(s: Source) Limits {
        return switch (s) {
            inline else => |a| a.options.limits,
        };
    }
};

pub const Options = struct {
    /// What each file and link is made durable to; `.none` is what every
    /// rival does by default.
    level: airlock.Level = .none,
    /// How a file reaches its name.
    place: Place = .rename,
    links: Links = .contained,
    specials: Specials = .refuse,
    mode: Mode = .data,
    /// Set each file's and directory's modification time to the archive's.
    times: bool = true,
    /// The most bytes the extraction writes, all entries together.
    total: ?Limits.Bytes = null,
    /// For AES-encrypted zip entries; a 7z archive takes its password
    /// when it is opened.
    password: ?*const aegis.SecretBytes = null,
    diagnostic: ?*Diagnostic = null,
};

pub const Place = enum {
    /// Written to a temp beside its name and renamed onto it when its
    /// batch commits: no partial file is ever under its name, and a name
    /// that was a link is replaced, never followed.
    rename,
    /// The fast mode: created under its own name, exclusively (airlock's
    /// `Temp.in_place`, so a link there is never followed), with no temp
    /// and no rename, as libarchive writes. A name already taken by a file
    /// or a link is removed first, as a rename would replace it. The name
    /// holds a partial file while it is written, and after a crash; one
    /// that fails is removed. For `level = .none` only, where no crash
    /// guarantee is asked: another level with it is a bug, and stops.
    in_place,
};

pub const Links = enum {
    /// A symbolic link is made only when its target stays inside the
    /// destination however it is followed (`name.checkLink`); a hard link
    /// only to a file this extraction wrote.
    contained,
    /// No links at all: a link entry is refused.
    refuse,
    /// Symbolic links as the archive says, wherever they point. Hard links
    /// are still held to files this extraction wrote.
    any_unsafe,
};

pub const Specials = enum {
    /// A device, a FIFO or an entry of kind `other` is `error.Special`.
    refuse,
    /// Passed over and counted.
    skip,
};

pub const Mode = enum {
    /// As Python's `data` filter: no set-user-ID, set-group-ID or sticky
    /// bit, no write for group or others, and the owner can always read
    /// and write (and enter a directory).
    data,
    /// The archive's permission bits, special bits included.
    exact_unsafe,
};

/// What an extraction did: the entries of each kind it extracted, one whose
/// name a later entry took among them.
pub const Summary = struct {
    files: u64 = 0,
    directories: u64 = 0,
    links: u64 = 0,
    skipped: u64 = 0,
    bytes: u64 = 0,
};

pub const Error = error{
    /// A name with a way out of the destination (`name.check`).
    UnsafeName,
    /// A symbolic link that could lead out, or whose target is longer than
    /// any path (`name.max_len`), or a hard link to anything but a file
    /// this extraction wrote; any link under `.refuse`.
    UnsafeLink,
    /// A parent of the entry is a symbolic link or not a directory.
    ThroughLink,
    /// A device, a FIFO or an `other` entry under `.refuse`.
    Special,
    /// More bytes than `Options.total`, names and link targets past the
    /// archive's `Limits.directory`, or another of its limits.
    LimitExceeded,
    /// The archive is malformed, truncated, or an entry's contents fail
    /// their CRC, size or MAC check; `Diagnostic` says which.
    Invalid,
    Truncated,
    Corrupt,
    /// A method warp has no decoder for, or an encryption hold refuses.
    UnsupportedMethod,
    UnsupportedEncryption,
    PasswordRequired,
    WrongPassword,
    /// Something of the archive the reader refuses (`zip.Stream`'s stored
    /// entries with descriptors).
    Unsupported,
    Canceled,
    ReadFailed,
    OutOfMemory,
} || FsError;

/// The filesystem's errors, from the calls extraction makes.
pub const FsError = airlock.CreateError || airlock.Batch.Error || airlock.SymLinkError || Io.Dir.OpenError || Io.Dir.CreateDirError ||
    airlock.HardLinkError || Io.Dir.DeleteFileError || Io.Dir.SetTimestampsError || Io.Dir.SetFilePermissionsError || Io.File.WritePositionalError || Io.Writer.Error;

/// How many files and directories one airlock batch makes durable
/// together. Each file's temp and parent stay open until its batch
/// commits, so a batch holds about twice this many descriptors.
pub const batch_len = 32;

/// Extracts every entry of `source` into `dir`.
pub fn extract(io: Io, gpa: Allocator, dir: Io.Dir, source: Source, options: Options) Error!Summary {
    aegis.assert.invariant(options.place == .rename or options.level == .none, "extract: files in place at level .none only");
    const publish = try gpa.create(Publish);
    defer gpa.destroy(publish);
    publish.* = .{ .batch = .init(&publish.slots) };
    var x: Extraction = .{ .io = io, .gpa = gpa, .root = .of(dir), .options = options, .walk = .{ .source = source }, .directory = source.limits().directory, .publish = publish };
    defer x.deinit();
    while (try x.walk.next(io, gpa, options)) |item| {
        x.entry = x.walk.index;
        try io.checkCancel();
        try x.one(item);
    }
    // Every file is published before a hard link may name it.
    try x.commit();
    try x.links();
    try x.directories();
    try x.commit();
    return x.summary;
}

/// The batch files and directories are made durable in: its slots, the
/// pendings it holds, and for each slot the entry it came from.
const Publish = struct {
    slots: [batch_len]airlock.Batch.Slot = undefined,
    pendings: [batch_len]airlock.Pending = undefined,
    entries: [batch_len]u64 = undefined,
    batch: airlock.Batch,
    used: u32 = 0,
    pending_count: u32 = 0,
    /// The last directory added, so a run of entries in one adds it once.
    last_dir: ?Io.Dir.Handle = null,
};

const Extraction = struct {
    io: Io,
    gpa: Allocator,
    /// The caller's, which it closes after `extract` returns.
    root: aegis.own.Unowned(Io.Dir),
    options: Options,
    walk: Walk,
    /// The entry being made, counted from zero: the diagnostic's.
    entry: u64 = 0,
    publish: *Publish,
    summary: Summary = .{},
    /// The names and link targets kept until the extraction ends: the files
    /// hard links may name, and the deferred work's.
    arena: std.heap.ArenaAllocator.State = .{},
    /// The bytes in `arena`, and the most there may be.
    kept: u64 = 0,
    directory: Limits.Bytes,
    /// Every name an entry took, each kept once, and what its entries made
    /// of it so far.
    names: std.StringHashMapUnmanaged(Name) = .empty,
    /// The links still to make, each list in the archive's order: hard links
    /// to files written, and those made only at the end, symbolic links and
    /// hard links to a name that held no file yet.
    hardlinks: std.ArrayList(Link) = .empty,
    late: std.ArrayList(Link) = .empty,
    dirs: std.ArrayList(DirFix) = .empty,
    /// The directories opened, by path, kept until the extraction ends or
    /// `max_open` are: the entries that follow in one need it again, and a
    /// batch's pendings are renamed through the directories they were
    /// created in.
    opened: std.StringHashMapUnmanaged(Io.Dir) = .empty,

    const max_open = 64;

    const Name = struct {
        /// The file its last entry gives it, one this extraction wrote: null
        /// for a directory, a symbolic link, and a hard link whose own file
        /// is not known yet.
        file: ?airlock.FileId = null,
        /// The last entry of the name on the disk already: a file, a
        /// directory, or a hard link made. An earlier entry's link is not
        /// made over it.
        placed: ?u64 = null,
        /// A hard link still to make takes its file from this name.
        wanted: bool = false,
    };
    const Link = struct {
        path: []const u8,
        entry: u64,
        to: union(enum) {
            /// A symbolic link's target.
            symbolic: []const u8,
            /// The name a hard link takes its file from, and the file there:
            /// it is made only to that file.
            file: struct { path: []const u8, id: airlock.FileId },
            /// The same, where no file was under the name yet.
            name: []const u8,
        },
    };
    const DirFix = struct {
        path: []const u8,
        mode: ?u32,
        mtime: ?Io.Timestamp,
        entry: u64,

        /// Deepest first, a directory's entries together, the last first.
        fn before(_: void, a: DirFix, b: DirFix) bool {
            const depths = std.math.order(depth(a.path), depth(b.path));
            if (depths != .eq) return depths == .gt;
            const paths = std.mem.order(u8, a.path, b.path);
            return if (paths != .eq) paths == .lt else a.entry > b.entry;
        }
    };

    fn deinit(x: *Extraction) void {
        x.walk.deinit();
        // After a failure: the batch's pendings are discarded.
        x.publish.batch.reset(x.io);
        x.release();
        x.closeOpened();
        x.opened.deinit(x.gpa);
        x.names.deinit(x.gpa);
        x.hardlinks.deinit(x.gpa);
        x.late.deinit(x.gpa);
        x.dirs.deinit(x.gpa);
        x.arena.promote(x.gpa).deinit();
    }

    /// A copy of a name or a link's target, kept until the extraction ends
    /// and counted against `Limits.directory`.
    fn keep(x: *Extraction, s: []const u8) error{ LimitExceeded, OutOfMemory }![]const u8 {
        if (s.len > Limits.left(x.directory, x.kept)) return x.fail(.directory_limit, error.LimitExceeded);
        x.kept += s.len;
        var arena = x.arena.promote(x.gpa);
        defer x.arena = arena.state;
        return arena.allocator().dupe(u8, s);
    }

    /// The name `path` taken by the entry being made, holding the file `id`
    /// or none: the name as it is kept, once however many entries it has.
    fn take(x: *Extraction, path: []const u8, id: ?airlock.FileId) error{ LimitExceeded, OutOfMemory }![]const u8 {
        if (x.names.getEntry(path)) |name| {
            name.value_ptr.file = id;
            return name.key_ptr.*;
        }
        const kept = try x.keep(path);
        try x.names.put(x.gpa, kept, .{ .file = id });
        return kept;
    }

    fn fail(x: *Extraction, reason: Diagnostic.Reason, e: anytype) @TypeOf(e) {
        Diagnostic.set(x.options.diagnostic, x.entry, 0, reason);
        return e;
    }

    fn one(x: *Extraction, item: Walk.Item) Error!void {
        const e = item.entry;
        // A 7z anti item deletes a file in an update: never extracted.
        if (item.anti) {
            x.summary.skipped += 1;
            return;
        }
        var buffer: [name_.max_len]u8 = undefined;
        const path = (name_.check(e.name, &buffer) catch return x.fail(.unsafe_name, error.UnsafeName)) orelse {
            // The destination itself (`./`): nothing to make.
            return;
        };
        switch (e.kind) {
            .directory => {
                _ = try x.dirOf(path, true);
                const kept = try x.take(path, null);
                x.names.getPtr(kept).?.placed = x.entry;
                try x.dirs.append(x.gpa, .{ .path = kept, .mode = e.mode, .mtime = e.mtime, .entry = x.entry });
                x.summary.directories += 1;
            },
            .file => try x.file(path, e, item.contents.?),
            .symlink => {
                if (x.options.links == .refuse) return x.fail(.unsafe_link, error.UnsafeLink);
                const target = if (item.link_contents) |l| l else e.link;
                // Before the target is kept until the links are made.
                if (target.len > name_.max_len) return x.fail(.unsafe_link, error.UnsafeLink);
                if (x.options.links == .contained) name_.checkLink(path, target) catch return x.fail(.unsafe_link, error.UnsafeLink);
                try x.late.append(x.gpa, .{ .path = try x.take(path, null), .entry = x.entry, .to = .{ .symbolic = try x.keep(target) } });
                x.summary.links += 1;
            },
            .hardlink => {
                if (x.options.links == .refuse) return x.fail(.unsafe_link, error.UnsafeLink);
                var target_buffer: [name_.max_len]u8 = undefined;
                const target = (name_.check(e.link, &target_buffer) catch return x.fail(.unsafe_link, error.UnsafeLink)) orelse return x.fail(.unsafe_link, error.UnsafeLink);
                // The file the name holds now, whatever is made of it later.
                if (x.names.getEntry(target)) |from| if (from.value_ptr.file) |id| {
                    from.value_ptr.wanted = true;
                    const held = from.key_ptr.*;
                    try x.hardlinks.append(x.gpa, .{ .path = try x.take(path, id), .entry = x.entry, .to = .{ .file = .{ .path = held, .id = id } } });
                    x.summary.links += 1;
                    return;
                };
                try x.late.append(x.gpa, .{ .path = try x.take(path, null), .entry = x.entry, .to = .{ .name = try x.keep(target) } });
                x.summary.links += 1;
            },
            .character_device, .block_device, .fifo, .other => switch (x.options.specials) {
                .refuse => return x.fail(.special, error.Special),
                .skip => x.summary.skipped += 1,
            },
        }
    }

    /// A file, written to a temp beside its name and published by rename
    /// when its batch commits, so a name that was a link is replaced,
    /// never followed; or written in place (`Place.in_place`).
    fn file(x: *Extraction, path: []const u8, e: Entry, contents: *Io.Reader) Error!void {
        // A hard link takes the file this one replaces.
        if (x.names.get(path)) |name| if (name.wanted) try x.linkWritten();
        const split = splitPath(path);
        const parent = try x.dirOf(split.dir, true);
        // After the parent: the directories made for it take slots too.
        try x.room();
        const p = x.publish;
        // The batch borrows the name until it commits.
        const kept = try x.take(path, null);
        const base = splitPath(kept).base;
        const pending = &p.pendings[p.pending_count];
        var create: airlock.CreateOptions = .{ .mode = .{ .exact = permissions(x.fileMode(e.mode)) } };
        if (x.options.place == .in_place) create.temp = .in_place;
        pending.* = airlock.create(x.io, parent, base, create) catch |err| switch (err) {
            // An earlier entry's file of the name, or the destination's own:
            // replaced, as a rename replaces it. A directory stays, and fails.
            error.PathAlreadyExists => if (x.options.place == .in_place) again: {
                try parent.deleteFile(x.io, base);
                break :again try airlock.create(x.io, parent, base, create);
            } else return err,
            else => return err,
        };
        var in_batch = false;
        defer if (!in_batch) pending.discard(x.io);
        var buffer: [64 * 1024]u8 = undefined;
        const w = pending.writer(x.io, &buffer);
        while (true) {
            // A coarse step: one cancel check a MiB.
            try x.io.checkCancel();
            const n = contents.stream(w, .limited(1 << 20)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return x.walk.contentsError(x.options),
                error.WriteFailed => return writeError(pending.cause()),
            };
            x.summary.bytes += n;
            if (x.options.total) |limit| if (Limits.over(limit, x.summary.bytes)) return x.fail(.entry_limit, error.LimitExceeded);
        }
        w.flush() catch return writeError(pending.cause());
        if (x.options.times) if (e.mtime) |t| {
            try pending.file().setTimestamps(x.io, .{ .modify_timestamp = stamp(t), .access_timestamp = stamp(e.atime) });
        };
        // Read from the file itself, which its rename keeps.
        const id = try airlock.FileId.of(x.io, pending.file());
        p.batch.addPending(x.io, pending, .replace); // `room` made space
        in_batch = true;
        p.pending_count += 1;
        x.added(x.entry);
        const name = x.names.getPtr(kept).?;
        name.file = id;
        name.placed = x.entry;
        x.summary.files += 1;
    }

    /// A free slot in the batch, committing it when full.
    fn room(x: *Extraction) Error!void {
        if (x.publish.used == batch_len) try x.commit();
    }

    fn added(x: *Extraction, entry: u64) void {
        x.publish.entries[x.publish.used] = entry;
        x.publish.used += 1;
    }

    /// A directory whose entries or metadata changed, made durable with
    /// the batch: the root, or one of `opened`, which stays open until the
    /// batch commits. Its handle and not its path, which the directory's own
    /// permissions or a parent's, set before the commit, may no longer let
    /// this process open.
    fn touch(x: *Extraction, dir: Io.Dir, entry: u64) Error!void {
        if (x.options.level == .none) return;
        if (x.publish.last_dir) |last| if (last == dir.handle) return;
        try x.room(); // it closes none of `opened`
        if (dir.handle == x.root.get().handle) {
            // The caller's, which may not be one a sync takes.
            x.publish.batch.addDirPath(dir, ".");
        } else x.publish.batch.addDir(dir);
        x.added(entry);
        x.publish.last_dir = dir.handle;
    }

    /// Makes the batch durable at the level: renames its pendings in
    /// order and syncs what it holds, under one barrier.
    fn commit(x: *Extraction) Error!void {
        const p = x.publish;
        defer x.release();
        _ = p.batch.commit(x.io, .{ .level = x.options.level }) catch |err| {
            // The entry whose file failed, when its slot is one of the batch's
            // entries; the commit's error is returned either way.
            if (p.batch.failure()) |f| {
                const at = f.slot.raw();
                if (at < p.used) Diagnostic.set(x.options.diagnostic, p.entries[at], 0, .filesystem);
            }
            p.batch.reset(x.io);
            return err;
        };
    }

    /// Empties the batch.
    fn release(x: *Extraction) void {
        const p = x.publish;
        p.used = 0;
        p.pending_count = 0;
        p.last_dir = null;
    }

    fn fileMode(x: *const Extraction, mode: ?u32) u32 {
        const m = mode orelse 0o644;
        return switch (x.options.mode) {
            .data => (m | 0o600) & 0o755,
            .exact_unsafe => m & 0o7777,
        };
    }

    fn dirMode(x: *const Extraction, mode: ?u32) u32 {
        const m = mode orelse 0o755;
        return switch (x.options.mode) {
            .data => (m | 0o700) & 0o755,
            .exact_unsafe => m & 0o7777,
        };
    }

    /// The links still to make, in the archive's order and after every file:
    /// no entry is ever written through one.
    fn links(x: *Extraction) Error!void {
        const written = x.hardlinks.items;
        var next: usize = 0;
        for (x.late.items) |l| {
            while (next < written.len and written[next].entry < l.entry) : (next += 1) try x.link(written[next]);
            try x.link(l);
        }
        for (written[next..]) |l| try x.link(l);
    }

    /// The hard links to files written so far, before one of those files is
    /// replaced. A file written later over such a link replaces it, as it
    /// would any file: nothing is written through a hard link.
    fn linkWritten(x: *Extraction) Error!void {
        const entry = x.entry;
        // A link's failure keeps the link's entry, already on the diagnostic.
        defer x.entry = entry;
        // Published, so that a link may name them.
        try x.commit();
        for (x.hardlinks.items) |l| try x.link(l);
        x.hardlinks.clearRetainingCapacity();
    }

    /// Makes one link, unless a later entry's file or directory has its name.
    fn link(x: *Extraction, l: Link) Error!void {
        x.entry = l.entry;
        const name = x.names.getPtr(l.path).?;
        const replaced = if (name.placed) |at| at > l.entry else false;
        switch (l.to) {
            // Its target was checked as the entry was read.
            .symbolic => |target| if (!replaced) {
                const split = splitPath(l.path);
                const parent = try x.dirOf(split.dir, true);
                // Made durable with the batch, through its directory.
                _ = try airlock.symLink(x.io, parent, target, split.base, .{ .sync = .{ .level = .none } });
                // A file this extraction wrote of the name is gone, the link
                // in its place: a hard link to the name would link the link
                // itself, whose target was checked only where it stands and
                // can lead out from a shallower name.
                name.file = null;
                try x.touch(parent, l.entry);
            },
            .file => |from| {
                x.names.getPtr(from.path).?.wanted = false;
                if (!replaced) try x.hardLink(l, from.path, from.id);
            },
            .name => |target| if (!replaced) {
                const held = if (x.names.get(target)) |from| from.file else null;
                const id = held orelse return x.fail(.unsafe_link, error.UnsafeLink);
                try x.hardLink(l, target, id);
                name.file = id;
            },
        }
    }

    /// Makes the hard link `l` to the file `id` under the name `target`.
    fn hardLink(x: *Extraction, l: Link, target: []const u8, id: airlock.FileId) Error!void {
        const from = splitPath(target);
        const to = splitPath(l.path);
        // Room for both at once, so opening the second never closes the
        // first.
        try x.reserve(depth(from.dir) + depth(to.dir));
        const from_dir = try x.openPath(from.dir, false);
        // The name still holds the file written there, the link itself
        // asked and never followed: a link (which `airlock.hardLink` would
        // link itself), a directory, or any other file is refused, whatever
        // the bookkeeping says.
        if (!try x.holds(from_dir, from.base, id)) return x.fail(.unsafe_link, error.UnsafeLink);
        const to_dir = try x.openPath(to.dir, true);
        // The file is under the new name already, which may be the old
        // one: removing it could remove the file.
        if (!try x.holds(to_dir, to.base, id)) {
            to_dir.deleteFile(x.io, to.base) catch |err| switch (err) {
                error.FileNotFound => {},
                else => |other| return other,
            };
            try airlock.hardLink(x.io, from_dir, from.base, to_dir, to.base);
            try x.touch(to_dir, l.entry);
        }
        x.names.getPtr(l.path).?.placed = l.entry;
    }

    /// Whether the name `base` of `dir`, not followed, is the file `id`.
    fn holds(x: *Extraction, dir: Io.Dir, base: []const u8, id: airlock.FileId) Error!bool {
        const there = airlock.FileId.ofPath(x.io, dir, base, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return false,
            else => |other| return other,
        };
        return there.eql(id);
    }

    /// Directories' permissions and times, last and deepest first, each
    /// directory's from its last entry: writing a directory's entries
    /// changes its time, and a read-only directory must still take them.
    fn directories(x: *Extraction) Error!void {
        std.mem.sort(DirFix, x.dirs.items, {}, DirFix.before);
        for (x.dirs.items, 0..) |d, i| {
            if (i != 0 and std.mem.eql(u8, d.path, x.dirs.items[i - 1].path)) continue;
            x.entry = d.entry;
            const split = splitPath(d.path);
            // Opened first where the batch syncs it: its new permissions may
            // refuse the open. Its parent is opened on the way, so asking for
            // that closes nothing.
            const dir = if (x.options.level != .none) try x.dirOf(d.path, true) else null;
            const parent = try x.dirOf(split.dir, true);
            if (builtin.target.os.tag != .windows) try parent.setFilePermissions(x.io, split.base, permissions(x.dirMode(d.mode)), .{ .follow_symlinks = false });
            if (x.options.times) if (d.mtime) |t| {
                try airlock.setTimes(x.io, parent, split.base, .{ .modify_timestamp = stamp(t) });
            };
            if (dir) |opened| try x.touch(opened, d.entry);
        }
    }

    /// The directory `path` names, made where `create` and missing,
    /// opened a component at a time from its nearest opened ancestor and
    /// never through a link: a component that is a link, or a file, is
    /// `error.ThroughLink`. Every directory opened stays in `opened`, which
    /// closes it: the caller is lent it, until the next call.
    fn dirOf(x: *Extraction, path: []const u8, create: bool) Error!Io.Dir {
        if (path.len == 0) return x.root.get();
        if (x.opened.get(path)) |d| return d;
        try x.reserve(depth(path));
        return x.openPath(path, create);
    }

    /// `dirOf` within the room already reserved: it closes none, so a
    /// caller that reserved for two directories holds both.
    fn openPath(x: *Extraction, path: []const u8, create: bool) Error!Io.Dir {
        if (path.len == 0) return x.root.get();
        if (x.opened.get(path)) |d| return d;
        // The nearest ancestor already open.
        var d = x.root.get();
        var pos: usize = 0;
        var end = path.len;
        while (std.mem.findScalarLast(u8, path[0..end], '/')) |slash| : (end = slash) {
            if (x.opened.get(path[0..slash])) |a| {
                d = a;
                pos = slash + 1;
                break;
            }
        }
        var it = std.mem.splitScalar(u8, path[pos..], '/');
        while (it.next()) |part| {
            const next = x.openReal(d, part) catch |err| switch (err) {
                error.FileNotFound => blk: {
                    if (!create) return err;
                    d.createDir(x.io, part, permissions(0o755)) catch |c| switch (c) {
                        error.PathAlreadyExists => {},
                        else => |other| return other,
                    };
                    // The directory it was made in gained a name.
                    try x.touch(d, x.entry);
                    break :blk x.openReal(d, part) catch |again| return x.through(again);
                },
                else => |other| return x.through(other),
            };
            errdefer next.close(x.io);
            const key = try x.gpa.dupe(u8, path[0 .. pos + part.len]);
            errdefer x.gpa.free(key);
            try x.opened.put(x.gpa, key, next);
            d = next;
            pos += part.len + 1;
        }
        return d;
    }

    /// The directory `part` of `d`, never a link. POSIX refuses one at the open; Windows opens
    /// the link itself, which a create under it finds empty, so what it opened is asked. Opened
    /// to be read where a batch syncs it: a handle Linux opens for its path alone takes no sync.
    fn openReal(x: *Extraction, d: Io.Dir, part: []const u8) OpenRealError!Io.Dir {
        const next = try d.openDir(x.io, part, .{ .follow_symlinks = false, .iterate = x.options.level != .none });
        if (builtin.target.os.tag != .windows) return next;
        errdefer next.close(x.io);
        if ((try airlock.stat(x.io, next, "", .{})).kind == .sym_link) return error.NotDir;
        return next;
    }

    /// A link or a file where a directory was wanted.
    fn through(x: *Extraction, err: OpenRealError) Error {
        return switch (err) {
            error.SymLinkLoop, error.NotDir => x.fail(.through_link, error.ThroughLink),
            else => |other| other,
        };
    }

    /// Room in `opened` for `n` more directories: when there is none,
    /// every one opened is closed.
    fn reserve(x: *Extraction, n: usize) Error!void {
        if (x.opened.count() + n > max_open) try x.forget();
    }

    /// Closes every directory opened, once the pendings renamed through
    /// them are published.
    fn forget(x: *Extraction) Error!void {
        try x.commit();
        x.closeOpened();
    }

    fn closeOpened(x: *Extraction) void {
        var it = x.opened.iterator();
        while (it.next()) |kv| {
            kv.value_ptr.close(x.io);
            x.gpa.free(kv.key_ptr.*);
        }
        x.opened.clearRetainingCapacity();
    }
};

/// The file error behind a temp's `WriteFailed`, which airlock keeps.
fn writeError(cause: ?anyerror) Error {
    const c = cause orelse return error.WriteFailed;
    inline for (@typeInfo(Io.File.WritePositionalError).error_set.error_names.?) |n| {
        if (c == @field(anyerror, n)) return @field(Io.File.WritePositionalError, n);
    }
    return error.WriteFailed;
}

const OpenRealError = Io.Dir.OpenError || airlock.StatError;

/// The directories in `path`, itself included.
fn depth(path: []const u8) usize {
    return if (path.len == 0) 0 else std.mem.countScalar(u8, path, '/') + 1;
}

fn splitPath(path: []const u8) struct { dir: []const u8, base: []const u8 } {
    const slash = std.mem.findScalarLast(u8, path, '/') orelse return .{ .dir = "", .base = path };
    return .{ .dir = path[0..slash], .base = path[slash + 1 ..] };
}

/// An entry's time as a file is given it: on Windows the nearest one a
/// FILETIME holds, past which std has none to convert it to.
fn stamp(t: ?Io.Timestamp) Io.File.SetTimestamp {
    const at = t orelse return .unchanged;
    return .{ .new = if (builtin.target.os.tag == .windows) time.withinFiletime(at) else at };
}

fn permissions(mode: u32) Io.File.Permissions {
    if (@hasDecl(Io.File.Permissions, "fromMode")) return .fromMode(@intCast(mode));
    return .default_file;
}

/// Each format's entries and contents, one at a time.
const Walk = struct {
    source: Source,
    /// The item given last, counted from zero.
    index: u64 = 0,
    /// Items asked for.
    asked: u64 = 0,
    /// zip through the central directory: where the records are, the
    /// open entry's contents and its local extra fields.
    records: ?ZipArchive.Iterator = null,
    zip_contents: ZipArchive.Contents = undefined,
    zip_open: bool = false,
    local_extra: std.ArrayList(u8) = .empty,
    /// A symbolic link's target, read from its contents: one byte past the
    /// longest shows a longer one.
    link_buffer: [name_.max_len + 1]u8 = undefined,
    /// The next 7z item.
    sevenz_next: usize = 0,
    gpa: Allocator = undefined,

    const Item = struct {
        entry: Entry,
        contents: ?*Io.Reader,
        link_contents: ?[]const u8 = null,
        anti: bool = false,
    };

    fn deinit(w: *Walk) void {
        if (w.zip_open) w.zip_contents.deinit();
        w.local_extra.deinit(w.gpa);
    }

    fn next(w: *Walk, io: Io, gpa: Allocator, options: Options) Error!?Item {
        _ = io;
        w.gpa = gpa;
        w.index = w.asked;
        w.asked += 1;
        switch (w.source) {
            .tar => |r| {
                const e = (r.next() catch |err| return mapTar(err)) orelse return null;
                return .{ .entry = e, .contents = r.contents() };
            },
            .zip_stream => |s| {
                const r = (s.next() catch |err| return mapStream(err)) orelse return null;
                var item: Item = .{ .entry = r.entry, .contents = s.contents() };
                if (r.entry.kind == .symlink) item.link_contents = try w.readLink(r.entry, s.contents(), options);
                return item;
            },
            .zip => |a| {
                if (w.records == null) w.records = a.iterate();
                if (w.zip_open) {
                    w.zip_contents.deinit();
                    w.zip_open = false;
                }
                const central = w.records.?.next() orelse return null;
                const r = a.local(central, &w.local_extra) catch |err| return switch (err) {
                    error.Invalid => error.Invalid,
                    error.LimitExceeded => error.LimitExceeded,
                    error.Truncated => error.Truncated,
                    error.ReadFailed => error.ReadFailed,
                    error.OutOfMemory => error.OutOfMemory,
                };
                var item: Item = .{ .entry = r.entry, .contents = null };
                if (r.entry.kind == .file or r.entry.kind == .symlink) {
                    a.contents(&w.zip_contents, r, &.{}, .{ .password = options.password }) catch |err| return mapContents(err);
                    w.zip_open = true;
                    item.contents = w.zip_contents.reader();
                    if (r.entry.kind == .symlink) item.link_contents = try w.readLink(r.entry, item.contents.?, options);
                }
                return item;
            },
            .sevenz => |a| {
                const items = a.entries();
                if (w.sevenz_next == items.len) return null;
                const it = items[w.sevenz_next];
                w.sevenz_next += 1;
                var item: Item = .{ .entry = it.entry, .contents = null, .anti = it.anti };
                if (it.anti) return item;
                item.contents = a.contents(it, &.{}) catch |err| return mapSevenz(err);
                if (it.entry.kind == .symlink) item.link_contents = try w.readLink(it.entry, item.contents.?, options);
                return item;
            },
        }
    }

    /// The target of link `e`, which zip and 7z keep as its contents: read
    /// to their end, so checked as any are, and refused past the longest
    /// path without being read whole.
    fn readLink(w: *Walk, e: Entry, r: *Io.Reader, options: Options) Error![]const u8 {
        // Refused whatever it says.
        if (options.links == .refuse) return "";
        const n = if (e.size > name_.max_len) w.link_buffer.len else r.readSliceShort(&w.link_buffer) catch return w.contentsError(options);
        if (n > name_.max_len) {
            Diagnostic.set(options.diagnostic, w.index, 0, .unsafe_link);
            return error.UnsafeLink;
        }
        return w.link_buffer[0..n];
    }

    /// What a contents reader of any format fails with.
    const Failure = TarReader.ContentsError || ZipStream.ContentsError || ZipArchive.Contents.Error || SevenzArchive.Error;

    /// What was wrong behind a contents reader's `ReadFailed`, the reason
    /// on the diagnostic where the entry's own bytes are at fault.
    fn contentsError(w: *Walk, options: Options) Error {
        const failure: ?Failure = switch (w.source) {
            .tar => |r| r.err(),
            .zip_stream => |s| s.err(),
            .zip => if (w.zip_open) w.zip_contents.err() else null,
            .sevenz => |a| a.err(),
        };
        const reason: Diagnostic.Reason, const e: Error = switch (failure orelse return error.ReadFailed) {
            error.Truncated => .{ .truncated, error.Truncated },
            error.WrongPassword => .{ .authentication, error.WrongPassword },
            error.AuthenticationFailed => .{ .authentication, error.Corrupt },
            error.SizeMismatch => .{ .size_mismatch, error.Corrupt },
            error.CrcMismatch => .{ .crc_mismatch, error.Corrupt },
            error.CorruptStream => .{ .codec, error.Corrupt },
            error.InvalidDescriptor => .{ .header_field, error.Corrupt },
            error.Canceled => return error.Canceled,
            error.LimitExceeded => return error.LimitExceeded,
            error.OutOfMemory => return error.OutOfMemory,
        };
        Diagnostic.set(options.diagnostic, w.index, 0, reason);
        return e;
    }
};

fn mapTar(err: TarReader.NextError) Error {
    return switch (err) {
        error.Invalid => error.Invalid,
        error.Truncated => error.Truncated,
        error.LimitExceeded => error.LimitExceeded,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapStream(err: ZipStream.NextError) Error {
    return switch (err) {
        error.Invalid => error.Invalid,
        error.Unsupported => error.Unsupported,
        error.LimitExceeded => error.LimitExceeded,
        error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapContents(err: ZipArchive.ContentsError) Error {
    return switch (err) {
        error.Invalid => error.Invalid,
        error.UnsupportedMethod => error.UnsupportedMethod,
        error.UnsupportedEncryption => error.UnsupportedEncryption,
        error.PasswordRequired => error.PasswordRequired,
        error.WrongPassword => error.WrongPassword,
        error.LimitExceeded => error.LimitExceeded,
        error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapSevenz(err: SevenzArchive.ContentsError) Error {
    return switch (err) {
        error.Invalid => error.Invalid,
        error.UnsupportedMethod => error.UnsupportedMethod,
        error.UnsupportedEncryption => error.UnsupportedEncryption,
        error.PasswordRequired => error.PasswordRequired,
        error.LimitExceeded => error.LimitExceeded,
        error.Corrupt => error.Corrupt,
        error.Truncated => error.Truncated,
        error.Canceled => error.Canceled,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}
