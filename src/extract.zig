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
const Walk = @import("Walk.zig");
const platform = @import("platform.zig");
const TarReader = @import("tar/Reader.zig");

/// The archive to extract, already opened.
pub const Source = Walk.Source;

pub const Options = struct {
    /// What each file and link is made durable to; `.none` is what every
    /// rival does by default.
    level: airlock.Level = .none,
    /// How a file reaches its name.
    place: Place = .rename,
    links: Links = .contained,
    specials: Specials = .refuse,
    /// What an entry does to a name that was in the destination before the
    /// extraction.
    existing: Existing = .replace,
    mode: Mode = .data,
    /// Set each file's and directory's modification time to the archive's.
    times: bool = true,
    owners: Owners = .leave,
    attributes: Attributes = .leave,
    /// The most bytes the extraction writes, all entries together.
    total: ?Limits.Bytes = null,
    /// For encrypted zip entries; a 7z archive takes its password when it
    /// is opened.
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
    /// only to a file this extraction wrote, or one it kept under an entry's
    /// name (`Existing.keep`).
    contained,
    /// No links at all: a link entry is refused.
    refuse,
    /// Symbolic links as the archive says, wherever they point. Hard links
    /// are still held to the same files.
    any_unsafe,
};

pub const Specials = enum {
    /// A device, a FIFO or an entry of kind `other` is `error.Special`.
    refuse,
    /// Passed over and counted.
    skip,
};

/// What becomes of a name the destination already held. Between the
/// archive's own entries the last of a name stands, whatever is asked here.
/// Directories merge: what is in one is asked about name by name, and one
/// that was there keeps its permissions and times unless names are
/// replaced. A name that folds onto another entry's, on a filesystem that
/// ignores case, may count as held.
pub const Existing = enum {
    /// The entry takes the name; a directory with something in it is never
    /// replaced by a file.
    replace,
    /// The entry is passed over and counted in `Summary.kept`, its contents
    /// not read. Hard links to it name the file that was there.
    keep,
    /// `error.PathAlreadyExists`.
    refuse,
};

pub const Mode = enum {
    /// As Python's `data` filter: no set-user-ID, set-group-ID or sticky
    /// bit, no write for group or others, and the owner can always read
    /// and write (and enter a directory).
    data,
    /// The archive's permission bits, special bits included.
    exact_unsafe,
};

/// Whose the files are.
pub const Owners = enum {
    /// Those of the process that extracts, as the system gives any new file.
    leave,
    /// The user and group the archive has for each entry, by number; an
    /// entry it has none for is left. The names a tar has beside them are not
    /// looked up: they are another machine's, and may be someone else's here.
    /// It takes a process that may give files away (root, on most systems):
    /// for another it is `error.PermissionDenied`, not files that are partly
    /// right. A file is given away before its permissions are set, so under
    /// `Mode.exact_unsafe` a set-user-ID bit is only ever the archive's
    /// user's. Windows has no such numbers, and this does nothing there.
    ids,
};

/// What becomes of the extended attributes a tar has for its entries. No
/// other format here has any.
pub const Attributes = enum {
    leave,
    /// Those that are data to the system, on files and directories: on Linux
    /// the `user.` names, and on macOS every name but Apple's own
    /// (`com.apple.`) and Linux's other namespaces. What grants or marks
    /// something is passed over and counted, whatever is asked:
    /// capabilities, access lists, security labels, quarantine. A filesystem
    /// that keeps none is `error.AttributesUnsupported`; on any other system
    /// all are passed over.
    user,
};

/// What an extraction did: the entries of each kind it extracted, one whose
/// name a later entry took among them.
pub const Summary = struct {
    files: u64 = 0,
    directories: u64 = 0,
    links: u64 = 0,
    /// Entries passed over: specials under `.skip`, anti items, and those
    /// the caller did not choose.
    skipped: u64 = 0,
    /// Entries whose name was there and stays, under `Existing.keep`. A file
    /// written before another process took its name is not put in its place,
    /// and counts in `files`.
    kept: u64 = 0,
    /// Extended attributes passed over, under `Attributes.user`.
    attributes_skipped: u64 = 0,
    bytes: u64 = 0,
};

pub const Error = error{
    /// A name with a way out of the destination (`name.check`).
    UnsafeName,
    /// A symbolic link that could lead out, or whose target is longer than
    /// any path (`name.max_len`), or a hard link to anything but a file
    /// this extraction wrote or kept; any link under `.refuse`.
    UnsafeLink,
    /// A parent of the entry is a symbolic link or not a directory.
    ThroughLink,
    /// A device, a FIFO or an `other` entry under `.refuse`.
    Special,
    /// More bytes than `Options.total`, names and link targets past the
    /// archive's `Limits.directory`, or another of its limits.
    LimitExceeded,
} || Walk.Error || FsError;

/// The filesystem's errors, from the calls extraction makes.
pub const FsError = airlock.CreateError || airlock.Batch.Error || airlock.SymLinkError || Io.Dir.OpenError || Io.Dir.CreateDirError ||
    airlock.HardLinkError || Io.Dir.DeleteFileError || Io.Dir.SetTimestampsError || Io.Dir.SetFilePermissionsError || Io.File.WritePositionalError || Io.Writer.Error ||
    airlock.RenamePreserveUnsyncedError || Io.Dir.SetFileOwnerError || Io.File.SetOwnerError || Io.File.SetPermissionsError || Io.File.SetLengthError || Io.File.SeekError || platform.SetAttributeError;

/// How many files and directories one airlock batch makes durable
/// together. Each file's temp and parent stay open until its batch
/// commits, so a batch holds about twice this many descriptors.
pub const batch_len = 32;

/// Extracts every entry of `source` into `dir`.
pub fn extract(io: Io, gpa: Allocator, dir: Io.Dir, source: Source, options: Options) Error!Summary {
    return run(io, gpa, dir, source, options, Every{});
}

/// Extracts the entries of `source` that `chooser` chooses, each under the
/// name it gives. `chooser` has
/// `choose(entry: Entry, buffer: *[name.max_len]u8) ?[]const u8`, asked
/// once an entry in the archive's order: null passes the entry over,
/// `entry.name` takes it as it is, and another name, which `buffer` may hold,
/// renames it. Whatever it returns is checked as the archive's own names
/// are, and a symbolic link from the place it is made at. A hard link
/// follows the file it names to its new name; one to a file passed over is
/// `error.UnsafeLink`. A directory passed over is still made where an entry
/// under it is chosen. `name.strip` drops leading components.
pub fn extractChosen(io: Io, gpa: Allocator, dir: Io.Dir, source: Source, options: Options, chooser: anytype) Error!Summary {
    return run(io, gpa, dir, source, options, chooser);
}

/// Every entry under its own name.
const Every = struct {
    fn choose(_: Every, entry: Entry, _: *[name_.max_len]u8) ?[]const u8 {
        return entry.name;
    }
};

fn run(io: Io, gpa: Allocator, dir: Io.Dir, source: Source, options: Options, chooser: anytype) Error!Summary {
    aegis.assert.invariant(options.place == .rename or options.level == .none, "extract: files in place at level .none only");
    const publish = try gpa.create(Publish);
    defer gpa.destroy(publish);
    publish.* = .{ .batch = .init(&publish.slots) };
    var x: Extraction = .{
        .io = io,
        .gpa = gpa,
        .root = .of(dir),
        .options = options,
        .walk = .init(source, .{ .password = options.password, .diagnostic = options.diagnostic }),
        .directory = source.limits().directory,
        .publish = publish,
        .choosing = @TypeOf(chooser) != Every,
    };
    defer x.deinit();
    while (try x.walk.next()) |item| {
        x.entry = x.walk.index;
        try io.checkCancel();
        // A 7z anti item deletes a file in an update: never extracted.
        if (item.anti) {
            x.summary.skipped += 1;
            continue;
        }
        var buffer: [name_.max_len]u8 = undefined;
        const chosen = chooser.choose(item.entry, &buffer) orelse {
            x.summary.skipped += 1;
            x.forgetName(item.entry.name);
            continue;
        };
        try x.one(item.entry, chosen);
    }
    // Every file is published before a hard link may name it.
    try x.commit();
    try x.links();
    try x.directories();
    try x.commit();
    return x.summary;
}

/// Whether files here have an owner and a group by number.
const has_owners = @typeInfo(Io.File.Uid) == .int and builtin.target.os.tag != .windows;

/// The user and group an entry is given; null is left as it is.
const Ids = struct {
    uid: ?Io.File.Uid = null,
    gid: ?Io.File.Gid = null,

    fn none(ids: Ids) bool {
        return ids.uid == null and ids.gid == null;
    }
};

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
    /// Whether the caller names the entries: then the name each of the
    /// archive's names was last extracted under, both checked, for the hard
    /// links that name it.
    choosing: bool,
    renamed: std.StringHashMapUnmanaged([]const u8) = .empty,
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
        /// What was there before the extraction stays (`Existing.keep`, and
        /// any directory merged into).
        kept: bool = false,
    };
    const Link = struct {
        path: []const u8,
        entry: u64,
        /// A symbolic link's own.
        ids: Ids = .{},
        to: union(enum) {
            /// A symbolic link's target.
            symbolic: []const u8,
            /// The name a hard link takes its file from, and the file there:
            /// it is made only to that file.
            file: struct { path: []const u8, id: airlock.FileId },
            /// The archive's name for it, where no file was under it yet.
            name: []const u8,
        },
    };
    const DirFix = struct {
        path: []const u8,
        mode: ?u32,
        mtime: ?Io.Timestamp,
        ids: Ids,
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
        x.renamed.deinit(x.gpa);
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

    /// `raw` as a hard link would ask for it, null where none can: a link's
    /// target is checked the same, so none can give a name refused.
    fn askable(raw: []const u8, buffer: *[name_.max_len]u8) ?[]const u8 {
        return name_.check(raw, buffer) catch null;
    }

    /// The archive's name `raw` extracted under `path`, a name taken.
    fn rename(x: *Extraction, raw: []const u8, path: []const u8) error{ LimitExceeded, OutOfMemory }!void {
        if (!x.choosing) return;
        var buffer: [name_.max_len]u8 = undefined;
        const from = askable(raw, &buffer) orelse return;
        const to = x.names.getKey(path).?;
        if (x.renamed.getPtr(from)) |held| {
            held.* = to;
            return;
        }
        const key = if (std.mem.eql(u8, from, to)) to else try x.keep(from);
        try x.renamed.put(x.gpa, key, to);
    }

    /// The archive's name `raw` is an entry that is not extracted: no hard
    /// link finds an earlier one's file by it.
    fn forgetName(x: *Extraction, raw: []const u8) void {
        if (!x.choosing) return;
        var buffer: [name_.max_len]u8 = undefined;
        const from = askable(raw, &buffer) orelse return;
        _ = x.renamed.remove(from);
    }

    /// The name the archive's `target`, checked, was extracted under.
    fn nameOf(x: *const Extraction, target: []const u8) ?[]const u8 {
        return if (x.choosing) x.renamed.get(target) else target;
    }

    /// The entry `e` extracted under `chosen`.
    fn one(x: *Extraction, e: Entry, chosen: []const u8) Error!void {
        var buffer: [name_.max_len]u8 = undefined;
        const path = (name_.check(chosen, &buffer) catch return x.fail(.unsafe_name, error.UnsafeName)) orelse {
            // The destination itself (`./`): nothing to make.
            return;
        };
        switch (e.kind) {
            .directory => try x.directory_(path, e),
            .file => if (!try x.keeps(path)) try x.file(path, e),
            .symlink => {
                if (x.options.links == .refuse) return x.fail(.unsafe_link, error.UnsafeLink);
                if (!try x.keeps(path)) {
                    const target = try x.walk.link(e);
                    // Before the target is kept until the links are made.
                    if (target.len > name_.max_len) return x.fail(.unsafe_link, error.UnsafeLink);
                    if (x.options.links == .contained) name_.checkLink(path, target) catch return x.fail(.unsafe_link, error.UnsafeLink);
                    try x.late.append(x.gpa, .{ .path = try x.take(path, null), .entry = x.entry, .ids = try x.idsOf(e), .to = .{ .symbolic = try x.keep(target) } });
                    x.summary.links += 1;
                }
            },
            .hardlink => {
                if (x.options.links == .refuse) return x.fail(.unsafe_link, error.UnsafeLink);
                if (!try x.keeps(path)) try x.hardLinkLater(path, e);
            },
            .character_device, .block_device, .fifo, .other => {
                if (x.options.specials == .refuse) return x.fail(.special, error.Special);
                x.summary.skipped += 1;
                return x.forgetName(e.name);
            },
        }
        try x.rename(e.name, path);
    }

    fn directory_(x: *Extraction, path: []const u8, e: Entry) Error!void {
        // Asked before it is made. One merged into keeps what it was given.
        const merged = if (x.names.get(path)) |name| name.kept else try x.standing(path) != null;
        const dir = try x.dirOf(path, true);
        const kept = try x.take(path, null);
        const name = x.names.getPtr(kept).?;
        name.placed = x.entry;
        name.kept = merged;
        if (!merged) {
            try x.dirs.append(x.gpa, .{ .path = kept, .mode = e.mode, .mtime = e.mtime, .ids = try x.idsOf(e), .entry = x.entry });
            if (x.options.attributes != .leave) {
                // Opened to be read: Linux takes no attribute through a handle
                // opened for its path alone.
                const readable = try dir.openDir(x.io, ".", .{ .iterate = true });
                defer readable.close(x.io);
                try x.setAttributes(readable.handle);
            }
        }
        x.summary.directories += 1;
    }

    /// The hard link `e` under `path`, to make once its file is written.
    fn hardLinkLater(x: *Extraction, path: []const u8, e: Entry) Error!void {
        var target_buffer: [name_.max_len]u8 = undefined;
        const target = (name_.check(e.link, &target_buffer) catch return x.fail(.unsafe_link, error.UnsafeLink)) orelse return x.fail(.unsafe_link, error.UnsafeLink);
        x.summary.links += 1;
        // The file the name holds now, whatever is made of it later.
        if (x.nameOf(target)) |under| if (x.names.getEntry(under)) |from| if (from.value_ptr.file) |id| {
            from.value_ptr.wanted = true;
            const held = from.key_ptr.*;
            return x.hardlinks.append(x.gpa, .{ .path = try x.take(path, id), .entry = x.entry, .to = .{ .file = .{ .path = held, .id = id } } });
        };
        try x.late.append(x.gpa, .{ .path = try x.take(path, null), .entry = x.entry, .to = .{ .name = try x.keep(target) } });
    }

    /// Something under a name before the extraction, and its identity where
    /// it is a file.
    const Standing = struct { file: ?airlock.FileId };

    /// What was under `path`, no entry's yet, before the extraction; null
    /// where nothing was, and where names are replaced, which need not know.
    fn standing(x: *Extraction, path: []const u8) Error!?Standing {
        if (x.options.existing == .replace) return null;
        const split = splitPath(path);
        const parent = x.dirOf(split.dir, false) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => |other| return other,
        };
        const there = airlock.stat(x.io, parent, split.base, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => |other| return other,
        };
        if (there.kind != .file) return .{ .file = null };
        return .{ .file = try airlock.FileId.ofPath(x.io, parent, split.base, .{ .follow_symlinks = false }) };
    }

    /// Whether the entry being made is passed over for what was under
    /// `path` before the extraction, or refused for it.
    fn keeps(x: *Extraction, path: []const u8) Error!bool {
        if (x.names.get(path)) |name| {
            if (!name.kept) return false;
            // A directory merged into is no file's to keep out.
            if (x.options.existing == .refuse) return x.fail(.filesystem, error.PathAlreadyExists);
            x.summary.kept += 1;
            return true;
        }
        try x.keepStanding(path, try x.standing(path) orelse return false);
        return true;
    }

    /// `there` keeps `path`, or its entry is refused.
    fn keepStanding(x: *Extraction, path: []const u8, there: Standing) Error!void {
        if (x.options.existing == .refuse) return x.fail(.filesystem, error.PathAlreadyExists);
        const kept = try x.take(path, there.file);
        x.names.getPtr(kept).?.kept = true;
        x.summary.kept += 1;
    }

    /// A file, written to a temp beside its name and published by rename
    /// when its batch commits, so a name that was a link is replaced,
    /// never followed; or written in place (`Place.in_place`).
    fn file(x: *Extraction, path: []const u8, e: Entry) Error!void {
        const contents = try x.walk.contents();
        // A hard link takes the file this one replaces.
        if (x.names.get(path)) |name| if (name.wanted) try x.linkWritten();
        const split = splitPath(path);
        const parent = try x.dirOf(split.dir, true);
        // After the parent: the directories made for it take slots too.
        try x.room();
        const p = x.publish;
        // A name of the archive's own is replaced whatever is asked of the
        // destination's.
        const replace = x.options.existing == .replace or x.names.contains(path);
        // The batch borrows the name until it commits.
        const kept = try x.take(path, null);
        const base = splitPath(kept).base;
        const pending = &p.pendings[p.pending_count];
        const ids = try x.idsOf(e);
        // The extracting process's own until it is given away: its
        // permissions are for its owner to be.
        var create: airlock.CreateOptions = .{ .mode = .{ .exact = permissions(if (ids.none()) x.fileMode(e.mode) else 0o600) } };
        if (x.options.place == .in_place) create.temp = .in_place;
        pending.* = airlock.create(x.io, parent, base, create) catch |err| switch (err) {
            // An earlier entry's file of the name, or the destination's own:
            // replaced, as a rename replaces it. A directory stays, and fails.
            error.PathAlreadyExists => again: {
                if (x.options.place == .rename) return x.fail(.filesystem, error.PathAlreadyExists);
                // One that appeared since it was asked about.
                if (!replace) return x.keepStanding(path, try x.standing(path) orelse .{ .file = null });
                try parent.deleteFile(x.io, base);
                break :again try airlock.create(x.io, parent, base, create);
            },
            else => return err,
        };
        var in_batch = false;
        defer if (!in_batch) pending.discard(x.io);
        const runs = x.walk.segments();
        if (runs.len != 0) {
            try x.sparse(pending.file(), contents, runs, e.size);
        } else {
            var buffer: [64 * 1024]u8 = undefined;
            const w = pending.writer(x.io, &buffer);
            x.copy(contents, w, null) catch |err| return if (err == error.WriteFailed) writeError(pending.cause()) else err;
            w.flush() catch return writeError(pending.cause());
        }
        if (x.options.attributes != .leave) try x.setAttributes(pending.file().handle);
        if (!ids.none()) {
            try pending.file().setOwner(x.io, ids.uid, ids.gid);
            try pending.file().setPermissions(x.io, permissions(x.fileMode(e.mode)));
        }
        if (x.options.times) if (e.mtime) |t| {
            try pending.file().setTimestamps(x.io, .{ .modify_timestamp = stamp(t), .access_timestamp = stamp(e.atime) });
        };
        // Read from the file itself, which its rename keeps.
        const id = try airlock.FileId.of(x.io, pending.file());
        // `room` made space. A name that appeared since it was asked about is
        // not replaced either; a hard link to it compares the file first.
        p.batch.addPending(x.io, pending, if (replace) .replace else if (x.options.existing == .keep) .keep_existing else .create_new);
        in_batch = true;
        p.pending_count += 1;
        x.added(x.entry);
        const name = x.names.getPtr(kept).?;
        name.file = id;
        name.placed = x.entry;
        x.summary.files += 1;
    }

    /// The contents to their end, or the next `len` bytes of them, counted
    /// as they are written.
    fn copy(x: *Extraction, contents: *Io.Reader, w: *Io.Writer, len: ?u64) Error!void {
        var left = len orelse std.math.maxInt(u64);
        while (left != 0) {
            // A coarse step: one cancel check a MiB.
            try x.io.checkCancel();
            const n = contents.stream(w, .limited64(@min(left, 1 << 20))) catch |err| switch (err) {
                error.EndOfStream => return,
                error.ReadFailed => return x.walk.err(),
                error.WriteFailed => return error.WriteFailed,
            };
            left -= n;
            try x.count(n);
        }
    }

    fn count(x: *Extraction, n: u64) error{LimitExceeded}!void {
        x.summary.bytes +|= n;
        if (x.options.total) |limit| if (Limits.over(limit, x.summary.bytes)) return x.fail(.entry_limit, error.LimitExceeded);
    }

    /// A sparse file: its runs written each at its place, and nothing
    /// between them, which a filesystem that has holes leaves as one. A hole
    /// counts as the zeros it reads as.
    fn sparse(x: *Extraction, f: Io.File, contents: *Io.Reader, runs: []const TarReader.Segment, size: u64) Error!void {
        // The whole length first, the last hole with it: one past the total,
        // or longer than the filesystem's files may be, is refused before a
        // run is written far into it.
        if (x.options.total) |limit| if (size > Limits.left(limit, x.summary.bytes)) return x.fail(.entry_limit, error.LimitExceeded);
        try f.setLength(x.io, size);
        var buffer: [64 * 1024]u8 = undefined;
        var w = f.writer(x.io, &buffer);
        var at: u64 = 0;
        for (runs) |piece| {
            try x.hole(contents, piece.offset - at);
            w.seekTo(piece.offset) catch |err| return if (err == error.WriteFailed) writeError(w.err) else err;
            x.copy(contents, &w.interface, piece.len) catch |err| return if (err == error.WriteFailed) writeError(w.err) else err;
            at = piece.offset + piece.len;
        }
        w.interface.flush() catch return writeError(w.err);
        try x.hole(contents, size - at);
    }

    /// Passes over `len` zeros of the contents, whose reader makes none to do
    /// it.
    fn hole(x: *Extraction, contents: *Io.Reader, len: u64) Error!void {
        var left = len;
        while (left != 0) {
            const n = contents.discard(.limited64(left)) catch |err| switch (err) {
                error.EndOfStream => return,
                error.ReadFailed => return x.walk.err(),
            };
            left -= n;
            try x.count(n);
        }
    }

    /// The owner and group `e` is given, where any are asked for.
    fn idsOf(x: *Extraction, e: Entry) error{Invalid}!Ids {
        if (comptime !has_owners) return .{};
        if (x.options.owners == .leave) return .{};
        return .{ .uid = try x.idOf(Io.File.Uid, e.uid), .gid = try x.idOf(Io.File.Gid, e.gid) };
    }

    fn idOf(x: *Extraction, comptime Id: type, given: ?u64) error{Invalid}!?Id {
        const n = given orelse return null;
        // The largest is what the system reads as "leave it as it is".
        if (n >= std.math.maxInt(Id)) return x.fail(.header_field, error.Invalid);
        return @intCast(n); // safe: below the largest
    }

    /// The entry's extended attributes on the file or directory `handle`,
    /// those that are data alone.
    fn setAttributes(x: *Extraction, handle: Io.File.Handle) Error!void {
        var it = x.walk.xattrs() orelse return;
        while (it.next()) |attribute| {
            if (!isData(attribute.key)) {
                x.summary.attributes_skipped += 1;
                continue;
            }
            if (std.mem.findScalar(u8, attribute.key, 0) != null) return x.fail(.pax_record, error.Invalid);
            if (attribute.key.len > platform.attribute_name_max) return x.fail(.filesystem, error.AttributeTooLarge);
            platform.setAttribute(handle, attribute.key, attribute.value) catch |e| return x.fail(.filesystem, e);
        }
    }

    /// Whether an attribute of this name only says something to who reads it,
    /// and nothing to the system.
    fn isData(attribute: []const u8) bool {
        if (comptime !platform.has_attributes) return false;
        const reserved: []const []const u8 = &.{ "com.apple.", "security.", "system.", "trusted." };
        if (builtin.target.os.tag == .linux) return std.mem.startsWith(u8, attribute, "user.");
        for (reserved) |lead| if (std.ascii.startsWithIgnoreCase(attribute, lead)) return false;
        return true;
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
        const placed = x.names.get(l.path).?.placed;
        const replaced = if (placed) |at| at > l.entry else false;
        switch (l.to) {
            // Its target was checked as the entry was read.
            .symbolic => |target| if (!replaced) {
                const split = splitPath(l.path);
                const parent = try x.dirOf(split.dir, true);
                // Made durable with the batch, through its directory.
                if (x.replaces(placed)) {
                    try x.symLink(parent, target, split.base, l.ids);
                } else if (!try x.symLinkNew(parent, target, split.base, l.ids)) return x.leave(l.path);
                // A file this extraction wrote of the name is gone, the link
                // in its place: a hard link to the name would link the link
                // itself, whose target was checked only where it stands and
                // can lead out from a shallower name.
                const name = x.names.getPtr(l.path).?;
                name.file = null;
                name.placed = l.entry;
                try x.touch(parent, l.entry);
            },
            .file => |from| {
                x.names.getPtr(from.path).?.wanted = false;
                if (!replaced) try x.hardLink(l, from.path, from.id);
            },
            .name => |target| if (!replaced) {
                const under = x.nameOf(target) orelse return x.fail(.unsafe_link, error.UnsafeLink);
                const held = if (x.names.get(under)) |from| from.file else null;
                const id = held orelse return x.fail(.unsafe_link, error.UnsafeLink);
                try x.hardLink(l, under, id);
                const name = x.names.getPtr(l.path).?;
                if (!name.kept) name.file = id;
            },
        }
    }

    /// Whether a link takes its name from whatever holds it: from what the
    /// archive put there, and from the destination's own where asked.
    fn replaces(x: *const Extraction, placed: ?u64) bool {
        return placed != null or x.options.existing == .replace;
    }

    /// What has taken the link name `path` since its entry was read stays
    /// there, or the entry is refused.
    fn leave(x: *Extraction, path: []const u8) Error!void {
        try x.keepStanding(path, try x.standing(path) orelse .{ .file = null });
        x.summary.links -= 1;
    }

    /// Makes the symbolic link `base` of `parent` over whatever is there.
    fn symLink(x: *Extraction, parent: Io.Dir, target: []const u8, base: []const u8, ids: Ids) Error!void {
        _ = try airlock.symLink(x.io, parent, target, base, .{ .sync = .{ .level = .none } });
        if (!ids.none()) try platform.setOwner(parent, base, ids.uid, ids.gid);
    }

    /// Makes the symbolic link `base` of `parent`, and is false where
    /// something has that name. The link is made under a name of its own and
    /// renamed by a call that replaces nothing: whatever takes the name in
    /// between, another process's included, is left as it is.
    fn symLinkNew(x: *Extraction, parent: Io.Dir, target: []const u8, base: []const u8, ids: Ids) Error!bool {
        var random: [16]u8 = undefined;
        x.io.random(&random);
        const own = ".hold-".* ++ std.fmt.bytesToHex(random, .lower);
        x.symLink(parent, target, &own, ids) catch |err| {
            x.unlink(parent, &own);
            return err;
        };
        const wait = (airlock.RenameOptions{}).busy_deadline;
        airlock.renamePreserveUnsynced(x.io, parent, &own, parent, base, wait) catch |err| {
            x.unlink(parent, &own);
            return if (err == error.PathAlreadyExists) false else err;
        };
        return true;
    }

    /// Takes away a link made under a name of its own, and says of one that
    /// stays: what the caller is told is why the link could not take its
    /// name. A cancel waits for the call after this one.
    fn unlink(x: *Extraction, parent: Io.Dir, own: []const u8) void {
        const protection = x.io.swapCancelProtection(.blocked);
        defer _ = x.io.swapCancelProtection(protection);
        _ = airlock.remove(x.io, parent, own, .{ .sync = .{ .level = .none } }) catch |err| switch (err) {
            // It was not made.
            error.FileNotFound => {},
            else => std.log.scoped(.hold).warn("the link {s} is left behind: {t}", .{ own, err }),
        };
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
            const replace = x.replaces(x.names.get(l.path).?.placed);
            if (replace) to_dir.deleteFile(x.io, to.base) catch |err| switch (err) {
                error.FileNotFound => {},
                else => |other| return other,
            };
            // It never replaces, so what it finds is not lost.
            airlock.hardLink(x.io, from_dir, from.base, to_dir, to.base) catch |err| {
                if (err == error.PathAlreadyExists and !replace) return x.leave(l.path);
                return err;
            };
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
            if (!d.ids.none()) try platform.setOwner(parent, split.base, d.ids.uid, d.ids.gid);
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
                    // Made here, so no name of the destination's.
                    const made = path[0 .. pos + part.len];
                    if (x.options.existing != .replace and !x.names.contains(made)) _ = try x.take(made, null);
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
        const next = d.openDir(x.io, part, .{ .follow_symlinks = false, .iterate = x.options.level != .none }) catch |err| return platform.noFollow(x.io, d, part, err);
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
