//! An opened archive's entries one at a time, whatever its format: what
//! extraction reads, and what a caller that lists or chooses entries
//! reads without a switch over the formats. An entry's contents are opened
//! only when they are asked for, so an entry passed over needs no
//! password, no codec and no window.
const Walk = @This();

const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const Entry = @import("Entry.zig");
const Limits = @import("Limits.zig");
const Diagnostic = @import("Diagnostic.zig");
const name_ = @import("name.zig");
const Any = @import("Any.zig");
const TarReader = @import("tar/Reader.zig");
const ZipArchive = @import("zip/Archive.zig");
const ZipRecord = @import("zip/Record.zig");
const ZipStream = @import("zip/Stream.zig");
const SevenzArchive = @import("sevenz/Archive.zig");
const ArReader = @import("ar/Reader.zig");
const CpioReader = @import("cpio/Reader.zig");

/// The archive, already opened.
pub const Source = union(enum) {
    tar: *TarReader,
    zip: *ZipArchive,
    zip_stream: *ZipStream,
    /// Its password, for AES folders, is the archive's own (`open`'s).
    sevenz: *SevenzArchive,
    ar: *ArReader,
    cpio: *CpioReader,
    /// One opened by its content, compressed or not.
    any: *Any,

    /// The limits the archive was opened with.
    pub fn limits(s: Source) Limits {
        return switch (s) {
            inline else => |a| a.options.limits,
        };
    }
};

pub const Options = struct {
    /// For encrypted zip entries; a 7z archive takes its password when it
    /// is opened.
    password: ?*const aegis.SecretBytes = null,
    diagnostic: ?*Diagnostic = null,
};

pub const Item = struct {
    /// Its slices borrow from the archive until the next entry. The target
    /// of a symbolic link that the format keeps as contents (zip and 7z)
    /// is not in it: `link` reads that.
    entry: Entry,
    /// A 7z anti item: a file an update deletes, with nothing to extract.
    anti: bool = false,
};

pub const Error = error{
    /// The archive is malformed, truncated, or an entry's contents fail
    /// their CRC, size or MAC check; `Diagnostic` says which.
    Invalid,
    Truncated,
    Corrupt,
    /// Past one of the archive's `Limits`.
    LimitExceeded,
    /// A symbolic link whose target is longer than any path
    /// (`name.max_len`), read from the entry's contents.
    UnsafeLink,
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
};

/// The archive walked, and the compressed one it is in, where it is.
archive: Any.Archive,
wrapped: ?*Any,
options: Options,
/// The entry given last, counted from zero.
index: u64 = 0,
/// Private: entries asked for.
asked: u64 = 0,
/// Private: zip through the central directory: where the records are, the
/// current record, its open contents and its local extra fields.
records: ?ZipArchive.Iterator = null,
record: ?ZipRecord = null,
zip_contents: ZipArchive.Contents = undefined,
zip_open: bool = false,
local_extra: std.ArrayList(u8) = .empty,
/// Private: the next 7z item.
sevenz_next: usize = 0,
/// Private: a symbolic link's target, read from its contents: one byte
/// past the longest shows a longer one.
link_buffer: [name_.max_len + 1]u8 = undefined,

/// Walks `source` from where it is: a reader that already gave entries
/// goes on after them.
pub fn init(source: Source, options: Options) Walk {
    return .{
        .archive = switch (source) {
            .any => |a| a.archive(),
            inline else => |a, tag| @unionInit(Any.Archive, @tagName(tag), a),
        },
        .wrapped = switch (source) {
            .any => |a| a,
            else => null,
        },
        .options = options,
    };
}

/// Releases what the walk holds; the archive stays the caller's.
pub fn deinit(w: *Walk) void {
    w.close();
    switch (w.archive) {
        .zip => |a| w.local_extra.deinit(a.gpa),
        else => {},
    }
    w.* = undefined;
}

/// Closes a zip entry's contents, where they are open.
fn close(w: *Walk) void {
    if (w.zip_open) w.zip_contents.deinit();
    w.zip_open = false;
}

/// The next entry, or null after the last. Its contents are not opened,
/// but by `zip.Stream`, whose `next` opens each entry's decoder itself: what
/// is passed over in a pipe is read through it.
pub fn next(w: *Walk) Error!?Item {
    w.index = w.asked;
    w.asked += 1;
    switch (w.archive) {
        inline .tar, .ar, .cpio => |r| return .{ .entry = (r.next() catch |e| return w.mapForward(e)) orelse return w.ended() },
        .zip_stream => |s| return .{ .entry = ((s.next() catch |e| return mapStream(e)) orelse return null).entry },
        .zip => |a| {
            w.close();
            if (w.records == null) w.records = a.iterate();
            const central = w.records.?.next() orelse {
                w.record = null;
                return null;
            };
            w.record = a.local(central, &w.local_extra) catch |e| return mapLocal(e);
            return .{ .entry = w.record.?.entry };
        },
        .sevenz => |a| {
            const items = a.entries();
            if (w.sevenz_next == items.len) return null;
            defer w.sevenz_next += 1;
            const item = items[w.sevenz_next];
            return .{ .entry = item.entry, .anti = item.anti };
        },
    }
}

/// After the last entry: a compressed archive's own checksum.
fn ended(w: *Walk) Error!?Item {
    if (w.wrapped) |any| any.finish() catch return w.inputFailed();
    return null;
}

/// What a failed read of the archive's input was: the compressed stream it
/// is in that is corrupt or past a limit, or the input itself.
fn inputFailed(w: *Walk) Error {
    const any = w.wrapped orelse return error.ReadFailed;
    const reason: Diagnostic.Reason, const e: Error = switch (any.failure() orelse return error.ReadFailed) {
        error.CorruptStream => .{ .codec, error.Corrupt },
        error.LimitExceeded => .{ .entry_limit, error.LimitExceeded },
        error.OutOfMemory => return error.OutOfMemory,
    };
    Diagnostic.set(w.options.diagnostic, w.index, 0, reason);
    return e;
}

/// The contents of the entry `next` gave: exactly its size, checked as they
/// end. Asked for once an entry; nothing that is no file has any but a
/// zip's or 7z's symbolic link, whose target they are. What is behind the
/// reader's `error.ReadFailed` is `err`'s to say.
pub fn contents(w: *Walk) Error!*Io.Reader {
    switch (w.archive) {
        inline .tar, .ar, .cpio, .zip_stream => |r| return r.contents(),
        .zip => |a| {
            const record = w.record orelse aegis.assert.never("Walk.contents: no entry was given");
            w.close();
            a.contents(&w.zip_contents, record, &.{}, .{ .password = w.options.password }) catch |e| return mapContents(e);
            w.zip_open = true;
            return w.zip_contents.reader();
        },
        .sevenz => |a| {
            aegis.assert.invariant(w.sevenz_next != 0, "Walk.contents: no entry was given");
            return a.contents(a.entries()[w.sevenz_next - 1], &.{}) catch |e| return mapSevenz(e);
        },
    }
}

/// The target of the symbolic link `entry`, the one `next` gave: a tar's is
/// in the entry; a zip's or 7z's is its contents, read to their end and so
/// checked, and one longer than any path refused without being read whole.
/// It borrows from the walk until the next entry.
pub fn link(w: *Walk, entry: Entry) Error![]const u8 {
    switch (w.archive) {
        .tar, .ar, .cpio => return entry.link,
        .zip, .zip_stream, .sevenz => {},
    }
    const n = if (entry.size > name_.max_len) w.link_buffer.len else blk: {
        const r = try w.contents();
        break :blk r.readSliceShort(&w.link_buffer) catch return w.err();
    };
    if (n > name_.max_len) {
        Diagnostic.set(w.options.diagnostic, w.index, 0, .unsafe_link);
        return error.UnsafeLink;
    }
    return w.link_buffer[0..n];
}

/// The extended attributes of the entry `next` gave, where the format keeps
/// any: a tar's alone. They borrow from the archive until the next entry.
pub fn xattrs(w: *const Walk) ?TarReader.Xattrs {
    return switch (w.archive) {
        .tar => |r| r.xattrs(),
        .zip, .zip_stream, .sevenz, .ar, .cpio => null,
    };
}

/// The runs of data of the entry `next` gave, where it is a sparse file: a
/// tar's alone. Empty for one stored whole.
pub fn segments(w: *const Walk) []const TarReader.Segment {
    return switch (w.archive) {
        .tar => |r| r.segments(),
        .zip, .zip_stream, .sevenz, .ar, .cpio => &.{},
    };
}

/// What a contents reader of any format fails with.
const Failure = TarReader.ContentsError || ZipStream.ContentsError || ZipArchive.Contents.Error || SevenzArchive.Error || ArReader.ContentsError || CpioReader.ContentsError;

/// What was wrong behind a contents reader's `error.ReadFailed`, the reason
/// on the diagnostic where the entry's own bytes are at fault;
/// `error.ReadFailed` where the archive's input was.
pub fn err(w: *Walk) Error {
    const failure: ?Failure = switch (w.archive) {
        inline .tar, .ar, .cpio, .zip_stream => |r| r.err(),
        .zip => if (w.zip_open) w.zip_contents.err() else null,
        .sevenz => |a| a.err(),
    };
    const reason: Diagnostic.Reason, const e: Error = switch (failure orelse return w.inputFailed()) {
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
    Diagnostic.set(w.options.diagnostic, w.index, 0, reason);
    return e;
}

/// What a format read forward, one header after another, fails with.
const ForwardError = TarReader.NextError || ArReader.NextError || CpioReader.NextError;

fn mapForward(w: *Walk, e: ForwardError) Error {
    return switch (e) {
        error.Invalid => error.Invalid,
        error.Truncated => error.Truncated,
        error.LimitExceeded => error.LimitExceeded,
        error.ReadFailed => w.inputFailed(),
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapStream(e: ZipStream.NextError) Error {
    return switch (e) {
        error.Invalid => error.Invalid,
        error.Unsupported => error.Unsupported,
        error.LimitExceeded => error.LimitExceeded,
        error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapLocal(e: ZipArchive.LocalError) Error {
    return switch (e) {
        error.Invalid => error.Invalid,
        error.LimitExceeded => error.LimitExceeded,
        error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapContents(e: ZipArchive.ContentsError) Error {
    return switch (e) {
        error.Invalid => error.Invalid,
        error.UnsupportedMethod => error.UnsupportedMethod,
        error.UnsupportedEncryption => error.UnsupportedEncryption,
        error.PasswordRequired => error.PasswordRequired,
        error.WrongPassword => error.WrongPassword,
        error.AuthenticationFailed => error.Corrupt,
        error.LimitExceeded => error.LimitExceeded,
        error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapSevenz(e: SevenzArchive.ContentsError) Error {
    return switch (e) {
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
