//! Writes a tar archive to any `std.Io.Writer`: ustar, pax (the default)
//! or GNU. An entry is a header, then exactly its size in contents through
//! `contents()`; `add` does both for contents in memory. What a dialect
//! cannot hold goes where that dialect puts it: pax records, GNU long
//! names and base-256 numbers. ustar refuses it.
//!
//! Every field the writer puts in a header can be set (`Header`), so a
//! caller can reproduce another writer's bytes exactly: git's pax header
//! names, its `.data` fallback, its checksum spelling and its blocking.
const Writer = @This();

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const header = @import("header.zig");
const pax = @import("pax.zig");
const Entry = @import("../Entry.zig");
const text = @import("../text.zig");
const time = @import("../time.zig");

pub const Format = enum { ustar, pax, gnu };

pub const Options = struct {
    format: Format = .pax,
    checksum: header.ChecksumStyle = .nul_space,
    /// Records per block: the archive ends padded to a multiple of 512 ×
    /// this, as POSIX's default of 20 (10,240 bytes) pads it.
    blocking_factor: u16 = 20,
    /// The longest prefix a ustar name splits off: 155 by the format, 154
    /// as git splits.
    ustar_prefix: u8 = header.prefix.len,
};

/// An entry, and how its header is spelled where the dialect leaves a
/// choice.
pub const Header = struct {
    entry: Entry,
    /// The name of the pax header that carries what the entry's own header
    /// cannot: by default `<dir>/PaxHeaders/<base>`, as GNU tar names it.
    pax_name: ?[]const u8 = null,
    /// The pax header's mode.
    pax_mode: u32 = 0o644,
    /// The name the entry's header carries when its real name moves into a
    /// pax record: by default the name's first 100 bytes.
    ustar_name: ?[]const u8 = null,
    /// The link the entry's header carries when its real link moves into a
    /// pax record: by default the link's first 100 bytes.
    ustar_link: ?[]const u8 = null,
    /// More pax records for the entry (`SCHILY.xattr.*`, `comment`), after
    /// the ones the writer makes.
    records: []const pax.Record = &.{},
    /// pax only: put the times in records whenever they have a fraction of
    /// a second, not only when the header cannot hold their seconds.
    exact_times: bool = false,
    /// pax only: the runs of data of a file with holes, in order and apart.
    /// `entry.size` is then the size of the file, holes and all, and its
    /// contents are the runs' bytes alone, one after another. It is written as
    /// GNU's pax format 1.0, the runs listed before the data, so a reader that
    /// knows no sparse files unpacks the list and the data and loses nothing.
    sparse: ?[]const Segment = null,
};

pub const Segment = header.Segment;

/// Private: the archive.
output: *Io.Writer,
options: Options,
/// Private: bytes written to the archive.
written: u64 = 0,
/// Private: contents still owed by the current entry, and its padding.
left: u64 = 0,
pad: u64 = 0,
/// Private: an entry is open.
open: bool = false,
finished: bool = false,
/// Private: the contents' writer.
interface: Io.Writer,
/// Private: why the contents' writer failed, when it was the entry.
failure: ?ContentsError = null,

pub const ContentsError = error{
    /// More contents than the entry's size.
    TooLong,
};

pub const BeginError = error{
    /// The entry's previous one still owes contents.
    EntryOpen,
    /// The dialect cannot hold a field (ustar), or a field is out of every
    /// dialect's range: a name or link with a NUL, a device number past
    /// what a header holds, an `other` entry; or contents on a hard link
    /// outside pax, whose readers alone look for them. Or the entry is a file
    /// whose name ends in `/`, which readers take for a directory; or its
    /// `sparse` runs are out of order, touch the same byte, go past its size,
    /// or are of what is no file. Nothing was written.
    Unrepresentable,
    WriteFailed,
};

pub const EndError = error{
    /// Fewer contents than the entry's size.
    TooShort,
    /// More contents than the entry's size, the last of them in the buffer
    /// until now.
    TooLong,
    WriteFailed,
};

pub const FinishError = EndError || error{EntryOpen};

/// `buffer` stages the contents; any length works.
pub fn init(output: *Io.Writer, buffer: []u8, options: Options) Writer {
    aegis.assert.invariant(options.blocking_factor != 0, "a blocking factor of zero blocks is a mistake");
    return .{ .output = output, .options = options, .interface = .{ .vtable = &vtable, .buffer = buffer } };
}

/// Writes the entry's header (and any pax or GNU headers before it); the
/// contents follow through `contents()`, exactly `entry.size` bytes of
/// them for a file or a hard link that carries data, or the bytes of its
/// `sparse` runs.
pub fn begin(w: *Writer, h: Header) BeginError!void {
    if (w.open) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "no entry begins after finish");
    const e = h.entry;
    if (e.kind == .other) return error.Unrepresentable;
    // Every reader takes one for a directory, and its contents for the next header.
    if (e.kind == .file and std.mem.endsWith(u8, e.name, "/")) return error.Unrepresentable;
    if (std.mem.findScalar(u8, e.name, 0) != null or std.mem.findScalar(u8, e.link, 0) != null) return error.Unrepresentable;
    const map: ?Map = if (h.sparse) |runs| try Map.of(w.options.format, e, runs) else null;
    const data: u64 = if (map) |m| m.data else switch (e.kind) {
        .file, .hardlink => e.size,
        else => 0,
    };
    const size = if (map) |m| std.math.add(u64, m.len + padding(m.len), data) catch return error.Unrepresentable else data;
    // Drafted whole before any of it is written.
    var d: Draft = .{ .format = w.options.format };
    d.charset(e);
    if (map != null) d.sparse(e);
    try w.draftNames(&d, h);
    try d.numbers(e, size);
    try d.times(h);
    try d.owners(e);
    d.b[header.typeflag] = switch (e.kind) {
        .file => '0',
        .hardlink => '1',
        .symlink => '2',
        .character_device => '3',
        .block_device => '4',
        .directory => '5',
        .fifo => '6',
        .other => unreachable, // unreachable: refused above
    };
    if (d.format == .gnu) {
        @memcpy(d.b[257..265], "ustar  \x00");
    } else {
        @memcpy(d.b[257..263], "ustar\x00");
        @memcpy(d.b[263..265], "00");
    }
    const extended = d.n != 0 or h.records.len != 0;
    if (extended and d.format != .pax) return error.Unrepresentable;
    if (d.long_name) try w.longHeader('L', e.name, h);
    if (d.long_link) try w.longHeader('K', e.link, h);
    if (extended) try w.paxHeader('x', d.records[0..d.n], h.records, h);
    header.putChecksum(&d.b, w.options.checksum);
    try w.raw(&d.b);
    if (map) |m| try w.sparseMap(m);
    w.left = data;
    w.pad = padding(data);
    w.open = true;
}

/// A sparse file's runs, checked, and the bytes they come to. The list is
/// decimal lines: how many runs, then each one's offset and length ("Storing
/// Sparse Files" in GNU tar's manual).
const Map = struct {
    runs: []const Segment,
    /// The file's size, holes and all.
    end: u64,
    /// The file ends in a hole. An empty run at its end says so, as GNU tar
    /// writes one: a reader that only follows the runs then finds the end.
    tail: bool,
    /// The list's bytes, before its padding.
    len: u64,
    /// The runs' bytes.
    data: u64,

    fn of(format: Format, e: Entry, runs: []const Segment) BeginError!Map {
        if (format != .pax or e.kind != .file) return error.Unrepresentable;
        var m: Map = .{ .runs = runs, .end = e.size, .tail = false, .len = 0, .data = 0 };
        var at: u64 = 0;
        for (runs) |run| {
            if (run.offset < at or run.offset > e.size or run.len > e.size - run.offset) return error.Unrepresentable;
            at = run.offset + run.len;
            m.data += run.len;
            m.len += lineLen(run.offset) + lineLen(run.len);
        }
        m.tail = at < e.size;
        if (m.tail) m.len += lineLen(e.size) + lineLen(0);
        m.len += lineLen(m.count());
        return m;
    }

    fn count(m: Map) u64 {
        return @as(u64, m.runs.len) + @intFromBool(m.tail);
    }

    fn lineLen(n: u64) u64 {
        const digits: u64 = if (n == 0) 1 else @as(u64, std.math.log10_int(n)) + 1;
        return digits + 1;
    }
};

fn sparseMap(w: *Writer, m: Map) error{WriteFailed}!void {
    try w.line(m.count());
    for (m.runs) |run| {
        try w.line(run.offset);
        try w.line(run.len);
    }
    if (m.tail) {
        try w.line(m.end);
        try w.line(0);
    }
    try w.zeros(padding(m.len));
}

fn line(w: *Writer, n: u64) error{WriteFailed}!void {
    var buffer: [21]u8 = undefined;
    const digits = std.fmt.printInt(buffer[0..20], n, 10, .lower, .{});
    buffer[digits] = '\n';
    try w.raw(buffer[0 .. digits + 1]);
}

/// An entry's header as it is made, and the pax records it needs.
const Draft = struct {
    format: Format,
    b: header.Block = std.mem.zeroes(header.Block),
    records: [16]pax.Record = undefined,
    n: usize = 0,
    /// GNU: the name or link goes in a long header before the entry's.
    long_name: bool = false,
    long_link: bool = false,
    /// Room for the records' values the draft formats itself.
    digits: [3][24]u8 = undefined,
    stamps: [3][40]u8 = undefined,
    realsize: [20]u8 = undefined,

    fn record(d: *Draft, key: []const u8, value: []const u8) void {
        d.records[d.n] = .{ .key = key, .value = value };
        d.n += 1;
    }

    /// A pax header's text is UTF-8 unless its first record says otherwise:
    /// one says so where a name, link or owner is not.
    fn charset(d: *Draft, e: Entry) void {
        if (d.format != .pax) return;
        for ([_][]const u8{ e.name, e.link, e.uname, e.gname }) |s| {
            if (!text.validUtf8(s)) return d.record("hdrcharset", "BINARY");
        }
    }

    /// What says the entry is a sparse file in pax format 1.0, whose name
    /// goes here and not in `path`.
    fn sparse(d: *Draft, e: Entry) void {
        d.record("GNU.sparse.major", "1");
        d.record("GNU.sparse.minor", "0");
        d.record("GNU.sparse.name", e.name);
        d.record("GNU.sparse.realsize", d.realsize[0..std.fmt.printInt(&d.realsize, e.size, 10, .lower, .{})]);
    }

    /// uid, gid and size: octal where they fit, else a pax record (the
    /// field zero) or base-256 (GNU). A hard link's size is a pax record
    /// too: only after a pax header does a reader take one's data for its
    /// own (POSIX.1-2001), since older writers put a size there with none.
    fn numbers(d: *Draft, e: Entry, size: u64) BeginError!void {
        const Number = struct { field: header.Field, key: []const u8, value: u64 };
        const nums = [_]Number{
            .{ .field = header.uid, .key = "uid", .value = e.uid orelse 0 },
            .{ .field = header.gid, .key = "gid", .value = e.gid orelse 0 },
            .{ .field = header.size, .key = "size", .value = size },
        };
        for (nums, 0..) |num, i| {
            if (header.fitsOctal(num.field.len, num.value)) {
                header.putOctal(num.field.slot(&d.b), num.value);
            } else switch (d.format) {
                .ustar => return error.Unrepresentable,
                .pax => {
                    d.record(num.key, d.digits[i][0..std.fmt.printInt(&d.digits[i], num.value, 10, .lower, .{})]);
                    header.putOctal(num.field.slot(&d.b), 0);
                },
                .gnu => header.putBase256(num.field.slot(&d.b), std.math.cast(i64, num.value) orelse return error.Unrepresentable),
            }
        }
        if (e.kind == .hardlink and size != 0) {
            if (d.format != .pax) return error.Unrepresentable;
            if (header.fitsOctal(header.size.len, size)) d.record("size", d.digits[2][0..std.fmt.printInt(&d.digits[2], size, 10, .lower, .{})]);
        }
        header.putOctal(header.mode.slot(&d.b), (e.mode orelse defaultMode(e.kind)) & 0o7777);
        const major = e.device.major;
        const minor = e.device.minor;
        if (header.fitsOctal(8, major) and header.fitsOctal(8, minor)) {
            header.putOctal(header.devmajor.slot(&d.b), major);
            header.putOctal(header.devminor.slot(&d.b), minor);
        } else {
            if (d.format != .gnu) return error.Unrepresentable;
            header.putBase256(header.devmajor.slot(&d.b), major);
            header.putBase256(header.devminor.slot(&d.b), minor);
        }
    }

    /// The modification time in the header where its seconds fit, and in
    /// a record (pax) or base-256 (GNU) where they do not; pax's atime and
    /// ctime as records, GNU's in its own fields.
    fn times(d: *Draft, h: Header) BeginError!void {
        const e = h.entry;
        const mtime = e.mtime orelse Entry.seconds(0);
        const secs = time.wholeSeconds(mtime);
        const whole = time.isWhole(mtime);
        const fits = secs >= 0 and header.fitsOctal(12, @intCast(@min(secs, std.math.maxInt(u64))));
        if (fits) {
            header.putOctal(header.mtime.slot(&d.b), @intCast(secs));
        } else switch (d.format) {
            .ustar => return error.Unrepresentable,
            .pax => header.putOctal(header.mtime.slot(&d.b), if (secs < 0) 0 else 0o77777777777),
            .gnu => header.putBase256(header.mtime.slot(&d.b), std.math.cast(i64, secs) orelse return error.Unrepresentable),
        }
        switch (d.format) {
            .pax => {
                if (!fits or (h.exact_times and !whole)) d.record("mtime", pax.formatTime(mtime, &d.stamps[0]));
                if (e.atime) |t| d.record("atime", pax.formatTime(t, &d.stamps[1]));
                if (e.ctime) |t| d.record("ctime", pax.formatTime(t, &d.stamps[2]));
            },
            .gnu => {
                if (e.atime) |t| header.putTime(header.gnu_atime.slot(&d.b), t);
                if (e.ctime) |t| header.putTime(header.gnu_ctime.slot(&d.b), t);
            },
            .ustar => {},
        }
    }

    /// uname and gname, in records when they do not fit or are not ASCII.
    fn owners(d: *Draft, e: Entry) BeginError!void {
        inline for (.{ .{ header.uname, "uname", e.uname }, .{ header.gname, "gname", e.gname } }) |o| {
            if (o[2].len <= o[0].len and (d.format != .pax or text.isAscii(o[2]))) {
                @memcpy(d.b[o[0].start..][0..o[2].len], o[2]);
            } else switch (d.format) {
                .pax => {
                    d.record(o[1], o[2]);
                    putTruncated(o[0].slot(&d.b), o[2]);
                },
                else => return error.Unrepresentable,
            }
        }
    }
};

/// The name and link: in the header where they fit (a ustar name split at
/// a `/`), else in records (pax) or GNU long headers.
fn draftNames(w: *Writer, d: *Draft, h: Header) BeginError!void {
    const e = h.entry;
    const name_text = d.format != .pax or text.isAscii(e.name);
    const split = if (e.name.len <= header.name.len) null else splitPrefix(e.name, w.options.ustar_prefix);
    if (h.sparse != null) {
        // Where a reader that knows no sparse files leaves the list and the
        // data: beside the file, under a name that says what it is.
        var beside: [header.name.len]u8 = undefined;
        putTruncated(header.name.slot(&d.b), h.ustar_name orelse nameWithin(e.name, "GNUSparseFile.0/", &beside));
    } else if (e.name.len <= header.name.len and name_text) {
        @memcpy(d.b[0..e.name.len], e.name);
    } else if (split != null and name_text and d.format != .gnu) {
        const i = split.?;
        @memcpy(header.prefix.slot(&d.b)[0..i], e.name[0..i]);
        @memcpy(header.name.slot(&d.b)[0 .. e.name.len - i - 1], e.name[i + 1 ..]);
    } else switch (d.format) {
        .ustar => return error.Unrepresentable,
        .pax => {
            d.record("path", e.name);
            putTruncated(header.name.slot(&d.b), h.ustar_name orelse e.name);
        },
        .gnu => {
            if (!header.fitsOctal(header.size.len, e.name.len + 1)) return error.Unrepresentable;
            d.long_name = true;
            putTruncated(header.name.slot(&d.b), h.ustar_name orelse e.name);
        },
    }
    if (e.link.len <= header.linkname.len and (d.format != .pax or text.isAscii(e.link))) {
        @memcpy(d.b[header.linkname.start..][0..e.link.len], e.link);
    } else switch (d.format) {
        .ustar => return error.Unrepresentable,
        .pax => {
            d.record("linkpath", e.link);
            putTruncated(header.linkname.slot(&d.b), h.ustar_link orelse e.link);
        },
        .gnu => {
            if (!header.fitsOctal(header.size.len, e.link.len + 1)) return error.Unrepresentable;
            d.long_link = true;
            putTruncated(header.linkname.slot(&d.b), h.ustar_link orelse e.link);
        },
    }
}

/// Ends the current entry: its contents must all have been written.
pub fn end(w: *Writer) EndError!void {
    aegis.assert.invariant(w.open, "end ends an open entry");
    w.drainStaged() catch return w.failure orelse error.WriteFailed;
    if (w.left != 0) return error.TooShort;
    try w.zeros(w.pad);
    w.pad = 0;
    w.open = false;
}

/// An entry whose contents are in memory: `begin`, the bytes, `end`. Its size
/// is theirs, but for a sparse file, whose size is its entry's.
pub fn add(w: *Writer, h: Header, bytes: []const u8) (BeginError || EndError || ContentsError)!void {
    var with_size = h;
    if (h.sparse == null and (h.entry.kind == .file or h.entry.kind == .hardlink)) with_size.entry.size = bytes.len;
    try w.begin(with_size);
    w.interface.writeAll(bytes) catch return w.failure orelse error.WriteFailed;
    try w.end();
}

/// The current entry's contents.
pub fn contents(w: *Writer) *Io.Writer {
    aegis.assert.invariant(w.open, "contents are an open entry's");
    return &w.interface;
}

/// A pax global header: records every later entry takes. `h.entry` gives
/// the header's own fields (git's `pax_global_header`, for one).
pub fn global(w: *Writer, h: Header) BeginError!void {
    if (w.open) return error.EntryOpen;
    if (w.options.format != .pax) return error.Unrepresentable;
    var b = std.mem.zeroes(header.Block);
    try w.paxBlock(&b, 'g', h.entry.name, h.pax_mode, h);
    var len: u64 = 0;
    for (h.records) |rec| len += pax.recordLen(rec.key, rec.value);
    header.putOctal(header.size.slot(&b), len);
    header.putChecksum(&b, w.options.checksum);
    try w.raw(&b);
    for (h.records) |rec| try w.record(rec.key, rec.value);
    try w.zeros(padding(len));
}

/// Ends the archive: two zero blocks, padded to the blocking factor.
pub fn finish(w: *Writer) FinishError!void {
    if (w.open) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "an archive is finished once");
    try w.zeros(2 * header.block_len);
    const record_len = @as(u64, w.options.blocking_factor) * header.block_len;
    try w.zeros((record_len - w.written % record_len) % record_len);
    w.output.flush() catch return error.WriteFailed;
    w.finished = true;
}

//=========================================================================

fn defaultMode(kind: Entry.Kind) u32 {
    return switch (kind) {
        .directory => 0o755,
        .symlink => 0o777,
        else => 0o644,
    };
}

fn putTruncated(field: []u8, s: []const u8) void {
    const n = @min(field.len, s.len);
    @memcpy(field[0..n], s[0..n]);
}

fn splitPrefix(path: []const u8, max: u8) ?usize {
    const i = header.splitUstar(path) orelse return null;
    if (i <= max) return i;
    // A shorter prefix leaves a longer name: find the last `/` at or
    // before the limit.
    var j: usize = max;
    while (j > 0) : (j -= 1) {
        if (path[j] == '/' and path.len - j - 1 <= header.name.len and path.len - j - 1 > 0) return j;
    }
    return null;
}

fn padding(size: u64) u64 {
    return (header.block_len - size % header.block_len) % header.block_len;
}

fn raw(w: *Writer, bytes: []const u8) error{WriteFailed}!void {
    try w.output.writeAll(bytes);
    w.written += bytes.len;
}

fn zeros(w: *Writer, n: u64) error{WriteFailed}!void {
    try w.output.splatByteAll(0, @intCast(n));
    w.written += n;
}

fn record(w: *Writer, key: []const u8, value: []const u8) error{WriteFailed}!void {
    try pax.write(w.output, key, value);
    w.written += pax.recordLen(key, value);
}

/// The fields a pax or GNU long header shares with its entry's.
fn paxBlock(w: *Writer, b: *header.Block, flag: u8, name: []const u8, mode: u32, h: Header) BeginError!void {
    _ = w;
    putTruncated(header.name.slot(b), name);
    header.putOctal(header.mode.slot(b), mode & 0o7777);
    const e = h.entry;
    header.putOctal(header.uid.slot(b), if (e.uid) |v| (if (header.fitsOctal(8, v)) v else 0) else 0);
    header.putOctal(header.gid.slot(b), if (e.gid) |v| (if (header.fitsOctal(8, v)) v else 0) else 0);
    const secs: i96 = if (e.mtime) |t| time.wholeSeconds(t) else 0;
    header.putOctal(header.mtime.slot(b), @intCast(std.math.clamp(secs, 0, 0o77777777777)));
    header.putOctal(header.devmajor.slot(b), 0);
    header.putOctal(header.devminor.slot(b), 0);
    if (e.uname.len <= header.uname.len) @memcpy(b[header.uname.start..][0..e.uname.len], e.uname);
    if (e.gname.len <= header.gname.len) @memcpy(b[header.gname.start..][0..e.gname.len], e.gname);
    b[header.typeflag] = flag;
    @memcpy(b[257..263], "ustar\x00");
    @memcpy(b[263..265], "00");
}

/// A pax header with the writer's records and the caller's, before the
/// entry whose header is `entry_block`.
fn paxHeader(w: *Writer, flag: u8, made: []const pax.Record, extra: []const pax.Record, h: Header) BeginError!void {
    var b = std.mem.zeroes(header.Block);
    var default_name: [header.name.len]u8 = undefined;
    const name = h.pax_name orelse nameWithin(h.entry.name, "PaxHeaders/", &default_name);
    try w.paxBlock(&b, flag, name, h.pax_mode, h);
    var len: u64 = 0;
    for (made) |rec| len += pax.recordLen(rec.key, rec.value);
    for (extra) |rec| len += pax.recordLen(rec.key, rec.value);
    header.putOctal(header.size.slot(&b), len);
    header.putChecksum(&b, w.options.checksum);
    try w.raw(&b);
    for (made) |rec| try w.record(rec.key, rec.value);
    for (extra) |rec| try w.record(rec.key, rec.value);
    try w.zeros(padding(len));
}

/// `<dir>/<within><base>`, the first 100 bytes of it: a name GNU tar gives
/// what stands beside the entry `name`.
fn nameWithin(name: []const u8, within: []const u8, buffer: *[header.name.len]u8) []const u8 {
    const trimmed = std.mem.trimEnd(u8, name, "/");
    const slash = std.mem.findScalarLast(u8, trimmed, '/');
    const dir = if (slash) |i| trimmed[0 .. i + 1] else "";
    const base = if (slash) |i| trimmed[i + 1 ..] else trimmed;
    // The name is the first 100 bytes of the three pieces.
    var at: usize = 0;
    for ([_][]const u8{ dir, within, base }) |piece| {
        const n = @min(piece.len, buffer.len - at);
        @memcpy(buffer[at..][0..n], piece[0..n]);
        at += n;
    }
    return buffer[0..at];
}

/// GNU's `././@LongLink` header and the name or link it carries, whose
/// length `draftNames` checked.
fn longHeader(w: *Writer, flag: u8, long: []const u8, h: Header) BeginError!void {
    var b = std.mem.zeroes(header.Block);
    try w.paxBlock(&b, flag, "././@LongLink", 0o644, h);
    @memcpy(b[257..265], "ustar  \x00");
    const len = long.len + 1;
    header.putOctal(header.size.slot(&b), len);
    header.putChecksum(&b, w.options.checksum);
    try w.raw(&b);
    try w.raw(long);
    try w.zeros(1 + padding(len));
}

//=========================================================================
// Contents

const vtable: Io.Writer.VTable = .{ .drain = drain };

fn drainStaged(w: *Writer) error{WriteFailed}!void {
    const staged = w.interface.buffered();
    if (staged.len == 0) return;
    if (staged.len > w.left) {
        w.failure = error.TooLong;
        return error.WriteFailed;
    }
    try w.raw(staged);
    w.left -= staged.len;
    w.interface.end = 0;
}

fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const w: *Writer = @fieldParentPtr("interface", io_w);
    try w.drainStaged();
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        if (bytes.len > w.left) {
            w.failure = error.TooLong;
            return error.WriteFailed;
        }
        try w.raw(bytes);
        w.left -= bytes.len;
        n += bytes.len;
    }
    const last = data[data.len - 1];
    if (@as(u128, last.len) * splat > w.left) {
        w.failure = error.TooLong;
        return error.WriteFailed;
    }
    for (0..splat) |_| try w.raw(last);
    w.left -= last.len * splat;
    return n + last.len * splat;
}
