//! Writes an ar archive to any `std.Io.Writer`: what a Debian package is,
//! and a static library before its index is made (`ranlib` makes one). A
//! member is a file with no directory: a header, then exactly its size in
//! contents.
const Writer = @This();

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const header = @import("header.zig");
const Entry = @import("../Entry.zig");
const Exact = @import("../Exact.zig");
const time = @import("../time.zig");

/// How a name a header has no room for is kept. GNU's readers take both, and
/// so does LLVM's.
pub const LongNames = union(enum) {
    /// Before the member's contents, as BSD and macOS keep one.
    bsd,
    /// In a table before every member, as GNU ar and Debian keep them: the
    /// archive's names, in the order they will be written. Short ones among
    /// them are passed over.
    gnu: []const []const u8,
};

pub const Options = struct { long_names: LongNames = .bsd };

/// Private: the archive.
output: *Io.Writer,
options: Options,
/// Private: the contents' writer.
body: Exact,
/// Private: the magic was written.
begun: bool = false,
/// Private: a member is open, and has an odd length.
open: bool = false,
odd: bool = false,
finished: bool = false,
/// Private: the next of GNU's long names, and its place in the table.
next: usize = 0,
next_at: u64 = 0,

pub const BeginError = error{
    /// The previous member still owes contents.
    EntryOpen,
    /// Something a member is not: no file, a name that is empty, ends in `/`,
    /// has a NUL or a newline or is BSD's symbol table's, a number its field
    /// has no room for, or a time before 1970. Or a long name that is not the
    /// next of `LongNames.gnu`. Nothing of the member was written.
    Unrepresentable,
    WriteFailed,
};

pub const ContentsError = Exact.Error;
pub const EndError = Exact.EndError;

/// `buffer` stages the contents. Writes take any length, none included; a
/// `std.Io.Reader` streamed into the contents' writer needs one to stream into.
pub fn init(output: *Io.Writer, buffer: []u8, options: Options) Writer {
    return .{ .output = output, .options = options, .body = .init(output, buffer) };
}

/// Writes the member's header; exactly `entry.size` bytes of contents follow
/// through `contents()`. An owner, time or mode the entry has not is 0, 0 and
/// 0o644, so the same files make the same bytes.
pub fn begin(w: *Writer, entry: Entry) BeginError!void {
    if (w.open) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "no member begins after finish");
    if (entry.kind != .file or !representable(entry.name)) return error.Unrepresentable;
    try w.start();
    var b: header.Block = @splat(' ');
    @memcpy(header.end.slot(&b), header.terminator);
    var ahead: []const u8 = "";
    const name = header.name.slot(&b);
    switch (w.options.long_names) {
        .bsd => if (shortBsd(entry.name)) {
            @memcpy(name[0..entry.name.len], entry.name);
        } else {
            @memcpy(name[0..header.bsd_lead.len], header.bsd_lead);
            try put(name[header.bsd_lead.len..], entry.name.len, 10);
            ahead = entry.name;
        },
        .gnu => |names| if (shortGnu(entry.name)) {
            @memcpy(name[0..entry.name.len], entry.name);
            name[entry.name.len] = '/';
        } else {
            while (w.next < names.len and shortGnu(names[w.next])) w.next += 1;
            if (w.next == names.len or !std.mem.eql(u8, names[w.next], entry.name)) return error.Unrepresentable;
            name[0] = '/';
            try put(name[1..], w.next_at, 10);
        },
    }
    const mtime = if (entry.mtime) |t| time.wholeSeconds(t) else 0;
    if (mtime < 0) return error.Unrepresentable;
    try put(header.mtime.slot(&b), std.math.cast(u64, mtime) orelse return error.Unrepresentable, 10);
    try put(header.uid.slot(&b), entry.uid orelse 0, 10);
    try put(header.gid.slot(&b), entry.gid orelse 0, 10);
    // A regular file's type bits, as every ar writes them.
    try put(header.mode.slot(&b), 0o100000 | ((entry.mode orelse 0o644) & 0o7777), 8);
    const size = std.math.add(u64, ahead.len, entry.size) catch return error.Unrepresentable;
    try put(header.size.slot(&b), size, 10);

    try w.output.writeAll(&b);
    try w.output.writeAll(ahead);
    if (w.options.long_names == .gnu and !shortGnu(entry.name)) {
        w.next += 1;
        w.next_at += entry.name.len + table_end.len;
    }
    w.body.begin(entry.size);
    w.odd = size % 2 != 0;
    w.open = true;
}

/// The current member's contents.
pub fn contents(w: *Writer) *Io.Writer {
    aegis.assert.invariant(w.open, "contents are an open member's");
    return &w.body.interface;
}

/// Ends the current member: its contents must all have been written.
pub fn end(w: *Writer) EndError!void {
    aegis.assert.invariant(w.open, "end ends an open member");
    try w.body.end();
    if (w.odd) try w.output.writeByte('\n');
    w.open = false;
}

/// A member whose contents are in memory: `begin`, the bytes, `end`. Its
/// size is theirs.
pub fn add(w: *Writer, entry: Entry, bytes: []const u8) (BeginError || EndError)!void {
    var with_size = entry;
    with_size.size = bytes.len;
    try w.begin(with_size);
    try w.body.add(bytes);
    try w.end();
}

/// Ends the archive, which has no trailer, and flushes it.
pub fn finish(w: *Writer) BeginError!void {
    if (w.open) return error.EntryOpen;
    aegis.assert.invariant(!w.finished, "an archive is finished once");
    try w.start();
    try w.output.flush();
    w.finished = true;
}

const table_end = "/\n";

/// The magic, and GNU's table of the names that need one.
fn start(w: *Writer) BeginError!void {
    if (w.begun) return;
    var table: u64 = 0;
    if (w.options.long_names == .gnu) for (w.options.long_names.gnu) |name| {
        if (!representable(name)) return error.Unrepresentable;
        if (!shortGnu(name)) table += name.len + table_end.len;
    };
    var b: header.Block = @splat(' ');
    @memcpy(b[0..header.long_names.len], header.long_names);
    @memcpy(header.end.slot(&b), header.terminator);
    try put(header.size.slot(&b), table, 10);
    try w.output.writeAll(header.magic);
    w.begun = true;
    if (table == 0) return;
    try w.output.writeAll(&b);
    for (w.options.long_names.gnu) |name| if (!shortGnu(name)) {
        try w.output.writeAll(name);
        try w.output.writeAll(table_end);
    };
    if (table % 2 != 0) try w.output.writeByte('\n');
}

fn representable(name: []const u8) bool {
    if (name.len == 0 or std.mem.endsWith(u8, name, "/")) return false;
    // A reader takes it for the archive's own index.
    if (std.mem.startsWith(u8, name, header.bsd_symbols)) return false;
    return std.mem.findAny(u8, name, "\n\x00") == null;
}

/// Whether the header holds the name as BSD writes one: to its first space.
fn shortBsd(name: []const u8) bool {
    return name.len <= header.name.len and std.mem.findAny(u8, name, " /") == null;
}

/// Whether the header holds the name and the `/` GNU ends it with.
fn shortGnu(name: []const u8) bool {
    // `#1/` would be BSD's lead.
    return name.len < header.name.len and std.mem.findScalar(u8, name, '/') == null and !std.mem.eql(u8, name, "#1");
}

fn put(field: []u8, n: u64, base: u8) error{Unrepresentable}!void {
    var digits: [24]u8 = undefined;
    const len = std.fmt.printInt(&digits, n, base, .lower, .{});
    if (len > field.len) return error.Unrepresentable;
    @memcpy(field[0..len], digits[0..len]);
}
