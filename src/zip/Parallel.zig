//! Entries of a zip compressed side by side, each in a task of the caller's
//! `Io`, and written in the order they were added. An entry's bytes depend
//! on its contents and its header alone, so the archive is the same however
//! many tasks run, and the same where none does.
const Parallel = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const aegis = @import("aegis");
const codec = @import("../codec.zig");
const Limits = @import("../Limits.zig");
const Writer = @import("Writer.zig");

pub const Options = struct {
    /// The most held at once: contents that wait, compressed contents that
    /// wait for the entries before them, and the encoders. What an entry
    /// needs is counted before it begins, from its length, its method and
    /// its level (LZMA's and xz's 6 is some 90 MiB for contents past 8 MiB). An
    /// entry this does not hold by itself is compressed as it is written,
    /// when the ones before it are: in the memory of one encoder, its sizes
    /// in a data descriptor after it and `Header.store_if_larger` not
    /// looked at. Which entries those are depends on this number and never on
    /// timing.
    memory: Limits.Bytes = .literal("256MiB"),
};

/// An error may be that of an entry added before: `writer.count` entries
/// were written, and the next is the one at fault. The archive is then
/// lost.
pub const Error = Writer.BeginError || Writer.EndError;

/// The archive. Its own methods may be used between a `drain` and the next
/// entry added here; its allocator is used by several tasks at once, so it
/// has to be one that can be.
writer: *Writer,
io: Io,
options: Options,
/// Private: the entries begun and not written, in order.
queue: std.DoublyLinkedList = .{},
/// Private: an entry whose contents the caller is filling in.
filling: ?*Slot = null,
/// Private: what the entries in both hold.
used: u64 = 0,

/// An entry on its way: the type of a parallel writer's private `filling`.
pub const Slot = struct {
    node: std.DoublyLinkedList.Node = .{},
    /// Its slices are the arena's.
    header: Writer.Header,
    arena: std.heap.ArenaAllocator.State,
    contents: []const u8,
    /// Compressed contents, where there are to be any.
    out: []u8,
    cost: u64,
    future: Io.Future(Writer.CompressError!Writer.Compressed) = undefined,
};

pub fn init(writer: *Writer, io: Io, options: Options) Parallel {
    return .{ .writer = writer, .io = io, .options = options };
}

/// Waits for the tasks there are, and releases what was not written.
pub fn deinit(p: *Parallel) void {
    while (p.next()) |slot| {
        // glint-ignore: Z026 -- the entry is not written: neither what it came to nor why it could not is anyone's
        if (slot.future.cancel(p.io)) |_| {} else |_| {}
        p.release(slot);
    }
    if (p.filling) |slot| p.release(slot);
    p.* = undefined;
}

/// An entry whose contents are in memory. `bytes` is borrowed until the entry
/// is written, at the latest by `drain`, and is the caller's to count: it is
/// no part of `Options.memory`. The header is copied, but for the password it
/// may point to.
pub fn add(p: *Parallel, h: Writer.Header, bytes: []const u8) Error!void {
    aegis.assert.invariant(p.filling == null, "zip.Parallel.add: the entry `room` was made for is not started");
    const link = h.entry.kind == .symlink and bytes.len == 0;
    const contents = if (link) h.entry.link else bytes;
    const slot = try p.admit(h, contents.len, 0) orelse return p.alone(h, contents);
    slot.contents = if (link) slot.header.entry.link else bytes;
    p.begin(slot);
}

/// Room for the contents of an entry, as many bytes as the header's `size`,
/// for the caller to fill in and then `start`. Null where the entry does not
/// fit in `Options.memory`: everything before it is written then, and the
/// caller writes it with `writer.begin`.
pub fn room(p: *Parallel, h: Writer.Header) Error!?[]u8 {
    aegis.assert.invariant(p.filling == null, "zip.Parallel.room: the entry `room` was made for is not started");
    const size = h.size.?;
    const slot = try p.admit(h, size, size) orelse return null;
    errdefer p.release(slot);
    var arena = slot.arena.promote(p.writer.gpa);
    defer slot.arena = arena.state;
    const buffer = try arena.allocator().alloc(u8, std.math.cast(usize, size) orelse return error.OutOfMemory);
    slot.contents = buffer;
    p.filling = slot;
    return buffer;
}

/// Begins to compress the contents `room` was made for.
pub fn start(p: *Parallel) void {
    const slot = p.filling orelse unreachable; // unreachable: `room` made it
    p.filling = null;
    p.begin(slot);
}

/// Writes every entry added.
pub fn drain(p: *Parallel) Error!void {
    while (p.queue.first != null) try p.writeFirst();
}

/// A task, or the caller itself where the `Io` has none to spare: nothing
/// waits for one entry but the writing of it, so either will do.
fn begin(p: *Parallel, slot: *Slot) void {
    slot.future = p.io.async(compress, .{ p.writer.gpa, slot });
    p.queue.append(&slot.node);
}

fn compress(gpa: Allocator, slot: *const Slot) Writer.CompressError!Writer.Compressed {
    var out: Io.Writer = .fixed(slot.out);
    return Writer.compress(gpa, slot.header, slot.contents, &out);
}

/// Whether the entry is one that is compressed.
fn compresses(h: Writer.Header, size: u64) bool {
    return h.entry.kind == .file and h.method != .stored and size != 0;
}

/// A slot for an entry of `size` bytes, `held` of them in it, once enough of
/// those before it are written; null where it would not fit alone, and all
/// of them are.
fn admit(p: *Parallel, h: Writer.Header, size: u64, held: u64) Error!?*Slot {
    // Contents that do not compress grow by less than this with any method.
    const out_len: u64 = if (compresses(h, size)) size +| size / 8 +| 1024 else 0;
    const encoder: u64 = if (compresses(h, size)) codec.Encoder.memory(.{ .method = h.method }, .{ .level = h.level, .size = size }) else 0;
    const central_extra = h.central_extra orelse "";
    const names: u64 = h.entry.name.len + h.entry.link.len + h.comment.len + h.extra.len + central_extra.len;
    const cost = @sizeOf(Slot) +| names +| held +| out_len +| encoder;
    if (Limits.over(p.options.memory, cost)) {
        try p.drain();
        return null;
    }
    while (cost > Limits.left(p.options.memory, p.used)) try p.writeFirst();

    const gpa = p.writer.gpa;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    var header = h;
    header.size = size;
    header.entry.name = try a.dupe(u8, h.entry.name);
    header.entry.link = try a.dupe(u8, h.entry.link);
    header.comment = try a.dupe(u8, h.comment);
    header.extra = try a.dupe(u8, h.extra);
    if (h.central_extra) |extra| header.central_extra = try a.dupe(u8, extra);
    // The writer has no place for them.
    header.entry.uname = "";
    header.entry.gname = "";
    const out = try a.alloc(u8, std.math.cast(usize, out_len) orelse return error.OutOfMemory);
    const slot = try gpa.create(Slot);
    slot.* = .{ .header = header, .arena = arena.state, .contents = "", .out = out, .cost = cost };
    p.used += cost;
    return slot;
}

/// The first of the entries begun, out of the queue.
fn next(p: *Parallel) ?*Slot {
    const node = p.queue.popFirst() orelse return null;
    return @alignCast(@fieldParentPtr("node", node)); // safe: only `begin` queues, and only a Slot's node
}

fn release(p: *Parallel, slot: *Slot) void {
    p.used -= slot.cost;
    slot.arena.promote(p.writer.gpa).deinit();
    p.writer.gpa.destroy(slot);
}

/// The first entry into the archive, once it is compressed.
fn writeFirst(p: *Parallel) Error!void {
    const slot = p.next().?;
    defer p.release(slot);
    const done = slot.future.await(p.io) catch |e| return switch (e) {
        // Grown past the room there was: a matter of its contents alone too.
        error.WriteFailed => p.alone(slot.header, slot.contents),
        error.UnsupportedMethod => error.UnsupportedMethod,
        error.OutOfMemory => error.OutOfMemory,
    };
    return p.writer.place(slot.header, slot.contents.len, done);
}

/// An entry compressed as it is written; one that is not compressed needs no
/// memory to have its sizes before it.
fn alone(p: *Parallel, h: Writer.Header, contents: []const u8) Error!void {
    const w = p.writer;
    if (!compresses(h, contents.len)) return w.add(h, contents);
    var header = h;
    header.size = contents.len;
    const to = try w.begin(header);
    to.writeAll(contents) catch return w.failure orelse error.WriteFailed;
    return w.end();
}
