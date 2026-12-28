//! cpio's headers: the portable ASCII one of POSIX.1-1990 (odc), the "new"
//! ASCII one of System V release 4 with and without a checksum, which the
//! Linux kernel's `buffer-format.rst` describes, and the binary one before
//! them, in either byte order.
const std = @import("std");
const Entry = @import("../Entry.zig");

pub const Format = enum {
    /// `070701`, in hexadecimal: names and contents padded to four bytes.
    newc,
    /// `070702`: the same, with the sum of each file's bytes.
    crc,
    /// `070707`, in octal, with no padding.
    odc,
    /// The number 070707 as a 16-bit word, the least significant byte first:
    /// words throughout, names and contents padded to two bytes.
    binary_little,
    binary_big,

    pub fn headerLen(f: Format) usize {
        return switch (f) {
            .newc, .crc => newc_len,
            .odc => odc_len,
            .binary_little, .binary_big => binary_len,
        };
    }

    /// The bytes after `n`, of a header and its name or of contents.
    pub fn padding(f: Format, n: u64) u64 {
        const unit: u64 = switch (f) {
            .newc, .crc => 4,
            .odc => 1,
            .binary_little, .binary_big => 2,
        };
        return (unit - (n % unit)) % unit;
    }

    /// Whether the names of one file come before the last of them, which
    /// alone has the contents.
    pub fn namesFirst(f: Format) bool {
        return switch (f) {
            .newc, .crc => true,
            .odc, .binary_little, .binary_big => false,
        };
    }
};

pub const newc_len = 110;
pub const odc_len = 76;
/// The shortest header there is: enough to tell every format by.
pub const binary_len = 26;
/// Room for any header.
pub const Block = [newc_len]u8;

/// The name of the entry that ends an archive.
pub const trailer = "TRAILER!!!";

pub const Fields = struct {
    /// The device and inode that a file's names share.
    device: Entry.Device,
    inode: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u32,
    /// What a device entry is.
    special: Entry.Device,
    mtime: u64,
    /// The name's length, its NUL included.
    name_len: u32,
    size: u64,
    sum: ?u32 = null,

    /// The entry's kind, by its mode's type bits; null where no system has
    /// that type.
    pub fn kind(f: Fields) ?Entry.Kind {
        return switch (f.mode & 0o170000) {
            0o100000 => .file,
            0o040000 => .directory,
            0o120000 => .symlink,
            0o020000 => .character_device,
            0o060000 => .block_device,
            0o010000 => .fifo,
            // A socket, or an HP-UX network special file.
            0o140000, 0o110000 => .other,
            else => null,
        };
    }
};

/// The format of the header `head` starts with, which is at least
/// `binary_len` bytes.
pub fn recognize(head: []const u8) ?Format {
    if (head.len < binary_len) return null;
    if (std.mem.startsWith(u8, head, "070701")) return .newc;
    if (std.mem.startsWith(u8, head, "070702")) return .crc;
    if (std.mem.startsWith(u8, head, "070707")) return .odc;
    if (std.mem.startsWith(u8, head, "\xc7\x71")) return .binary_little;
    if (std.mem.startsWith(u8, head, "\x71\xc7")) return .binary_big;
    return null;
}

/// Whether an archive starts with `head`. The binary format's magic is two
/// bytes, so its header must also make sense.
pub fn starts(head: []const u8) bool {
    const format = recognize(head) orelse return false;
    if (head.len < format.headerLen()) return false;
    const f = parse(format, head) catch return false;
    return switch (format) {
        .newc, .crc, .odc => true,
        .binary_little, .binary_big => f.name_len > 1 and (f.kind() != null or f.name_len == trailer.len + 1),
    };
}

/// The numbers of a header of `format`, `format.headerLen()` bytes.
pub fn parse(format: Format, b: []const u8) error{InvalidNumber}!Fields {
    return switch (format) {
        .newc, .crc => parseNewc(format, b[0..newc_len]),
        .odc => parseOdc(b[0..odc_len]),
        .binary_little => parseBinary(b[0..binary_len], .little),
        .binary_big => parseBinary(b[0..binary_len], .big),
    };
}

fn parseNewc(format: Format, b: *const [newc_len]u8) error{InvalidNumber}!Fields {
    var n: [13]u32 = undefined;
    for (&n, 0..) |*slot, i| slot.* = @intCast(try digits(b[6 + (i * 8) ..][0..8], 16)); // safe: eight digits of four bits
    return .{
        .inode = n[0],
        .mode = n[1],
        .uid = n[2],
        .gid = n[3],
        .links = n[4],
        .mtime = n[5],
        .size = n[6],
        .device = .{ .major = n[7], .minor = n[8] },
        .special = .{ .major = n[9], .minor = n[10] },
        .name_len = n[11],
        .sum = if (format == .crc) n[12] else null,
    };
}

fn parseOdc(b: *const [odc_len]u8) error{InvalidNumber}!Fields {
    var n: [7]u32 = undefined;
    for (&n, 0..) |*slot, i| slot.* = @intCast(try digits(b[6 + (i * 6) ..][0..6], 8)); // safe: six digits of three bits
    return .{
        .device = split(n[0]),
        .inode = n[1],
        .mode = n[2],
        .uid = n[3],
        .gid = n[4],
        .links = n[5],
        .special = split(n[6]),
        .mtime = try digits(b[48..59], 8),
        .name_len = @intCast(try digits(b[59..65], 8)), // safe: six digits of three bits
        .size = try digits(b[65..76], 8),
    };
}

/// Thirteen words; a number of two has its high word first, in either byte
/// order.
fn parseBinary(b: *const [binary_len]u8, order: std.builtin.Endian) Fields {
    var n: [13]u32 = undefined;
    for (&n, 0..) |*slot, i| slot.* = std.mem.readInt(u16, b[i * 2 ..][0..2], order);
    return .{
        .device = split(n[1]),
        .inode = n[2],
        .mode = n[3],
        .uid = n[4],
        .gid = n[5],
        .links = n[6],
        .special = split(n[7]),
        .mtime = (n[8] << 16) | n[9],
        .name_len = n[10],
        .size = (n[11] << 16) | n[12],
    };
}

/// A device number of the systems these formats are from: the major above
/// eight bits of minor.
fn split(device: u32) Entry.Device {
    return .{ .major = device >> 8, .minor = device & 0xff };
}

/// The same number put together, or null where the major or minor is past
/// what `odc` holds.
pub fn join(device: Entry.Device) ?u32 {
    if (device.minor > 0xff or device.major > 0o777777 >> 8) return null;
    return (device.major << 8) | device.minor;
}

/// Digits alone, all of them.
fn digits(field: []const u8, base: u8) error{InvalidNumber}!u64 {
    var n: u64 = 0;
    for (field) |c| {
        const digit = std.fmt.charToDigit(c, base) catch return error.InvalidNumber;
        n = (n * base) + digit;
    }
    return n;
}

test "a number is digits of its base and nothing else" {
    try std.testing.expectEqual(@as(u64, 0xffffffff), try digits("ffffFFFF", 16));
    try std.testing.expectEqual(@as(u64, 0o77777777777), try digits("77777777777", 8));
    for ([_][]const u8{ "0000008", "-000001", " 000001", "0_00001" }) |bad| try std.testing.expectError(error.InvalidNumber, digits(bad, 8));
}
