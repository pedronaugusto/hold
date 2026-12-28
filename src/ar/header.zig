//! ar's 60-byte member header, and the names it cannot hold: the System V
//! form as GNU ar extends it, and BSD's. No standard has either; the forms are
//! those of GNU binutils' `include/aout/ar.h` and FreeBSD's ar(5).
const std = @import("std");

pub const magic = "!<arch>\n";
pub const len = 60;
pub const Block = [len]u8;
/// What a header ends in.
pub const terminator = "`\n";

/// A field's place in the header: text, padded with spaces.
pub const Field = struct {
    start: usize,
    len: usize,

    pub fn of(f: Field, b: *const Block) []const u8 {
        return std.mem.trimEnd(u8, b[f.start..][0..f.len], " ");
    }

    pub fn slot(f: Field, b: *Block) []u8 {
        return b[f.start..][0..f.len];
    }
};

pub const name: Field = .{ .start = 0, .len = 16 };
pub const mtime: Field = .{ .start = 16, .len = 12 };
pub const uid: Field = .{ .start = 28, .len = 6 };
pub const gid: Field = .{ .start = 34, .len = 6 };
/// In octal; every other number is decimal.
pub const mode: Field = .{ .start = 40, .len = 8 };
pub const size: Field = .{ .start = 48, .len = 10 };
pub const end: Field = .{ .start = 58, .len = 2 };

/// The name of GNU's table of long names, each ending in a `/` and a newline;
/// a member's `/<offset>` is a place in it.
pub const long_names = "//";
/// BSD: the name is the first `<n>` bytes of the contents.
pub const bsd_lead = "#1/";
/// What BSD names its symbol table, `__.SYMDEF SORTED` and `__.SYMDEF_64`
/// among them.
pub const bsd_symbols = "__.SYMDEF";

/// Whether a member is the archive's own index of its members' symbols: GNU's
/// `/` and `/SYM64/`, Microsoft's `/<ECSYMBOLS>/`, or BSD's.
pub fn isSymbols(member: []const u8) bool {
    for ([_][]const u8{ "/", "/SYM64/", "/<ECSYMBOLS>/" }) |s| if (std.mem.eql(u8, member, s)) return true;
    return std.mem.startsWith(u8, member, bsd_symbols);
}

/// A field's number, or null for a blank one.
pub fn number(field: []const u8, base: u8) error{InvalidNumber}!?u64 {
    const digits = std.mem.trim(u8, field, " ");
    if (digits.len == 0) return null;
    // Not left to the parse, which takes a sign and `_`.
    for (digits) |c| if (c < '0' or c >= '0' + base) return error.InvalidNumber;
    return std.fmt.parseUnsigned(u64, digits, base) catch return error.InvalidNumber;
}

test number {
    try std.testing.expectEqual(@as(?u64, 420), try number("644     ", 8));
    try std.testing.expectEqual(@as(?u64, 9_999_999_999), try number("9999999999", 10));
    try std.testing.expectEqual(@as(?u64, null), try number("      ", 10));
    for ([_][]const u8{ "-1", "+1", "1_0", "8", "1 1" }) |bad| try std.testing.expectError(error.InvalidNumber, number(bad, 8));
}
