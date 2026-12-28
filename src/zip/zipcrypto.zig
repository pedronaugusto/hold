//! Traditional PKWARE encryption, read (APPNOTE 6.1): three 32-bit keys
//! stepped by every byte of the password and then of the contents, and
//! twelve bytes before the contents whose last is one the archive names, to
//! tell a wrong password.
//!
//! It protects very little. Whoever knows or guesses some twelve bytes of an
//! entry's compressed contents recovers the keys in minutes (Biham and
//! Kocher, 1994), whatever the password; and nothing authenticates the
//! contents, so an entry may have been changed by someone who never had it.
//! hold reads it, for the archives there are, and does not write it.
const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");

/// The random bytes before the contents.
pub const lead_len = 12;

pub const InitError = error{
    /// The twelve bytes do not end as the archive says they do. One wrong
    /// password in 256 is not told here: the contents then break their
    /// codec, or their CRC-32.
    WrongPassword,
    /// The entry is too short for the twelve bytes.
    Invalid,
    Truncated,
    ReadFailed,
};

pub const Error = error{
    /// The archive ends inside the entry.
    Truncated,
};

const Keys = struct {
    k: [3]u32 = .{ 0x12345678, 0x23456789, 0x34567890 },

    fn step(s: *Keys, plain: u8) void {
        s.k[0] = crc(s.k[0], plain);
        s.k[1] = (s.k[1] +% (s.k[0] & 0xff)) *% 134_775_813 +% 1;
        s.k[2] = crc(s.k[2], @truncate(s.k[1] >> 24));
    }

    fn decrypt(s: *Keys, bytes: []u8) void {
        for (bytes) |*b| {
            const t: u32 = (s.k[2] | 2) & 0xffff;
            b.* ^= @truncate((t *% (t ^ 1)) >> 8);
            s.step(b.*);
        }
    }

    /// One byte of CRC-32's register, without the complements a whole CRC
    /// starts and ends with.
    fn crc(register: u32, byte: u8) u32 {
        return (register >> 8) ^ table[@as(u8, @truncate(register)) ^ byte];
    }

    const table: [256]u32 = blk: {
        @setEvalBranchQuota(8 * 256 * 4);
        var t: [256]u32 = undefined;
        for (&t, 0..) |*v, i| {
            var c: u32 = i;
            for (0..8) |_| c = if (c & 1 != 0) (c >> 1) ^ 0xedb88320 else c >> 1;
            v.* = c;
        }
        break :blk t;
    };
};

/// The entry's bytes decrypted: its compressed contents.
pub const Reader = struct {
    interface: Io.Reader,
    inner: *Io.Reader,
    /// Encrypted bytes still to come.
    left: u64,
    keys: aegis.Secret(Keys),
    failure: ?Error = null,
    staging: [4096]u8 = undefined,

    /// `inner` gives the entry's stored bytes, `total` of them. `check` is
    /// what the twelfth is once decrypted: the CRC-32's highest byte, or
    /// where a data descriptor holds that, the DOS time's. Made in place.
    pub fn init(r: *Reader, inner: *Io.Reader, total: u64, check: u8, password: *const aegis.SecretBytes) InitError!void {
        if (total < lead_len) return error.Invalid;
        r.* = .{
            .interface = .{ .vtable = &.{ .stream = stream }, .buffer = &r.staging, .seek = 0, .end = 0 },
            .inner = inner,
            .left = total - lead_len,
            .keys = .init(.{}),
        };
        errdefer r.keys.deinit();
        const keys = r.keys.exposeMut();
        for (password.expose()) |b| keys.step(b);
        var lead: [lead_len]u8 = undefined;
        inner.readSliceAll(&lead) catch |e| return switch (e) {
            error.EndOfStream => error.Truncated,
            error.ReadFailed => error.ReadFailed,
        };
        keys.decrypt(&lead);
        // One byte, which every trial of a password is told by the format.
        if (lead[lead_len - 1] != check) return error.WrongPassword;
    }

    /// Erases the keys.
    pub fn deinit(r: *Reader) void {
        r.keys.deinit();
    }

    fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r)); // safe: the vtable is installed only on a Reader's interface
        if (r.left == 0) return error.EndOfStream;
        const out = limit.min(.limited64(r.left)).slice(try w.writableSliceGreedy(1));
        const n = r.inner.readSliceShort(out) catch return error.ReadFailed;
        if (n == 0) {
            r.failure = error.Truncated;
            return error.ReadFailed;
        }
        r.keys.exposeMut().decrypt(out[0..n]);
        r.left -= n;
        w.advance(n);
        return n;
    }
};

test "CRC-32's register steps to the CRC every archive has" {
    const warp = @import("warp");
    var register: u32 = 0xffff_ffff;
    for ("123456789") |b| register = Keys.crc(register, b);
    try std.testing.expectEqual(warp.crc32(0, "123456789"), ~register);
}

test "contents encrypted by the format's steps are decrypted, and another password told" {
    const gpa = std.testing.allocator;
    var password: aegis.SecretBytes = .empty;
    defer password.deinit(gpa);
    try password.appendSlice(gpa, "a password");
    var wrong: aegis.SecretBytes = .empty;
    defer wrong.deinit(gpa);
    try wrong.appendSlice(gpa, "b password");
    const contents = "eleven bytes and then the contents";
    // Encrypting: the same key byte, and the keys stepped by the plain one.
    var keys: Keys = .{};
    for ("a password") |b| keys.step(b);
    var sealed: [contents.len]u8 = undefined;
    for (contents, &sealed) |plain, *b| {
        const t: u16 = @truncate(keys.k[2] | 2);
        b.* = plain ^ @as(u8, @truncate((@as(u32, t) * (t ^ 1)) >> 8));
        keys.step(plain);
    }
    var in: Io.Reader = .fixed(&sealed);
    var r: Reader = undefined;
    try r.init(&in, sealed.len, contents[11], &password);
    defer r.deinit();
    var out: [64]u8 = undefined;
    try std.testing.expectEqualStrings(contents[12..], out[0..try r.interface.readSliceShort(&out)]);

    var again: Io.Reader = .fixed(&sealed);
    var refused: Reader = undefined;
    try std.testing.expectError(error.WrongPassword, refused.init(&again, sealed.len, contents[11], &wrong));
    try std.testing.expectError(error.Invalid, refused.init(&again, 11, 0, &password));
    var short: Io.Reader = .fixed(sealed[0..5]);
    try std.testing.expectError(error.Truncated, refused.init(&short, sealed.len, 0, &password));
}
