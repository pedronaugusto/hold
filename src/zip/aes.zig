//! WinZip AES, AE-1 and AE-2 read, AE-2 written (WinZip's "AES Encryption
//! Information", version 1.04): a salt and a password verifier before the
//! encrypted contents, AES in counter mode with a little-endian counter from
//! one, and ten bytes of HMAC-SHA1 over the ciphertext after them. Keys come
//! from PBKDF2-HMAC-SHA1 over the password and salt, 1,000 rounds, as the
//! format fixes. Keys are 128 or 256 bits; Zig's std has no AES-192, so
//! strength 2 is refused by name.
const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const crypto = std.crypto;
const HmacSha1 = crypto.auth.hmac.HmacSha1;

pub const mac_len = 10;
pub const verifier_len = 2;

pub fn saltLen(strength: u8) usize {
    return 4 + 4 * @as(usize, strength);
}

/// The bytes AES adds around the contents: salt, verifier and MAC.
pub fn overhead(strength: u8) usize {
    return saltLen(strength) + verifier_len + mac_len;
}

pub const InitError = error{
    /// AES-192, which std cannot run.
    UnsupportedEncryption,
    /// The password's verifier is not the entry's: the wrong password.
    WrongPassword,
    /// The entry is shorter than its salt, verifier and MAC.
    Invalid,
    Truncated,
    ReadFailed,
};

pub const Error = error{
    /// The contents' HMAC is not the entry's: they were changed, or the
    /// password is wrong in a way the two-byte verifier missed.
    AuthenticationFailed,
    /// The archive ended inside the entry.
    Truncated,
};

/// The key lengths written, by the format's number for each.
pub const Strength = enum(u8) { aes128 = 1, aes256 = 3 };

const Cipher = union(enum) {
    a128: crypto.core.aes.AesEncryptCtx(crypto.core.aes.Aes128),
    a256: crypto.core.aes.AesEncryptCtx(crypto.core.aes.Aes256),
};

/// An entry's keys and where its keystream is: what reading and writing
/// share.
const Keys = struct {
    cipher: aegis.Secret(Cipher),
    mac: aegis.Secret(HmacSha1),
    counter: u128 = 1,
    keystream: aegis.Secret([16]u8) = .init(undefined),
    used: u8 = 16,

    /// The keys the password and `salt` give, made in place, and the verifier
    /// that tells a wrong password.
    fn derive(derived: *Keys, strength: Strength, salt: []const u8, password: *const aegis.SecretBytes, verifier: *aegis.Secret([verifier_len]u8)) void {
        const key_len: usize = switch (strength) {
            .aes128 => 16,
            .aes256 => 32,
        };
        var keys = aegis.Secret([2 * 32 + verifier_len]u8).init(undefined);
        defer keys.deinit();
        const k = keys.exposeMut()[0 .. 2 * key_len + verifier_len];
        crypto.pwhash.pbkdf2(k, password.expose(), salt, 1000, HmacSha1) catch aegis.assert.never("1,000 rounds and at most 66 bytes are within PBKDF2's bounds, whatever the archive says");
        verifier.exposeMut().* = k[2 * key_len ..][0..verifier_len].*;
        derived.* = .{
            .cipher = .init(switch (strength) {
                .aes128 => .{ .a128 = .init(k[0..16].*) },
                .aes256 => .{ .a256 = .init(k[0..32].*) },
            }),
            .mac = .init(.init(k[key_len..][0..key_len])),
        };
    }

    fn deinit(k: *Keys) void {
        k.cipher.deinit();
        k.mac.deinit();
        k.keystream.deinit();
    }

    /// Encrypts `bytes`, or decrypts them: counter mode is its own inverse.
    fn apply(k: *Keys, bytes: []u8) void {
        for (bytes) |*b| {
            if (k.used == 16) {
                var block: [16]u8 = undefined;
                std.mem.writeInt(u128, &block, k.counter, .little);
                switch (k.cipher.exposeMut().*) {
                    inline else => |*c| c.encrypt(k.keystream.exposeMut(), &block),
                }
                k.counter +%= 1;
                k.used = 0;
            }
            b.* ^= k.keystream.expose()[k.used];
            k.used += 1;
        }
    }

    /// The first bytes of the MAC over all the ciphertext, once at its end.
    fn authenticate(k: *Keys) [mac_len]u8 {
        var computed: [HmacSha1.mac_length]u8 = undefined;
        k.mac.exposeMut().final(&computed);
        return computed[0..mac_len].*;
    }
};

/// The decrypted contents of an entry whose `total` bytes `inner` gives.
/// Initialized in place; must not move while its reader is used.
pub const Reader = struct {
    interface: Io.Reader,
    /// Private: the entry's stored bytes.
    inner: *Io.Reader,
    /// Private: ciphertext bytes still to come.
    left: u64,
    keys: Keys,
    failure: ?Error = null,
    /// Private: the MAC was read and is the one computed.
    verified: bool = false,
    /// Private: staged plaintext, for a decoder that reads it in place.
    staging: [16 * 1024]u8 = undefined,

    pub fn init(r: *Reader, inner: *Io.Reader, total: u64, strength: u8, password: *const aegis.SecretBytes) InitError!void {
        // WinZip's 2 is AES-192, which std has no cipher for.
        const known: Strength = switch (strength) {
            1 => .aes128,
            3 => .aes256,
            else => return error.UnsupportedEncryption,
        };
        if (total < overhead(strength)) return error.Invalid;
        var salt: [16]u8 = undefined;
        const s = salt[0..saltLen(strength)];
        var verifier: [verifier_len]u8 = undefined;
        readAll(inner, s) catch |e| return e;
        readAll(inner, &verifier) catch |e| return e;
        var expected: aegis.Secret([verifier_len]u8) = .init(undefined);
        defer expected.deinit();
        r.* = .{
            .interface = .{ .vtable = &vtable, .buffer = &.{}, .seek = 0, .end = 0 },
            .inner = inner,
            .left = total - overhead(strength),
            .keys = undefined,
        };
        r.keys.derive(known, s, password, &expected);
        if (!aegis.secret.equal(verifier_len, expected.expose(), &verifier).declassify("the verifier's verdict is the format's own answer to the password")) {
            r.keys.deinit();
            return error.WrongPassword;
        }
        r.interface.buffer = &r.staging;
    }

    /// Erases the keys.
    pub fn deinit(r: *Reader) void {
        r.keys.deinit();
    }

    pub fn err(r: *const Reader) ?Error {
        return r.failure;
    }

    const vtable: Io.Reader.VTable = .{ .stream = stream };

    fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r)); // safe: the vtable is installed only on a Reader's interface
        if (r.left == 0) return r.end();
        const out = limit.min(.limited64(r.left)).slice(try w.writableSliceGreedy(1));
        const n = r.inner.readSliceShort(out) catch return error.ReadFailed;
        if (n == 0) return r.fail(error.Truncated);
        r.keys.mac.exposeMut().update(out[0..n]);
        r.keys.apply(out[0..n]);
        r.left -= n;
        w.advance(n);
        return n;
    }

    /// After the ciphertext: its MAC must be the one computed. It is read
    /// once, and the reader stays at its end.
    fn end(r: *Reader) Io.Reader.StreamError {
        if (r.failure != null) return error.ReadFailed;
        if (r.verified) return error.EndOfStream;
        var stored: [mac_len]u8 = undefined;
        readAll(r.inner, &stored) catch |e| return switch (e) {
            error.Truncated => r.fail(error.Truncated),
            error.ReadFailed => error.ReadFailed,
        };
        const computed = r.keys.authenticate();
        if (!aegis.secret.equal(mac_len, &computed, &stored).declassify("the MAC's verdict is the entry's authentication, reported as it is")) return r.fail(error.AuthenticationFailed);
        r.verified = true;
        return error.EndOfStream;
    }

    fn fail(r: *Reader, e: Error) error{ReadFailed} {
        r.failure = e;
        return error.ReadFailed;
    }
};

/// Encrypts an entry's compressed bytes on their way to `output`: made in
/// place, not moved while its writer is used. `start` first, then the bytes
/// through `interface`, then `finish`.
pub const Writer = struct {
    interface: Io.Writer,
    output: *Io.Writer,
    keys: Keys,
    /// Private: what goes before the ciphertext: the salt, then the verifier.
    lead: [16 + verifier_len]u8,
    lead_len: u8,
    /// Private: bytes on their way, encrypted here and not in the caller's
    /// memory.
    staging: [16 * 1024]u8,

    /// `salt` is `saltLen` random bytes, never used for another entry: two
    /// entries of one password and salt are encrypted with one keystream.
    pub fn init(w: *Writer, output: *Io.Writer, strength: Strength, salt: []const u8, password: *const aegis.SecretBytes) void {
        aegis.assert.invariant(salt.len == saltLen(@backingInt(strength)), "aes.Writer: the salt's length is the strength's");
        var verifier: aegis.Secret([verifier_len]u8) = .init(undefined);
        defer verifier.deinit();
        w.interface = .{ .vtable = &.{ .drain = drain }, .buffer = &w.staging };
        w.output = output;
        w.keys.derive(strength, salt, password, &verifier);
        @memcpy(w.lead[0..salt.len], salt);
        // Written in the clear, as the format has it.
        @memcpy(w.lead[salt.len..][0..verifier_len], verifier.expose());
        w.lead_len = @intCast(salt.len + verifier_len);
    }

    /// Erases the keys, and what was staged.
    pub fn deinit(w: *Writer) void {
        w.keys.deinit();
        aegis.secret.wipe(&w.staging);
    }

    /// The salt and the verifier, before any contents.
    pub fn start(w: *Writer) Io.Writer.Error!void {
        try w.output.writeAll(w.lead[0..w.lead_len]);
    }

    /// The last of the ciphertext, and its MAC. The output is not flushed.
    pub fn finish(w: *Writer) Io.Writer.Error!void {
        try w.seal();
        const mac = w.keys.authenticate();
        try w.output.writeAll(&mac);
    }

    /// Encrypts what is staged, and authenticates it as encrypted.
    fn seal(w: *Writer) Io.Writer.Error!void {
        const bytes = w.interface.buffered();
        w.keys.apply(bytes);
        w.keys.mac.exposeMut().update(bytes);
        w.interface.end = 0;
        try w.output.writeAll(bytes);
    }

    fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w)); // safe: the vtable is installed only on a Writer's interface
        try w.seal();
        for (data, 0..) |bytes, i| {
            if (bytes.len == 0 or (i == data.len - 1 and splat == 0)) continue;
            const n = @min(bytes.len, w.staging.len);
            @memcpy(w.staging[0..n], bytes[0..n]);
            io_w.end = n;
            return n;
        }
        return 0;
    }
};

fn readAll(r: *Io.Reader, out: []u8) error{ Truncated, ReadFailed }!void {
    r.readSliceAll(out) catch |e| return switch (e) {
        error.EndOfStream => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
}

test "what is written is the format's: salt, verifier, ciphertext from a counter of one, and its MAC" {
    const gpa = std.testing.allocator;
    var password: aegis.SecretBytes = .empty;
    defer password.deinit(gpa);
    try password.appendSlice(gpa, "a password");
    const salt = "0123456789abcdef";
    const contents = "contents that are longer than one block of the cipher";
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var w: Writer = undefined;
    w.init(&out.writer, .aes256, salt, &password);
    defer w.deinit();
    try w.start();
    try w.interface.writeAll(contents);
    try w.finish();
    const got = out.written();
    try std.testing.expectEqual(contents.len + overhead(3), got.len);

    // The same by the document's own steps.
    var keys: [66]u8 = undefined;
    try crypto.pwhash.pbkdf2(&keys, "a password", salt, 1000, HmacSha1);
    try std.testing.expectEqualStrings(salt, got[0..16]);
    try std.testing.expectEqualSlices(u8, keys[64..66], got[16..18]);
    const cipher = crypto.core.aes.Aes256.initEnc(keys[0..32].*);
    const sealed = got[18..][0..contents.len];
    for (contents, sealed, 0..) |plain, byte, i| {
        var block: [16]u8 = @splat(0);
        block[0] = @intCast(i / 16 + 1);
        var stream: [16]u8 = undefined;
        cipher.encrypt(&stream, &block);
        try std.testing.expectEqual(plain ^ stream[i % 16], byte);
    }
    var mac: [HmacSha1.mac_length]u8 = undefined;
    HmacSha1.create(&mac, sealed, keys[32..64]);
    try std.testing.expectEqualSlices(u8, mac[0..mac_len], got[18 + contents.len ..]);
}
