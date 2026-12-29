//! The system calls std has no name for, or has and does not make: setting an
//! extended attribute on an open file, giving a name an owner, and asking a
//! file where its holes are; and an open refused for a link, which std does
//! not name everywhere. Everything else hold asks of a system goes through
//! `std.Io` or airlock.
const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");
const linux = std.os.linux;
const is_linux = builtin.target.os.tag == .linux;
const is_darwin = builtin.target.os.tag.isDarwin();

/// Whether this system's files have extended attributes that hold sets.
pub const has_attributes = is_linux or is_darwin;

/// The longest name either system takes: Linux's 255 bytes.
pub const attribute_name_max = 255;

pub const SetAttributeError = error{
    /// The filesystem has none, or none of this name.
    AttributesUnsupported,
    /// A value, or a name, longer than the filesystem keeps.
    AttributeTooLarge,
    AccessDenied,
    PermissionDenied,
    NoSpaceLeft,
    DiskQuota,
    ReadOnlyFileSystem,
    InputOutput,
} || std.Io.UnexpectedError;

/// Sets the attribute `name` of the open file or directory `handle`, made or
/// replaced. `name` has no NUL and is at most `attribute_name_max` long.
pub fn setAttribute(handle: std.Io.File.Handle, name: []const u8, value: []const u8) SetAttributeError!void {
    if (comptime !has_attributes) return error.AttributesUnsupported;
    aegis.assert.invariant(name.len <= attribute_name_max and std.mem.findScalar(u8, name, 0) == null, "setAttribute: a name the call can take");
    var buffer: [attribute_name_max + 1]u8 = undefined;
    @memcpy(buffer[0..name.len], name);
    buffer[name.len] = 0;
    const named = buffer[0..name.len :0];
    while (true) switch (call(handle, named, value)) {
        .SUCCESS => return,
        .INTR => {},
        .OPNOTSUPP, .INVAL => return error.AttributesUnsupported,
        .@"2BIG", .RANGE, .NAMETOOLONG => return error.AttributeTooLarge,
        .ACCES => return error.AccessDenied,
        .PERM => return error.PermissionDenied,
        .NOSPC => return error.NoSpaceLeft,
        .DQUOT => return error.DiskQuota,
        .ROFS => return error.ReadOnlyFileSystem,
        .IO => return error.InputOutput,
        else => |e| return std.posix.unexpectedErrno(e),
    };
}

fn call(handle: std.Io.File.Handle, name: [:0]const u8, value: []const u8) std.posix.E {
    if (comptime is_linux) return linux.errno(linux.fsetxattr(handle, name.ptr, value.ptr, value.len, 0));
    return std.c.errno(darwin.fsetxattr(handle, name.ptr, value.ptr, value.len, 0, 0));
}

const has_owners = is_linux or (builtin.link_libc and @hasDecl(std.c, "fchownat") and builtin.target.os.tag != .windows and builtin.target.os.tag != .wasi);

/// Gives `base`, a name in `dir`, an owner and a group, null for one it
/// keeps; a symbolic link itself, never what it leads to. `Dir.setFileOwner`
/// is this call, and std's own `Io` stops the program there (Zig 0.17).
pub fn setOwner(dir: std.Io.Dir, base: []const u8, uid: ?std.Io.File.Uid, gid: ?std.Io.File.Gid) std.Io.Dir.SetFileOwnerError!void {
    if (comptime !has_owners) return error.Unexpected; // as `File.setOwner` where files have none
    var buffer: [std.Io.Dir.max_name_bytes + 1]u8 = undefined;
    if (base.len >= buffer.len) return error.NameTooLong;
    if (std.mem.findScalar(u8, base, 0) != null) return error.BadPathName;
    @memcpy(buffer[0..base.len], base);
    buffer[base.len] = 0;
    const named = buffer[0..base.len :0];
    const unchanged = std.math.maxInt(u32);
    while (true) switch (chown(dir.handle, named, uid orelse unchanged, gid orelse unchanged)) {
        .SUCCESS => return,
        .INTR => {},
        .ACCES => return error.AccessDenied,
        .PERM => return error.PermissionDenied,
        .IO => return error.InputOutput,
        .LOOP => return error.SymLinkLoop,
        .NAMETOOLONG => return error.NameTooLong,
        .NOENT, .NOTDIR => return error.FileNotFound,
        .NOMEM => return error.SystemResources,
        .ROFS => return error.ReadOnlyFileSystem,
        else => |e| return std.posix.unexpectedErrno(e),
    };
}

fn chown(dir: std.Io.Dir.Handle, name: [:0]const u8, uid: std.Io.File.Uid, gid: std.Io.File.Gid) std.posix.E {
    if (comptime is_linux) return linux.errno(linux.fchownat(dir, name.ptr, uid, gid, linux.AT.SYMLINK_NOFOLLOW));
    return std.c.errno(std.c.fchownat(dir, name.ptr, uid, gid, std.c.AT.SYMLINK_NOFOLLOW));
}

/// `err`, from an open of `path` in `dir` that follows no link, as
/// `error.SymLinkLoop` where it is the open refusing one. Linux and macOS
/// refuse with ELOOP, which std names so; FreeBSD refuses with EMLINK and
/// NetBSD with EFTYPE, which std leaves `error.Unexpected`: there the name is
/// looked at, unfollowed, and a link alone turns the error.
pub fn noFollow(io: std.Io, dir: std.Io.Dir, path: []const u8, err: anytype) @TypeOf(err) {
    switch (builtin.target.os.tag) {
        .freebsd, .netbsd => {},
        else => return err,
    }
    if (err != error.Unexpected) return err;
    const found = dir.statFile(io, path, .{ .follow_symlinks = false }) catch |failed| return if (failed == error.Canceled) error.Canceled else err;
    return if (found.kind == .sym_link) error.SymLinkLoop else err;
}

const darwin = struct {
    /// `<sys/xattr.h>`; the position is a resource fork's alone.
    extern "c" fn fsetxattr(fd: c_int, name: [*:0]const u8, value: [*]const u8, size: usize, position: u32, options: c_int) c_int;
    extern "c" fn fgetxattr(fd: c_int, name: [*:0]const u8, value: [*]u8, size: usize, position: u32, options: c_int) isize;
};

/// Whether hold asks this system for a file's holes.
pub const has_holes = is_darwin or (is_linux and @bitSizeOf(usize) == 64);

pub const Seek = union(enum) {
    /// The next byte of the kind asked for, `from` itself or after it.
    at: u64,
    /// There is none to the file's end.
    none,
    /// The filesystem does not say.
    unknown,
};

/// Where the open file's next byte of data is, or its next hole: a file's
/// end counts as one. It moves the file's own position, which a positional
/// read does not use.
pub fn seek(handle: std.Io.File.Handle, what: enum { data, hole }, from: u64) Seek {
    if (comptime !has_holes) return .unknown;
    const offset = std.math.cast(i64, from) orelse return .none;
    // `<unistd.h>`: SEEK_DATA is 3 and SEEK_HOLE 4 on Linux, and the other
    // way about on macOS.
    const data_whence: u8 = if (is_linux) 3 else 4;
    const whence: u8 = if (what == .data) data_whence else 7 - data_whence;
    if (comptime is_linux) {
        const at = linux.lseek(handle, offset, whence);
        return switch (linux.errno(at)) {
            .SUCCESS => .{ .at = at },
            .NXIO => .none,
            else => .unknown,
        };
    }
    const at = std.c.lseek(handle, offset, whence);
    return switch (std.c.errno(at)) {
        .SUCCESS => .{ .at = @intCast(at) }, // safe: an error is -1, and any other is a place in the file
        .NXIO => .none,
        else => .unknown,
    };
}

/// An attribute's value into `out`, for tests: what was set is asked of the
/// system itself. Null where the file has none of the name.
pub fn attribute(handle: std.Io.File.Handle, name: [:0]const u8, out: []u8) ?[]u8 {
    comptime std.debug.assert(builtin.is_test);
    if (comptime !has_attributes) return null;
    if (comptime is_linux) {
        const n = linux.fgetxattr(handle, name.ptr, out.ptr, out.len);
        return if (linux.errno(n) == .SUCCESS) out[0..n] else null;
    }
    const n = darwin.fgetxattr(handle, name.ptr, out.ptr, out.len, 0, 0);
    return if (n < 0) null else out[0..@intCast(n)]; // safe: not negative, and at most `out.len`
}
