//! The names an extraction writes (docs/design.md): relative, `/`-separated
//! and normalized, every way out of the destination refused. Reading never
//! rewrites a name; this is the separate check extraction makes.
const std = @import("std");
const builtin = @import("builtin");
const airlock = @import("airlock");

pub const CheckError = error{
    /// An absolute path, a drive or UNC prefix, a `..` component, a NUL,
    /// a backslash, an empty name, a name past `max_len`, or on Windows a
    /// reserved name or a component ending in a dot or a space.
    UnsafeName,
};

/// The longest name checked: past it, no filesystem takes the path.
pub const max_len = 4096;

/// `raw` normalized into `buffer`: empty and `.` components dropped, no
/// trailing `/`. Null for a name that is the destination itself (`./`).
/// The rules are the same on every OS but Windows' own reserved names,
/// since an archive crosses systems: a backslash is a separator on
/// Windows, so `..\x` is a way out there and is refused everywhere (Go's
/// rule for zip).
pub fn check(raw: []const u8, buffer: *[max_len]u8) CheckError!?[]const u8 {
    if (raw.len == 0 or raw.len > max_len) return error.UnsafeName;
    if (raw[0] == '/') return error.UnsafeName;
    if (std.mem.findScalar(u8, raw, 0) != null or std.mem.findScalar(u8, raw, '\\') != null) return error.UnsafeName;
    // A drive letter, as Windows reads one anywhere a path starts.
    if (raw.len >= 2 and raw[1] == ':' and std.ascii.isAlphabetic(raw[0])) return error.UnsafeName;
    var len: usize = 0;
    var it = std.mem.splitScalar(u8, raw, '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) return error.UnsafeName;
        if (builtin.target.os.tag == .windows and windowsReserved(part)) return error.UnsafeName;
        if (len != 0) {
            buffer[len] = '/';
            len += 1;
        }
        @memcpy(buffer[len..][0..part.len], part);
        len += part.len;
    }
    if (len == 0) return null;
    return buffer[0..len];
}

/// `raw` without its first `n` components, as a choice of names to extract
/// under (`hold.extractChosen`): `project-1.2/src/main.c` less one is
/// `src/main.c`. Null where nothing is left, as for the leading directory
/// itself. Empty and `.` components are not counted, and no other is
/// judged: what is returned is checked where it is used.
pub fn strip(raw: []const u8, n: usize) ?[]const u8 {
    var rest = raw;
    var dropped: usize = 0;
    while (true) {
        rest = std.mem.trimStart(u8, rest, "/");
        const slash = std.mem.findScalar(u8, rest, '/') orelse rest.len;
        const part = rest[0..slash];
        if (part.len == 0) return null;
        const counts = !std.mem.eql(u8, part, ".");
        if (counts and dropped == n) return rest;
        rest = rest[slash..];
        if (counts) dropped += 1;
    }
}

/// Whether Windows would read `part`, one component, as something else: a
/// device name with any extension and spaces before it, a colon (a stream
/// name), or a trailing dot or space, which Windows strips. The rules are
/// airlock's.
fn windowsReserved(part: []const u8) bool {
    return airlock.windowsEscapes(part) != null;
}

pub const LinkError = error{
    /// An absolute target, a `..` after a named component, or more leading
    /// `..` than the link's directory is deep; on Windows a reserved
    /// component, as `check` refuses in a name.
    UnsafeLink,
};

/// Whether a symbolic link at `path` (checked) with `target` stays inside
/// the destination however it is followed: the target is relative, its
/// `..` components only lead it (one after a named component could climb
/// out of a directory that is itself a link), and they climb no higher
/// than the link's directory is deep. On Windows a named component is held
/// to the rule names are (`windowsReserved`): Win32 strips a component's
/// trailing dots and spaces, so `.. ` or `...` could climb as `..` does,
/// and a device name or a stream is not the file it names.
pub fn checkLink(path: []const u8, target: []const u8) LinkError!void {
    if (target.len == 0 or target[0] == '/') return error.UnsafeLink;
    if (std.mem.findScalar(u8, target, 0) != null or std.mem.findScalar(u8, target, '\\') != null) return error.UnsafeLink;
    if (target.len >= 2 and target[1] == ':' and std.ascii.isAlphabetic(target[0])) return error.UnsafeLink;
    const depth = std.mem.countScalar(u8, path, '/');
    var ups: usize = 0;
    var named = false;
    var it = std.mem.splitScalar(u8, target, '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (named) return error.UnsafeLink;
            ups += 1;
            if (ups > depth) return error.UnsafeLink;
        } else {
            if (builtin.target.os.tag == .windows and windowsReserved(part)) return error.UnsafeLink;
            named = true;
        }
    }
}

test check {
    var buf: [max_len]u8 = undefined;
    try std.testing.expectEqualStrings("a/b", (try check("./a//b/", &buf)).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try check("./", &buf));
    for ([_][]const u8{ "/etc/passwd", "../x", "a/../../x", "a/..", "C:x", "c:/x", "a\\..\\x", "a\x00b", "" }) |bad| {
        try std.testing.expectError(error.UnsafeName, check(bad, &buf));
    }
}

test strip {
    try std.testing.expectEqualStrings("src/main.c", strip("p-1.2/src/main.c", 1).?);
    try std.testing.expectEqualStrings("src/", strip("./p-1.2//src/", 1).?);
    try std.testing.expectEqualStrings("a/b", strip("a/b", 0).?);
    try std.testing.expectEqual(@as(?[]const u8, null), strip("p-1.2/", 1));
    try std.testing.expectEqual(@as(?[]const u8, null), strip("p-1.2/f", 2));
    // A way out is left for the check to refuse.
    try std.testing.expectEqualStrings("../x", strip("a/../x", 1).?);
}

test "a device name is reserved with spaces before its extension, and a port by a zero or a superscript digit" {
    for ([_][]const u8{ "con", "NUL.txt", "NUL .txt", "aux  .tar.gz", "CONIN$", "COM0", "com1", "LPT9.log", "COM\u{b9}", "lpt\u{b2}.txt", "COM\u{b3} .c", "ab:stream", "a.", "a " }) |part| {
        try std.testing.expect(windowsReserved(part));
        var buf: [max_len]u8 = undefined;
        if (builtin.target.os.tag == .windows) try std.testing.expectError(error.UnsafeName, check(part, &buf));
    }
    for ([_][]const u8{ "console", "com", "com10", "LPT\u{b4}", "a.nul", "x nul", ".a" }) |part| try std.testing.expect(!windowsReserved(part));
}

test checkLink {
    try checkLink("a/b/link", "../c");
    try checkLink("a/b/link", "../../c");
    try checkLink("link", "a/b");
    try std.testing.expectError(error.UnsafeLink, checkLink("link", "../x"));
    try std.testing.expectError(error.UnsafeLink, checkLink("a/link", "../../x"));
    try std.testing.expectError(error.UnsafeLink, checkLink("link", "/etc"));
    // Through another link: `sub/l` may itself point anywhere inside.
    try std.testing.expectError(error.UnsafeLink, checkLink("l2", "sub/l/.."));
    // Components Windows reads as something else: refused there as in a
    // name, ordinary names elsewhere.
    for ([_][]const u8{ ".. /x", "... /x", "con", "a/nul.txt", "a/NUL .txt", "COM0", "ab:stream" }) |target| {
        if (builtin.target.os.tag == .windows)
            try std.testing.expectError(error.UnsafeLink, checkLink("a/b/link", target))
        else
            try checkLink("a/b/link", target);
    }
}
