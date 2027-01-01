# hold

hold reads and writes archives in Zig: tar (v7, ustar, pax and GNU, sparse
files included), zip, 7z, ar and cpio. It streams one entry at a time over
`std.Io.Reader` and `std.Io.Writer`, so neither a whole archive nor a whole
entry has to fit in memory. Compression comes from
[warp](https://github.com/pedronaugusto/warp), and extraction writes files
through [airlock](https://github.com/pedronaugusto/airlock), with the
hostile-input rules on by default.

## Install

Requires Zig 0.17.1. Fetch with
`zig fetch --save "git+https://github.com/pedronaugusto/hold#v0.6.2"`, then
obtain the `hold` module through `b.dependency` and add it to your executable's
imports.

## Stability

hold is 0.x and tracks Zig 0.17.x. A breaking change comes only in a minor release
(0.2 to 0.3), with a CHANGELOG entry saying what changed and what to write instead; a
patch release never breaks.

## Usage

<!-- BEGIN GENERATED zig build docs -- usage -->
```zig
const hold = @import("hold");

// Write a tar archive: pax where a name or number needs it.
var archive: std.Io.Writer.Allocating = .init(gpa);
defer archive.deinit();
var tw: hold.tar.Writer = .init(&archive.writer, &.{}, .{});
try tw.add(.{ .entry = .{ .name = "hello.txt", .mode = 0o644 } }, "hello, world\n");
try tw.finish();

// Read it back, an entry at a time.
var input: std.Io.Reader = .fixed(archive.written());
var tr: hold.tar.Reader = .init(gpa, &input, &.{}, .{});
defer tr.deinit();
while (try tr.next()) |entry| {
    var buffer: [64]u8 = undefined;
    var contents: std.Io.Writer = .fixed(&buffer);
    _ = try tr.contents().streamRemaining(&contents);
    std.debug.assert(std.mem.eql(u8, entry.name, "hello.txt"));
    std.debug.assert(std.mem.eql(u8, contents.buffered(), "hello, world\n"));
}
```
<!-- END GENERATED -->

`hold.Any` opens an archive by what it holds, compressed or not, and
`hold.extract` writes every entry into a directory. `hold.extractChosen` asks
which, and under what name; the names it is given pass the same checks as the
archive's:

<!-- BEGIN GENERATED zig build docs -- extract -->
```zig
const hold = @import("hold");

// A .tar.gz, a .zip or any other: what it is is read from its first bytes.
var archive: hold.Any = undefined;
try archive.open(io, gpa, .{ .file = file }, .{ .decoded = .literal("1GiB") });
defer archive.deinit();

// Everything under `docs/`, without the directory the archive wraps it all
// in, and nothing over a file that is there already.
const Docs = struct {
    pub fn choose(_: @This(), entry: hold.Entry, _: *[hold.name.max_len]u8) ?[]const u8 {
        const name = hold.name.strip(entry.name, 1) orelse return null;
        return if (std.mem.startsWith(u8, name, "docs/")) name else null;
    }
};
const summary = try hold.extractChosen(io, gpa, dir, .{ .any = &archive }, .{ .existing = .keep }, Docs{});
```
<!-- END GENERATED -->

`hold.pack` is the other way: a directory, opened to be iterated, into a tar, a
zip or a 7z. `hold.packChosen` asks for each file as `extractChosen` does.

<!-- BEGIN GENERATED zig build docs -- pack -->
```zig
const hold = @import("hold");

var zw: hold.zip.Writer = .init(gpa, output, .{});
defer zw.deinit();
_ = try hold.pack(io, gpa, dir, .{ .zip = &zw }, .{ .prefix = "project-1.2/" });
try zw.finish("");
```
<!-- END GENERATED -->

`hold.zip.Append` adds entries to a zip on disk. The new archive is written
beside the old one and takes its name when it is whole:

<!-- BEGIN GENERATED zig build docs -- append -->
```zig
const hold = @import("hold");

var append: hold.zip.Append = undefined;
try append.open(io, gpa, dir, "notes.zip", .{});
defer append.deinit();
try append.writer.add(.{ .entry = .{ .name = "today.txt" } }, "a line\n");
try append.finish(null);
```
<!-- END GENERATED -->

`hold.Walk` gives an opened archive's entries one at a time, whatever its
format, and opens an entry's contents only when asked.

## Design

[docs/design.md](docs/design.md) holds the architecture and the
hostile-input rules.

## Scope

- **tar**: reads v7, ustar, pax (local and global headers, extended
  attributes), GNU (long names and links, base-256 numbers, old sparse
  files) and sparse files in pax 0.0, 0.1 and 1.0. Writes ustar, pax and
  GNU. Every header field can be set, so another writer's bytes can be
  reproduced exactly. Sparse files are written in pax 1.0, and extract
  with their holes. Archives written one after another are read as one with
  `concatenated`.
- **zip**: reads through the central directory or forward, ZIP64 and data
  descriptors both ways, Info-ZIP's Unicode path, Unix and timestamp fields
  and NTFS times; entries whose data overlap are refused. WinZip AES (128-
  and 256-bit) is read and written: it hides contents, not names, and the
  format's key derivation is weak, so the password has to be a long one.
  ZipCrypto is read, for old archives, and not written: it protects next to
  nothing and authenticates nothing. PKWARE's strong encryption and AES-192
  are refused by name.
  Methods: stored, DEFLATE, zstd, LZMA, xz and bzip2 both ways; Deflate64
  read. PPMd is refused by name. An entry's compressed bytes are read as
  they are, and `hold.zip.Writer.copy` puts one into another archive
  undecoded, whatever its method or encryption. `hold.zip.Parallel`
  compresses entries side by side within a bound on memory, and the archive
  is the same however many tasks do it. A name without the UTF-8 flag is
  UTF-8 when it is well formed, code page 437 decoded when an MS-DOS host
  wrote it, and its bytes otherwise.
- **7z**: read: encoded headers, solid folders of chained coders, empty
  streams and files, anti items, times and attributes, CRCs; 7z AES read
  with a password. Coders: copy, LZMA, LZMA2, DEFLATE, Deflate64, bzip2,
  zstd, Delta and the BCJ filters (x86, PowerPC, IA-64, ARM, ARM Thumb,
  SPARC, ARM64, RISC-V) and BCJ2, its four streams read side by side.
  PPMd is refused. The archive in a self-extracting program is found. Written:
  solid folders of LZMA2, LZMA, zstd, DEFLATE, bzip2 or stored files, the
  header compressed, into a file or memory, since a 7z's start is written
  last. 7-Zip itself does not read zstd there; 7-Zip ZS and libarchive do.
  Nothing is encrypted or filtered there.
- **ar**: reads static libraries and Debian packages, with GNU's and BSD's
  long names, and writes either. The index of symbols is passed over and not
  written (`ranlib` makes one), and a thin archive is refused.
- **cpio**: reads the new ASCII format with or without checksums, the portable
  one (odc) and the old binary one in either byte order; writes the new one
  and odc. The other names of a file are given after it, as hard links.
- **Opening by content**: `hold.Any` tells the format from the first bytes, and
  reads a tar, ar or cpio inside gzip, bzip2, xz, zstd or lz4. One wrapper is undone, not
  two, and a zip or 7z inside one is refused.
- **Extraction**: `hold.extract` writes any of them into a directory with
  the hostile-input rules on: names checked, no write through a link,
  links last and only inside, specials refused, permissions as Python's
  `data` filter, a total bound, files through airlock: published by
  rename, or in place at `level = .none` (the fast mode, where a crash may
  leave part of a file under its name). Entries can be chosen and renamed,
  and names already in the directory replaced, kept or refused. Owners (by
  number) and a tar's extended attributes are left alone unless asked for, and
  then no attribute that grants anything is set.
- **Packing**: `hold.pack` writes a directory into a tar, zip, 7z or cpio, its
  names sorted, links kept as links, special files refused. With one time for
  all and plain modes, the same contents make the same bytes. An ar has no
  directories, and is written a member at a time.

## Built with

[aegis](https://github.com/pedronaugusto/aegis) (units and bounds),
[warp](https://github.com/pedronaugusto/warp) (codecs),
[airlock](https://github.com/pedronaugusto/airlock) (durable files),
[xenoglyph](https://github.com/pedronaugusto/xenoglyph) (names as text).
Tested with [shakedown](https://github.com/pedronaugusto/shakedown) and gated
by [preflight](https://github.com/pedronaugusto/preflight).

## Testing

`bay test` runs the suite, the fuzz targets over their corpora and the
example. `bay parsers --fuzz` fuzzes every parser. The interop corpus under
`testdata/` holds archives that other tools wrote, and every one must read to
the entries and bytes libarchive reads, but where hold reads one otherwise on
purpose, which a file beside it records (testdata/README.md names the tools,
their versions and the reasons).

`bay bench` times reading and writing tar, zip and 7z through shakedown.

## Licence

MIT.
