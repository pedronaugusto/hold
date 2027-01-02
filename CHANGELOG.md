# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.3] - 2027-01-02

### Changed

- A zstd entry's frame headers are read with its contents, as an xz entry's are. A malformed first frame is
  found as the contents are read, and so is a window past `Limits.window`, where opening the entry told them. An empty
  zstd stream is still refused as the entry is opened.
- Pins airlock 0.11.1; developed on preflight 0.28.1.

## [0.6.2] - 2027-01-01

### Fixed

- `tar.Writer` with `raw_names` writes a symbolic link that holds a NUL, as git does: whole in the entry's header up to
  100 bytes, and whole in a `linkpath` record past them. It was `error.Unrepresentable`, and still is without the
  option. Most readers end such a link at the NUL.

## [0.6.1] - 2027-01-01

### Added

- `lint_rules` for glint: `HD001`, a ban on by default, reports `std.tar.Iterator`, `std.tar.Writer`, `std.tar.extract`,
  `std.zip.Iterator` and `std.zip.extract` in a program that imports hold, and names `tar.Reader`, `tar.Writer`,
  `zip.Archive`, `extract` and `extractChosen` in their place.
- `tar.Writer.Options.raw_names`: a pax archive's names, links and owners stand in an entry's own header as their bytes
  are, as git writes them, and not in a record when they are not ASCII.
- `tar.Writer.Options.flush`: with `false`, `finish` leaves the output's flush to the caller, whose compressor writes
  other bytes after one.

### Changed

- Developed on preflight 0.28.1.

### Fixed

- The local header of a stored zip entry that is streamed with its `size` given holds both its sizes, in the ZIP64 field
  where it has one, and the compressed size counts the bytes AES adds to a sealed entry. The compressed size was 0
  there; the central directory's was right.

## [0.6.0] - 2027-01-01

### Breaking

- `sevenz.Writer.Method` has `bzip2`: a `switch` over it needs its arm.

### Added

- `zip.Archive.raw` reads an entry's bytes as the archive holds them, and `zip.Writer.copy` puts an entry of one archive
  into another without decoding it, under its own name or a new one.
- bzip2 is written: `zip.Writer`, `zip.Parallel` and `pack` take `.method = .bzip2` for a zip's entries, and
  `sevenz.Writer` for a 7z's folders, its level from 1 to 9.
- `tar.Reader.Options.concatenated` and `Any.Options.concatenated`: tar archives written one after another are read as
  one, each with its own global pax records.
- `sevenz.Archive` opens a self-extracting archive: one behind a program of Windows, ELF or Mach-O, looked for in as many
  bytes as `sevenz.Archive.Options.program` says (8 MiB). `sevenz.Archive.base` is the program's length.

### Changed

- Developed on preflight 0.28.0.

## [0.5.0] - 2026-12-29

### Breaking

- `zip.Archive.ContentsError`, which `zip.Archive.contents` returns, has `AuthenticationFailed`: a `switch` over it
  needs its arm.
- `zip.Stream.Contents`, the type of a stream's private `contents_`, holds one more private field,
  `zip.Stream.Contents.input_failed`, and so do `tar.Reader.Contents` and `cpio.Reader.Contents`:
  `tar.Reader.Contents.input_failed` and `cpio.Reader.Contents.input_failed`. The type of the private fields
  `ar.Reader.body`, `zip.Archive.Contents.stored`, `zip.Stream.Contents.bounded` and
  `sevenz.Archive.Cursor.Pack.bounded` has an `input_failed` too.
- `tar.Reader`, `ar.Reader`, `cpio.Reader` and `zip.Stream` hold one more private field each: `tar.Reader.failed`,
  `ar.Reader.failed`, `cpio.Reader.failed` and `zip.Stream.failed`.
- `zip.Parallel.Slot`, the type of a parallel writer's private `filling`, has the fields `zip.Parallel.Slot.task` and
  `zip.Parallel.Slot.outcome` in place of `zip.Parallel.Slot.future`.

### Changed

- Pins aegis 0.7.0, airlock 0.11.0, warp 0.8.0 and xenoglyph 0.8.0.

### Fixed

- What is wrong with an entry so short that its decoder reads all of it as it starts is told by its name: an AES entry
  that was changed is `error.AuthenticationFailed` from `zip.Archive.contents` and `error.Corrupt` from an extraction, an
  archive that ends inside one is `error.Truncated` from `zip.Stream.next`, and a 7z coder over the corrupt output of
  another is `error.Corrupt` from `sevenz.Archive.contents`. `error.ReadFailed` is the input's failure alone.
- On 32-bit targets a zstd skippable frame of any length its header can name is passed over, or refused with
  `error.Invalid` where the stream ends before it.
- `zip.Stream`: contents whose input failed, in their data descriptor or before it, stay `error.ReadFailed` when they are
  read again, and so does `zip.Stream.next`.
- A cancel that comes while an extraction takes away a link it could not put in place ends the extraction, and the link
  is taken away first. A link that stays behind under a name of the extraction's own is told in the log.
- The contents of a zstd entry are given in order, every byte, where more is asked than their reader's buffer holds.
- `ar.Reader` and `cpio.Reader` hold an archive to `Limits.entries`, alone and through `Any`, `Walk` and `extract`: the
  entry past it is `error.LimitExceeded`. In a cpio every name of a file is one.
- `tar.Reader`, `ar.Reader` and `cpio.Reader`: contents whose input failed stay `error.ReadFailed` when they are read
  again, and so does `next`. A `next` that failed gives the same error at every later call, that of `zip.Stream` at a
  header too.

## [0.4.0] - 2026-12-29

### Breaking

- `Extract.FsError`, and so `Extract.Error`, which `extract` (`Extract.extract`) returns, has the errors of setting owners, permissions and attributes: those of
  `std.Io.Dir.setFileOwner` and `std.Io.File.setPermissions`, `AttributesUnsupported` and `AttributeTooLarge`; those of
  `std.Io.File.setLength` and seeking, for sparse files; and those of airlock's `renamePreserveUnsynced`, for links.
- `Extract.Source` has the members `any`, `ar` and `cpio`: a `switch` over it needs their arms.
- `tar.Writer`: its private fields `tar.Writer.interface`, `tar.Writer.left` and `tar.Writer.failure` are in one field,
  `body`.
- `zip.Writer.BeginError` has `EntropyUnavailable` and `Canceled`, from an encrypted entry's salt: `zip.Writer.begin`,
  `zip.Writer.beginRaw` and `zip.Writer.add` return them.
- `zip.Archive.Contents.decrypt`: its private keys (`cipher`, `mac`, `counter`, `keystream`, `used`) are in one field,
  `keys`.
- `zip.Archive.Contents` has a field `zipcrypto`, which `zip.Archive.contents` sets.

### Added

- `extractChosen` extracts the entries a caller chooses, under the names it gives. A name given is checked as the
  archive's own are, and hard links follow the files they name. `name.strip` drops leading components.
- `Extract.Options.existing` replaces, keeps or refuses names the destination already held.
- `Extract.Options.owners` gives files the archive's user and group, by number, before their permissions are set.
  `Extract.Options.attributes` sets a tar's extended attributes that are data (`user.` on Linux), and counts the others
  in `Extract.Summary.attributes_skipped`. Both are off by default. `Walk.xattrs` gives an entry's.
- `tar.Writer.Header.sparse` writes a file with holes as its runs of data, in GNU's pax format 1.0. Extraction leaves a
  sparse entry's holes as holes, where it wrote their zeros, and counts them against `Extract.Options.total` as before.
  `Pack.Options.sparse` packs files so, where the filesystem says where their holes are. `Walk.segments` gives an
  entry's runs. Every run but the last is whole blocks of 512 bytes, as GNU tar reads them; `begin` refuses others.
- `ar` reads and writes ar archives: static libraries and Debian packages, with GNU's long names or BSD's. The index of
  symbols is passed over.
- `cpio` reads and writes cpio archives: the new ASCII format, with or without checksums when read, and the portable one;
  the old binary one is read. A file's other names are hard links after it. `Any`, `Walk` and extraction take both
  formats, and `pack` writes a cpio.
- `Walk`: an opened archive's entries one at a time, whatever its format, each one's contents opened only when asked
  for.
- `Any` opens an archive by what it holds, from a file, memory or a pipe: `detect` tells the format from the first
  bytes, and a tar, ar or cpio inside gzip, bzip2, xz, zstd or lz4 is decoded on the way, to no more than
  `Options.decoded` bytes.
  `Walk` and `extract` take it as they take any other archive.
- `pack` writes a directory's tree into an archive: names sorted, links as links, special files refused or passed
  over, one time and plain modes where the same contents must make the same bytes. `packChosen` asks the caller for each
  file as `extractChosen` does.
- `zip.Writer.Header.encryption` encrypts an entry with WinZip AES (AE-2, 256-bit keys, or 128), written whole or
  streamed. It hides and authenticates contents alone, and the format's key derivation is weak: see
  `zip.Writer.Encryption`.
- `zip.Writer` writes the methods `.lzma` and `.xz`, an entry's dictionary no greater than its contents where their
  length is known.
- `sevenz.Writer` writes 7z archives into a file or memory: files in solid folders of up to `Options.solid` bytes, by
  LZMA2, LZMA, zstd (which 7-Zip ZS and libarchive read, and 7-Zip does not), DEFLATE or stored, and a compressed
  header. `pack` writes into one as into the others.
- `zip.Parallel` compresses a zip's entries side by side in the caller's `Io`, within `Options.memory`, and writes them
  in order: the archive is the same whatever runs them. `pack` writes through it as `.zip_parallel`.
- `zip.Append` adds entries to a zip on disk. The old archive is never written into: a new one, cloned from it where the
  filesystem can, takes its name when it is whole. An entry of an old one's name replaces it.
- Zip entries encrypted with ZipCrypto are read with a password. It is weak and authenticates nothing, and hold does not
  write it.

### Changed

- An entry whose name is refused is refused before its contents are opened: `error.UnsafeName` where the same entry
  also lacked its password or its method gave that error first.
- Pins airlock 0.10.0.

### Fixed

- A `std.Io.Reader`, a file's among them, streams into the writer `zip.Writer.begin` returns: that had no buffer, which
  std's readers stop the program for. Contents past the header's `size` may so be told by `zip.Writer.end`
  (`error.TooLong`) and not by the write.
- On FreeBSD and NetBSD a symbolic link where a directory or a file is wanted gives the errors it gives elsewhere:
  `error.ThroughLink` from extraction and `error.Special` from `pack`.

## [0.3.1] - 2026-12-27

### Changed

- Pins warp 0.7.0.

## [0.3.0] - 2026-12-25

### Breaking

- `zip.Writer.encoder`, private, is an optional: null outside an entry written through it.
- `tar.Reader.records` gives the global records each key once and in no order, where they came in order.
  `tar.Reader.global`, private, and `tar.Reader.Records.global` are a map by key and its iterator
  (`tar.Reader.Globals`), where they were the records encoded.
- `sevenz.Archive.open` takes an `Io` first (`open(io, gpa, source, options)`), kept until `deinit`: deriving a key
  is canceled through it.
- `sevenz.Archive.Cursor.key`, private, is gone: the archive keeps the key. A `sevenz.Archive` made field by field, and
  not by `open`, needs its `io`.
- A `zip.Stream` made field by field, and not by `init`, needs its private `ahead`, the reader over an input whose own
  buffer is too small.
- `tar.Writer.EndError`, and `tar.Writer.FinishError` with it, have `TooLong`: contents past the entry's size that
  were still in the writer's buffer, which `end` gave as `error.WriteFailed`. `tar.Writer.end`, `tar.Writer.add` and
  `tar.Writer.finish` return it.
- `zip.Writer.EndError` has no `OutOfMemory`: `begin`, `beginRaw` and `add` take the memory of an entry's central
  record before they write any of it. So `zip.Writer.end` and `zip.Writer.finish` return none; `zip.Writer.add` still
  does.

### Changed

- Pins aegis 0.6.0, warp 0.6.0, airlock 0.9.0 and xenoglyph 0.7.0.

### Fixed

- The last entry of a name is the one an extraction leaves: a symbolic or hard link that a later file or directory of
  its name replaces, as in an archive `tar -r` has added to, is not made over it. A hard link holds the file its
  target named at the link's entry, not one a later entry put there.
- A durable extraction (`level` past `.none`) under `mode = .exact_unsafe` takes a directory whose own permissions
  shut its owner out: each is opened before its permissions are set.
- On Windows, extraction refuses every device name, in an entry's name (`error.UnsafeName`) and in a symbolic
  link's target (`error.UnsafeLink`): one with spaces before its extension (`NUL .txt`), and `COM` or `LPT` with a
  zero or a superscript one, two or three, were taken as ordinary names.
- A zip NTFS time field (0x000a) shorter than its four reserved bytes holds no time: `zip.Archive.open` and
  `zip.Stream.next` read the entry with its DOS time.
- `zip.Archive.local` gives the local header's extra fields as the record's `extra`, as it says, where it gave the
  central record's.
- An AES-encrypted zip entry whose method is zstd reads to its end, and any AES entry stays at its end when it is
  read again there.
- An AES-encrypted zip entry is read through to its authentication code whatever its method, DEFLATE and LZMA,
  which end by themselves, included: contents changed after they were encrypted fail with
  `error.AuthenticationFailed`.
- `zip.Writer.deinit` releases the writer's encoder once, after an entry whose `end` or `add` failed too: contents
  short of the header's size, or an output that fails.
- `zip.Writer.end` is `error.TooShort` for a zstd entry short of the header's size too, where it was
  `error.WriteFailed`.
- `zip.Writer` short of memory writes nothing of the entry (`error.OutOfMemory`), so the archive goes on with the
  next one, where its directory could keep half a record.
- `zip.Writer` refuses an entry whose central extra block, the writer's own fields counted at their longest, is past
  65,535 bytes (`error.TooLarge`) before writing any of it, where it had written the entry.
- `zip.Writer.begin` with a method warp has no encoder for writes nothing (`error.UnsupportedMethod`), so the
  archive goes on with the next entry.
- `zip.Writer` refuses an entry whose `zip64` is `.never` where its offset in the archive needs ZIP64
  (`error.TooLarge`), before writing any of it.
- `zip.Stream` reads a data descriptor with ZIP64's eight-byte sizes after a local header without a ZIP64 field: an
  entry streamed past 4 GiB, as `zip.Writer` writes one by default.
- `zip.Stream.contents` ends in a writer of just the entry's size, such as a fixed buffer, where it failed with
  `error.WriteFailed` after the last byte.
- `zip.Stream` reads an archive from an input whose buffer is short or empty, where an entry with a data descriptor
  met an assertion in its decoder; `tar.Reader` does so for a sparse file whose map is in its data.
- `zip.Stream` passes over an entry's compressed bytes whole, those after its stream's end included, so the next
  header is read where it starts.
- `tar.Reader` interprets pax sparse records only for an entry that has contents: on a directory, a link or a
  device they are passed over.
- `tar.Writer` refuses a file whose name ends in `/` with `error.Unrepresentable`: readers take it for a directory and
  its contents for the next entry's header. A directory is written as `.directory`.
- `tar.Reader` reads a file whose name ends in `/` as a directory in every dialect, as libarchive does and as it did
  in v7: it has no contents, whatever its size field says, and the next header follows its own.
- `tar.Reader` refuses a pax `size`, `GNU.sparse.size` or `GNU.sparse.realsize` past what an i64 holds
  (`error.Invalid`), as it does a header's own size field.
- `tar.Reader` reads a global pax header in one pass, keeping each key once with its last value: neither the
  header's records nor the entries after it cost more as the header grows. `records` gives the global records in no
  order.
- `tar.Reader` takes an entry's sparse map (`GNU.sparse.*`) from its own pax header only, not from a global one, and
  refuses a pax number or time of more than 64 characters (`error.Invalid`): either in a global header was read again
  for every entry after it.
- `tar.Writer` gives a hard link that carries contents a pax `size` record, which says to a reader that they
  follow; outside pax such a link is `error.Unrepresentable`.
- `tar.Writer` writes a pax name, link or owner that is not UTF-8 under `hdrcharset=BINARY`, so a reader takes it
  for the bytes it is and not for damaged UTF-8.
- `tar.Writer` writes nothing of an entry it refuses as `error.Unrepresentable`, a GNU long name or link included.
- A failed extraction's `Diagnostic` names its entry counted from zero, that of a link or a directory finished
  after the last entry too, and says why contents failed (`crc_mismatch`, `size_mismatch`, `authentication`,
  `codec`, `truncated`) and that a parent is a link or no directory (`through_link`).
- Extraction reads no more of a zip or 7z symbolic link's target than the longest path it takes (`name.max_len`):
  a longer one is `error.UnsafeLink`, and under `links = .refuse` a target is not read at all.
- A hard link between two deeply nested directories links the file it names.
- Extraction leaves a file where it is under a hard link to its own name.
- Extraction refuses a symbolic link's target as its entry is read, before the entries after it, and under
  `.any_unsafe` too one longer than the longest path (`name.max_len`).
- On Windows an entry's time outside what a FILETIME holds is set as the nearest one it does.
- A directory an archive names more than once is given its last entry's permissions and time.
- A tar entry or a 7z substream of any declared length is passed over from any place in the reader's buffer, on
  32-bit targets too.
- A 7z folder of more than 64 in-streams or out-streams, all its coders' together as 7-Zip counts them, is
  `error.Invalid`: 64 to a coder were taken, and `sevenz.Archive.open` compared them all with each other.
- `sevenz.Archive.err` says how an entry before the one asked for failed, where `contents` is `error.Corrupt`; an
  input that failed there is `error.ReadFailed`.
- `sevenz.Archive.contents` reads an entry whole after another of its folder whose input failed while it was read:
  the folder is decoded again from its start.
- An encrypted 7z's key is derived once for all the folders of one salt and rounds, as 7-Zip writes them, and kept
  until `sevenz.Archive.deinit` erases it.
- Deriving an encrypted 7z's key, 2^24 rounds at most, ends at a cancel: `sevenz.Archive.open` and `contents` return
  `error.Canceled`, and so does `extract`.
- `Limits.directory` bounds the names and link targets an extraction keeps until it ends, all entries together
  (`error.LimitExceeded`, `directory_limit` on the `Diagnostic`). A name is kept once, however many entries it has.
- `Limits.entries` bounds a 7z header's folders and substreams as it does its entries, and its packed streams and
  coders at eight times as many (`error.LimitExceeded`). A CRC record or a file record given twice is
  `error.Invalid`.

## [0.2.3] - 2026-12-20

### Changed

- Pins warp 0.5.2 and airlock 0.8.2 and xenoglyph 0.6.3 and aegis 0.5.1.
- Development on preflight 0.23.1, the workflow generated for it; `site` in ci/preflight.json says what the package
  is in a release's `site.json`.
- Development on preflight 0.21.1, the workflow generated for it. ci/workflow.json gives the Linux release legs' measured seconds (`legs_seconds`, from the latest nightly) in place of `release_legs`, which preflight 0.21 refuses; each tier folds the legs into the fewest jobs they fit.

## [0.2.2] - 2026-12-20

### Security

- `extract` could leave a symbolic link in the destination that leads
  anywhere outside it, under the default `links = .contained`, in every
  release from 0.1.0 through 0.2.1. A tar archive (zip and 7z carry no
  hard links) with a file, a symbolic link of the same name made over it,
  and a hard link to that name was extracted with the hard link made to
  the symbolic link itself. The link's target was checked only where the
  archive put it, so a target such as `../../../etc` that stays inside at
  a deep name leads out from the hard link's shallower name, and with
  enough `..` reaches any path. hold wrote nothing outside the destination
  while extracting, and a later extraction does not write through the link;
  the danger is to whatever reads or writes the extracted tree afterwards,
  which follows the link out of it. Upgrade to 0.2.2. A hard link is now
  made only to the file this extraction wrote under its target's name,
  checked when the link is made by the file's identity (device and inode,
  or volume and file id), the name read without following a link: a
  symbolic link, a directory or any other file there is `error.UnsafeLink`.
  A symbolic link made over a written file also takes that name out of
  the files hard links may name. Found by the property "an extraction of
  hostile names and links writes nothing outside its directory and leaves
  no link leading out"; its tape is kept in the property's regressions,
  and each route has a named test.
- On Windows, a symbolic link's target is held to the rule entry names
  already were: a component Windows reads as something else (a trailing
  dot or space, which Win32 strips, so `.. ` or `...` could climb as `..`
  does; a device name; a stream after a colon) is `error.UnsafeLink`.
  Names and targets holding `\` were already refused on every system.

## [0.2.1] - 2026-12-18

### Changed

- Pins aegis 0.5.0, xenoglyph 0.6.2, warp 0.5.1 and airlock 0.8.1.
- Development on preflight 26bfa62 and shakedown 0.8.0, and the workflow generated for its ci, release and nightly tiers.
- Requires Zig 0.17.1 (`minimum_zig_version`), the family's Zig.

## [0.2.0] - 2026-11-22

### Breaking

- `Extract.FsError`, and so `Extract.Error` and `Extract.extract`, hold `airlock.HardLinkError` where they held `std.Io.Dir.HardLinkError`: hard links are made through airlock.
- `sevenz.Archive.ContentsError`, `sevenz.Archive.OpenError`, `sevenz.Archive.contents`, `sevenz.Archive.open` and `sevenz.Archive.err` carry `Canceled`, and a decoder's `LimitExceeded` and `OutOfMemory`, as the entries below and under Fixed say.
- `zip.Archive.Contents.Error`, `zip.Archive.Contents.err`, `zip.Stream.ContentsError` and `zip.Stream.err` hold `codec.Decoder.Failure` (`CorruptStream`, `LimitExceeded`, `OutOfMemory`) where they named `CorruptStream` alone, and the stream `LimitExceeded`.
- `tar.Reader.local`, `tar.Reader.long_name` and `tar.Reader.long_link`, private, are slices where they were lists.
- `sevenz.Archive.cursor`, `tar.Reader.reader`, `zip.Stream.contents_` and `zip.Writer.current`, private, are of the public types `sevenz.Archive.Cursor` (with its `Pack` and `Stage`), `tar.Reader.Contents`, `zip.Stream.Contents` and `zip.Writer.Current`, where those were private.
- `Entry.Encoding` has no `cp437` (`Entry.Encoding.cp437`): a zip name an MS-DOS host wrote in code
  page 437 comes decoded to UTF-8 (through xenoglyph), as libarchive gives
  it; `zip.Record.raw_name` keeps the bytes and `zip.Record.cp437` says the
  name was decoded. A name without the UTF-8 flag that is well-formed UTF-8
  is UTF-8, and another host's name that is not is `.unspecified` bytes.
- `zip.Record.made_by` is null for a record read forward, where a local
  header names no host.
- A cancel inside a 7z packed stream's reader, which is not the archive's
  reader, is `error.Canceled` where it was `ReadFailed` (or `Corrupt`):
  `sevenz.Archive.Error`, `ContentsError` and `OpenError` gain `Canceled`,
  `err()` returns it, and `extract` ends with it. `Source.View` is a
  tagged union with `err()`, the file reader's own error.

### Added

- Properties over crafted input: bytes made from zips and tars hold wrote, mutated (a byte changed, cut, extended; a zip's directory and end record fields and a tar header's size set to drawn values, its checksum written again), and read as a consumer reads them: a zip opened, listed and each entry's contents read; a tar's headers and contents read in turn. Each read succeeds within `Limits` or is refused with an error, an entry gives no more than its declared size, and no allocation passes what the limits allow. Among the zips, a central directory record whose name, extra and comment lengths pass 64 KiB together against a 46-byte directory, refused as `Invalid`. Each fails on a planted fault (the directory record's length check, the extension header's limit).
- Hard links on Windows: extraction makes them through airlock's `hardLink` (NTFS and ReFS keep them). A filesystem with none fails with `error.HardLinksUnsupported`.
- 7z coders LZMA (030101), LZMA2 (21), bzip2 (040202), Delta (03) and the
  branch converters for x86, PowerPC, IA-64, ARM, ARM Thumb, SPARC, ARM64
  and RISC-V, through warp's LZMA, bzip2 and xz filter readers: 7-Zip's
  and bsdtar's archives, whose headers are LZMA, now read as libarchive
  reads them. An LZMA window is no larger than the contents it decodes.
- zip methods 12 (bzip2) and 14 (LZMA, its properties leading the stream).
- 7z's BCJ2 (0303011b) through warp's `Bcj2`: a folder is read as the
  graph its binds make, each packed stream by a reader of its own
  (`Source.independentAt`), so BCJ2's four are read side by side. libarchive's
  BCJ2 corpus and 7-Zip 26.05's `-mf=BCJ2` read as libarchive reads them.
- Extraction's fast mode, `Extract.Options.place = .in_place`: at
  `level = .none` each file is created under its own name exclusively
  (airlock's `Temp.in_place`), with no temp and no rename, as libarchive
  writes; a file or link already at the name is removed first, never
  followed. Publish by rename stays the default. `hold-bench` gains the
  `extract/tar-in-place` rows.
- zip method 95 (xz) through warp's `.xz` reader, its window allocated as
  each block's header asks (no larger than a block's declared size), within
  `Limits.window`: bsdtar's and libarchive's xz zips read as libarchive
  reads them.

### Changed

- hold's own development holds it to the family's policy: `"policy": "family"` in ci/preflight.json, beside the hardened profile ci/workflow.json already declares; the hardened and hardened-tsan legs pass.
- The development build pins preflight ci-standard 9c18016 and shakedown b99b768, the family's target, where it pinned preflight 158c176 and shakedown c29751d; ci.yml regenerated (`bay dev generate`). Pins warp 0e8a04d, one commit past 4649084, the warp the development build's preflight selects (`bay tidy`).
- Pins airlock 3ef2f54, where a directory's sync on FreeBSD reopens the path-only handle and syncs that: extraction's directory syncs failed there with EBADF. Development on shakedown c29751d.
- Pins aegis f52eabe, still 0.2.4, and on it warp 4649084, airlock cd4c29a and xenoglyph ab4d381: the one aegis the family builds on. Development on preflight's ci-standard 158c176.
- A failed commit's diagnostic names the entry whose slot failed by the slot's position among the batch's entries, where it asked for the entry and ignored the refusal.
- Development on preflight's ci-standard f991816 and shakedown 327bc61.
- Properties for the README's promises over generated archives: a tar of any entries reads back as written (names past ustar's fields, modes, links, times with a fraction); a zip reads back the same through its central directory and forward by every method it writes, the forward reader refusing exactly the stored entries written streamed; an extraction of hostile names and links writes nothing outside its directory and leaves no link there leading out. Each fails on a planted fault.
- Pins aegis dc3ed602, still 0.2.4; development on preflight's ci-standard 412a7df and glint 0.8, and shakedown ed5a873. Traps are `aegis.assert.never`, with what they rely on; an extraction holds its root as an `Unowned` directory.
- Pins aegis c8982a8, still 0.2.4: six additive commits after 3c0b13e (the role declarations a linter reads, `lint_rules`), the aegis the development build's preflight selects. Nothing hold calls changed.
- The README states hold's stability policy (0.x, tracking Zig 0.17.x; a breaking change only in a minor release, with its CHANGELOG entry; a patch release never breaks), where it said work was in progress.
- The writers' contracts left on `std.debug.assert` (tar's octal field, blocking factor, open entry and finish; zip's finish) are `aegis.assert.invariant`: they hold in every build, where they were undefined behaviour in ReleaseFast.
- aegis 0.3, which has one way to lend: an extraction holds the caller's directory, and lends the ones it opens, as the `std.Io.Dir` itself, never closing the caller's. On airlock's reflink-lock line a pending's file is the `std.Io.File` and a batch's adds take the room `room` made, with no error. Pins aegis breaking-0.3 (7bdb587), and warp, airlock (reflink-lock), xenoglyph and shakedown on it.
- Pins aegis 0.2.3, the 0.2 line, airlock 0.6.0 and xenoglyph 0.5.1, and
  warp at its `xz-window` branch (the 0.5.0 car and the xz window) until the tag; developed with shakedown 0.6.0 and
  preflight 0.18.5.
- AES keys, key schedules, MAC states and keystreams are held in aegis
  `Secret`s and compared through `aegis.secret.equal`; 7z AES no longer
  wipes the staged plaintext, which is the caller's to read, as zip AES's
  never was.
- Times convert through aegis instants in one place (Unix seconds, pax
  seconds and nanoseconds, FILETIME); a pax time past an i64's seconds is
  `error.InvalidTime`.
- A tar entry's pax records, GNU long name and link are each read into an
  allocation of their own, released at the next entry.
- A zstd stream is decoded frame by frame, each over the window its own
  header names: 7-Zip's zstd folders start with an empty frame of a small
  window, and their data frame's larger one was refused.
- A malformed pax sparse map (GNU 0.0) and a zip whose extra fields break
  are refused where they are read, with the diagnostic's `sparse_map` or
  `extra_field`; the fields a local header holds are found in the one pass
  that checks them.
- Pins aegis 0.4.0, warp 0.5.0, airlock 0.7.0 and xenoglyph 0.6.1.

### Fixed

- On Windows: the fast in-place mode no longer writes through a link at a file's name (airlock's exclusive create), a parent that is a link is `ThroughLink` as on POSIX, junctions too, and directories' times are set through airlock, where std's call panics.
- A header met mid-stream that asks more history than `Limits.window` (a
  later zstd frame's, an xz block's) is `error.LimitExceeded`, and the
  memory for its window `error.OutOfMemory`, where both read as
  `CorruptStream`: `zip.Archive.Contents.Error`, `zip.Stream.ContentsError`
  and `sevenz.Archive.Error` name them, and extraction reports them so.
- `tar.Writer` writes a pax time of the most negative nanoseconds an
  `Io.Timestamp` holds, where taking its magnitude stopped a safe build.
- A crafted zstd entry (zip method 93) no longer makes warp's decoder read
  past the end of its output buffer: hold builds on warp main 79a4611
  (GHSA-9r52-p7vw-225m; it crashed where the buffer ended at an unmapped
  page, and nothing read reached the entry's bytes).

## [0.1.1] - 2026-10-25

### Added

- Deflate64: zip entries of method 9 and 7z folders with coder 040109 read
  through warp's streaming Deflate64 decoder (64 KiB window, within
  `Limits.window`). 7-Zip's Deflate64 zip reads as libarchive reads it;
  its Deflate64 7z, which libarchive 3.8.9 cannot read, is read in full.

### Changed

- Pins warp 0.4.4, for its Deflate64 decoder.
- Development: the rival programs and the scripts that drove the rivals'
  tools (`bench/rivals.sh` and `bench/rivals/`, `testdata/make.sh`,
  `testdata/interop.sh`, `testdata/git/make.sh`, `testdata/tools/manifest.c`)
  moved to the private trials repository (`hold/`), the drivers rewritten in
  Zig; the archives they wrote stay committed here. `testdata/index.sh` is
  `testdata/tools/index.zig` (`bay testdata-index`).

## [0.1.0] - 2026-10-25

### Added

- tar: `tar.Reader` reads v7, ustar, pax, GNU and sparse archives forward
  from any `std.Io.Reader`; `tar.Writer` writes ustar, pax and GNU.
- zip: `zip.Archive` reads through the central directory (ZIP64,
  prepended bytes, Info-ZIP's and NTFS's fields, overlapping entries
  refused), `zip.Stream` reads forward (data descriptors), `zip.Writer`
  writes (every field settable, store when larger, raw copy); WinZip AES
  read; stored, DEFLATE and zstd through warp.
- Interop: the tar archives of GNU tar, bsdtar, Python, Go, 7-Zip and
  libarchive's own test suite read to the entries and bytes libarchive
  reads; GNU tar, libarchive, Python, Go and 7-Zip read what hold writes.
  The zip archives of Info-ZIP, bsdtar, Python, Go, 7-Zip and libarchive's
  test suite read as libarchive reads them, each divergence named; UnZip,
  libarchive, Python, Go and 7-Zip read the zips hold writes.
- Extraction: `extract` writes any archive into a directory with the
  hostile-input rules on: names checked, no write through a link, links
  last and only inside, hard links only to files it wrote, specials
  refused or skipped, permissions as Python's `data` filter, a total
  bound. Files go through airlock, made durable 32 at a time in one
  batch at the level asked.
- 7z: `sevenz.Archive` reads encoded headers, solid folders of chained
  coders, empty streams and files, anti items, times and attributes and
  CRCs, and 7z AES with a password; copy, DEFLATE and zstd through warp.
  `extract` takes it. The archives 7-Zip writes with those coders read as
  libarchive reads them; the rest of libarchive's 7z corpus waits on
  warp's LZMA, each named in a `.hold` file.
- Benchmarks: `bench/main.zig` times tar, zip and 7z reading and writing
  over a source-shaped tree and two large files; `bench/rivals.sh` times
  libarchive and Go on the same rows over the same archives.

[Unreleased]: https://github.com/pedronaugusto/hold/compare/v0.6.3...HEAD
[0.6.3]: https://github.com/pedronaugusto/hold/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/pedronaugusto/hold/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/pedronaugusto/hold/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/pedronaugusto/hold/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/pedronaugusto/hold/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/pedronaugusto/hold/compare/v0.3.1...v0.4.0
[0.2.3]: https://github.com/pedronaugusto/hold/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/pedronaugusto/hold/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/pedronaugusto/hold/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/pedronaugusto/hold/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/pedronaugusto/hold/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/pedronaugusto/hold/releases/tag/v0.1.0
