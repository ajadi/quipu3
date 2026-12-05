#!/usr/bin/env python3
"""Generate a Windows amd64 icon resource object (.syso) for a Go command.

    python3 -I scripts/gen-windows-icon-syso.py assets/quipu3.ico OUT.syso

Go links a *_windows_amd64.syso file found in a command's package directory
into that command's Windows executable, with the internal and the external
(cgo) linker alike; other platforms ignore it. The object holds one COFF
section, .rsrc, with the icon images (RT_ICON 1..N) and one icon group
(RT_GROUP_ICON 1), language en-US, which Explorer shows for the executable.
The output is deterministic: no time stamp, entries in ID order, and every
image copied byte for byte from the .ico. Run it again with --check to
compare an existing .syso with what the .ico produces.
"""

import struct
import sys

RT_ICON, RT_GROUP_ICON = 3, 14
LANGUAGE = 0x0409
IMAGE_REL_AMD64_ADDR32NB = 3


def read_ico(raw):
    reserved, kind, count = struct.unpack_from("<HHH", raw, 0)
    if reserved != 0 or kind != 1 or not 1 <= count <= 64 or len(raw) < 6 + 16 * count:
        raise SystemExit("not an icon file")
    images = []
    for i in range(count):
        width, height, colors, zero, planes, bits, size, offset = struct.unpack_from("<BBBBHHII", raw, 6 + 16 * i)
        if zero != 0 or size == 0 or offset + size > len(raw):
            raise SystemExit("icon entry %d is malformed" % i)
        # A group entry names one plane, as resource compilers write it.
        images.append(((width, height, colors, 0, planes or 1, bits, size), raw[offset:offset + size]))
    return images


def align(n, to=8):
    return (n + to - 1) // to * to


def build(images):
    group = struct.pack("<HHH", 0, 1, len(images)) + b"".join(
        struct.pack("<BBBBHHIH", *entry, number) for number, (entry, _) in enumerate(images, 1))
    # (type, [(id, data)]) in ascending ID order, one language each.
    tree = [(RT_ICON, [(n, data) for n, (_, data) in enumerate(images, 1)]), (RT_GROUP_ICON, [(1, group)])]

    def directory(entries):
        return 16 + 8 * entries

    # Layout: root, type directories, name directories, data entries, data.
    offset = directory(len(tree))
    type_dirs = []
    for _, names in tree:
        type_dirs.append(offset)
        offset += directory(len(names))
    name_dirs = []
    for _, names in tree:
        name_dirs.append([])
        for _ in names:
            name_dirs[-1].append(offset)
            offset += directory(1)
    data_entries = []
    for _, names in tree:
        data_entries.append([])
        for _ in names:
            data_entries[-1].append(offset)
            offset += 16
    blobs = []
    for _, names in tree:
        blobs.append([])
        for _, data in names:
            offset = align(offset)
            blobs[-1].append(offset)
            offset += len(data)
    section = bytearray(align(offset))
    relocations = []

    def put_directory(at, entries):
        struct.pack_into("<IIHHHH", section, at, 0, 0, 0, 0, 0, len(entries))
        for i, (ident, target) in enumerate(entries):
            struct.pack_into("<II", section, at + 16 + 8 * i, ident, target)

    put_directory(0, [(kind, 0x80000000 | type_dirs[t]) for t, (kind, _) in enumerate(tree)])
    for t, (_, names) in enumerate(tree):
        put_directory(type_dirs[t], [(ident, 0x80000000 | name_dirs[t][n]) for n, (ident, _) in enumerate(names)])
        for n, (_, data) in enumerate(names):
            put_directory(name_dirs[t][n], [(LANGUAGE, data_entries[t][n])])
            at = data_entries[t][n]
            struct.pack_into("<IIII", section, at, blobs[t][n], len(data), 0, 0)
            relocations.append(at)  # OffsetToData becomes an RVA when linked
            section[blobs[t][n]:blobs[t][n] + len(data)] = data

    header, section_header = 20, 40
    raw_at = header + section_header
    relocations_at = raw_at + len(section)
    symbols_at = relocations_at + 10 * len(relocations)
    out = bytearray()
    out += struct.pack("<HHIIIHH", 0x8664, 1, 0, symbols_at, 1, 0, 0)
    out += struct.pack("<8sIIIIIIHHI", b".rsrc", 0, 0, len(section), raw_at, relocations_at, 0,
                       len(relocations), 0, 0x40000040)
    out += section
    for at in relocations:
        out += struct.pack("<IIH", at, 0, IMAGE_REL_AMD64_ADDR32NB)
    out += struct.pack("<8sIhHBB", b".rsrc", 0, 1, 0, 3, 0)  # static section symbol
    out += struct.pack("<I", 4)  # empty string table
    return bytes(out)


def main(argv):
    check = "--check" in argv
    args = [a for a in argv if a != "--check"]
    if len(args) != 2:
        raise SystemExit(__doc__)
    with open(args[0], "rb") as f:
        result = build(read_ico(f.read()))
    if check:
        with open(args[1], "rb") as f:
            if f.read() != result:
                raise SystemExit("%s differs from what %s produces" % (args[1], args[0]))
        return
    with open(args[1], "xb") as f:
        f.write(result)


if __name__ == "__main__":
    main(sys.argv[1:])
