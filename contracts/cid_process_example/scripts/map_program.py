"""Map the full file for SSRI lock verification, including non-loaded ELF bytes."""
import struct
import sys
from pathlib import Path

path = Path(sys.argv[1])
elf = bytearray(path.read_bytes())
# The CKB VM has 4 MiB. Keep clear of the normal load segments and the stack.
address = 0x200000
header = struct.Struct("<IIQQQQQQ")
if elf[:6] != b"\x7fELF\x02\x01" or not 4096 <= len(elf) <= 192 * 1024:
    raise ValueError("expected a little-endian ELF64 file up to 192 KiB")
offset, = struct.unpack_from("<Q", elf, 32)
size, count = struct.unpack_from("<HH", elf, 54)
if size != header.size or offset + count * size > 4096:
    raise ValueError("unexpected program header layout")
slot = None
header_mapped = False
for i in range(count):
    pos = offset + i * size
    kind, flags, source, start, _, file_size, length, _ = header.unpack_from(elf, pos)
    if kind == 1 and flags & 4 and source == 0 and 4096 <= file_size <= length:
        header_mapped = True
    if kind == 1 and start + length > address:
        raise ValueError("load segment overlaps program mirror")
    if kind == 0x6474E551:  # PT_GNU_STACK is unused by CKB-VM
        slot = pos
if not header_mapped:
    raise ValueError("expected a readable ELF header page at __ehdr_start")
if slot is None:
    raise ValueError("missing GNU_STACK header")
# PT_LOAD, PF_R. Reuse file bytes without appending a second binary.
header.pack_into(elf, slot, 1, 4, 0, address, address, len(elf), len(elf), 4096)
path.write_bytes(elf)
