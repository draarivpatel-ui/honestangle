"""Pure-stdlib PNG reading and writing for RGB8 and RGBA8, non-interlaced.

HonestAngle deliberately keeps its core dependency free: provenance hashing
must be reproducible on a bare Python install. Interlaced PNGs and non-8-bit
depths are rejected loudly rather than misread. Total pixels are capped so a
small file cannot declare a multi-gigabyte raster.
"""
import itertools
import struct
import zlib


class PngError(ValueError):
    pass


_SIG = b"\x89PNG\r\n\x1a\n"
# Generous ceiling for real renders (about 32K by 32K): a 16 MiB file that
# declares a 65535x65535 RGBA image would otherwise expand to ~17 GB.
MAX_PIXELS = 100_000_000


def _read_chunks(data, check_crc=True):
    """Parse the chunk stream with strict framing and optional CRC validation.

    A reader that silently accepts a corrupt CRC can hash bytes that a strict
    decoder would reject, which would make two visually identical files produce
    different provenance results. Framing errors are therefore always fatal.
    """
    if data[:8] != _SIG:
        raise PngError("not a PNG file")
    pos = 8
    chunks = []
    seen_ihdr = False
    seen_iend = False
    while pos < len(data):
        if pos + 8 > len(data):
            raise PngError("truncated chunk header")
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        end = pos + 8 + length
        if end + 4 > len(data):
            raise PngError("truncated chunk")
        body = data[pos + 8:end]
        (stored_crc,) = struct.unpack(">I", data[end:end + 4])
        if check_crc and (zlib.crc32(ctype + body) & 0xFFFFFFFF) != stored_crc:
            raise PngError("CRC mismatch in %s chunk" % ctype.decode("latin-1"))
        if ctype == b"IHDR":
            if seen_ihdr:
                raise PngError("duplicate IHDR chunk")
            if chunks:
                raise PngError("IHDR is not the first chunk")
            seen_ihdr = True
        elif ctype == b"IDAT" and not seen_ihdr:
            raise PngError("IDAT before IHDR")
        chunks.append((ctype, body))
        pos = end + 4
        if ctype == b"IEND":
            if body:
                raise PngError("IEND chunk must be empty")
            seen_iend = True
            break
    if not seen_iend:
        raise PngError("missing IEND chunk")
    if pos != len(data):
        raise PngError("trailing bytes after IEND")
    return chunks


def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter(raw, width, height, channels):
    stride = width * channels
    out = bytearray(stride * height)
    prev = memoryview(out)[:0]
    pos = 0
    for y in range(height):
        ft = raw[pos]
        row = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        if ft == 0:
            pass
        elif ft == 1:  # Sub: per-channel running sum, vectorized in C
            for ch in range(channels):
                row[ch::channels] = bytes(
                    itertools.accumulate(row[ch::channels], lambda a, b: (a + b) & 0xFF))
        elif ft == 2:  # Up
            if y:
                pv = memoryview(out)[(y - 1) * stride:y * stride]
                row[:] = bytes((a + b) & 0xFF for a, b in zip(row, pv))
        elif ft == 3:  # Average
            pv = memoryview(out)[(y - 1) * stride:y * stride] if y else bytes(stride)
            for i in range(stride):
                left = row[i - channels] if i >= channels else 0
                row[i] = (row[i] + ((left + pv[i]) >> 1)) & 0xFF
        elif ft == 4:  # Paeth
            pv = memoryview(out)[(y - 1) * stride:y * stride] if y else bytes(stride)
            for i in range(stride):
                left = row[i - channels] if i >= channels else 0
                ul = pv[i - channels] if (y and i >= channels) else 0
                row[i] = (row[i] + _paeth(left, pv[i], ul)) & 0xFF
        else:
            raise PngError("unknown filter type %d" % ft)
        out[y * stride:(y + 1) * stride] = row
        prev = row
    return bytes(out)


def read_png(path):
    """Return (width, height, channels, pixels) for RGB8 (3) or RGBA8 (4)."""
    with open(path, "rb") as f:
        data = f.read()
    chunks = _read_chunks(data)
    ihdr = None
    idat = bytearray()
    idat_seen = False
    idat_closed = False
    for ctype, body in chunks:
        if ctype == b"IHDR":
            ihdr = body
        elif ctype == b"IDAT":
            if idat_closed:
                raise PngError("non-consecutive IDAT chunks")
            idat.extend(body)
            idat_seen = True
        elif idat_seen:
            idat_closed = True
    if ihdr is None or len(ihdr) != 13:
        raise PngError("bad IHDR")
    width, height, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr)
    if width == 0 or height == 0:
        raise PngError("zero image dimension")
    if width > 65535 or height > 65535:
        raise PngError("image dimension out of range")
    if width * height > MAX_PIXELS:
        raise PngError("image of %d x %d pixels exceeds the %d pixel limit"
                       % (width, height, MAX_PIXELS))
    if depth != 8:
        raise PngError("only 8-bit depth supported, got %d" % depth)
    if color not in (2, 6):
        raise PngError("only RGB8 (2) and RGBA8 (6) supported, got color type %d" % color)
    if comp != 0 or filt != 0:
        raise PngError("unsupported compression/filter method")
    if interlace != 0:
        raise PngError("interlaced PNGs are not supported")
    if not idat_seen:
        raise PngError("missing IDAT data")
    channels = 3 if color == 2 else 4
    need = height * (1 + width * channels)
    # Bounded decompression: inflate at most need+1 bytes so an oversized
    # payload aborts instead of expanding fully in memory first. Anything
    # left unread in the stream means the data was bigger than declared.
    decomp = zlib.decompressobj()
    try:
        raw = decomp.decompress(bytes(idat), need + 1)
    except zlib.error as exc:
        raise PngError("invalid compressed image data: %s" % exc)
    if decomp.unconsumed_tail:
        raise PngError("decompressed data exceeds the declared image size")
    if not decomp.eof:
        raise PngError("truncated compressed image data")
    if decomp.unused_data:
        raise PngError("trailing bytes after the compressed stream")
    if len(raw) != need:
        raise PngError("unexpected decompressed size")
    pixels = _unfilter(raw, width, height, channels)
    return width, height, channels, pixels


def png_metadata(path):
    """Return header facts without decoding pixels, for quick compatibility checks."""
    with open(path, "rb") as f:
        data = f.read()
    chunks = _read_chunks(data)
    ihdr = next((body for ctype, body in chunks if ctype == b"IHDR"), None)
    if ihdr is None or len(ihdr) != 13:
        raise PngError("bad IHDR")
    width, height, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr)
    return {
        "width": width, "height": height, "bit_depth": depth,
        "color_type": color, "channels": 3 if color == 2 else 4 if color == 6 else None,
        "compression": comp, "filter_method": filt, "interlace": interlace,
        "chunk_types": [ctype.decode("latin-1") for ctype, _ in chunks],
        "file_bytes": len(data),
    }


def _filter_none(rows):
    out = bytearray()
    for row in rows:
        out.append(0)
        out.extend(row)
    return bytes(out)


def write_png_file(path, width, height, channels, pixels):
    if (not isinstance(width, int) or isinstance(width, bool) or width <= 0
            or not isinstance(height, int) or isinstance(height, bool) or height <= 0):
        raise PngError("width and height must be positive integers")
    if width > 65535 or height > 65535:
        raise PngError("image dimension out of range")
    if channels not in (3, 4):
        raise PngError("write_png_file supports 3 or 4 channels")
    stride = width * channels
    if len(pixels) != stride * height:
        raise PngError("pixel buffer size mismatch")
    parts = [_SIG]

    def chunk(ctype, body):
        return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)

    parts.append(chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2 if channels == 3 else 6, 0, 0, 0)))
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw.extend(memoryview(pixels)[y * stride:(y + 1) * stride])
    parts.append(chunk(b"IDAT", zlib.compress(bytes(raw), 9)))
    parts.append(chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(b"".join(parts))
