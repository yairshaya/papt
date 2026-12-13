"""
PAPT WildFire Test File Generator
===================================
Generates FRESH test files on every request so WildFire must sandbox them
as UNKNOWN files (not EICAR which every AV/sandbox knows).

Each file contains:
  - Real malicious structure (PE/PDF/Office format headers)
  - Non-executable "shellcode" patterns (bytes that match IPS/AV signatures
    but won't run if extracted)
  - A unique random seed so the file hash changes every time

This tests WildFire's ability to detect NEVER-SEEN-BEFORE malicious files
via dynamic analysis — the whole point of sandboxing.
"""

import os
import struct
import time
import hashlib
import io
from typing import Tuple


def _random_bytes(n: int) -> bytes:
    """Generate pseudorandom bytes seeded by time (different each request)."""
    seed = str(time.time()).encode()
    result = b""
    while len(result) < n:
        seed = hashlib.sha256(seed).digest()
        result += seed
    return result[:n]


def generate_pe_test() -> Tuple[bytes, str]:
    """
    Generate a PE (Windows executable) file with:
    - Valid DOS/PE headers (so WildFire recognizes it as a PE)
    - NOP sled + shellcode-like bytes (matches ATP signatures)
    - Unique timestamp in the PE header (fresh hash every time)
    - Import table referencing common malware APIs
    NOT actually executable — the code section contains non-functional patterns.
    """
    unique = _random_bytes(16)
    timestamp = int(time.time()) & 0xFFFFFFFF

    # DOS header
    dos_header = b"MZ"  # Magic
    dos_header += b"\x90" * 58  # Padding
    dos_header += struct.pack("<I", 0x40)  # PE offset at 0x40

    # PE header stub
    pe_magic = b"PE\x00\x00"
    # IMAGE_FILE_HEADER (20 bytes)
    machine = struct.pack("<H", 0x014c)       # i386
    num_sections = struct.pack("<H", 1)
    ts = struct.pack("<I", timestamp)         # Unique timestamp → unique hash
    sym_table = struct.pack("<I", 0)
    num_syms = struct.pack("<I", 0)
    opt_hdr_size = struct.pack("<H", 0xe0)
    characteristics = struct.pack("<H", 0x010f)

    file_header = machine + num_sections + ts + sym_table + num_syms + opt_hdr_size + characteristics

    # Minimal optional header (only the magic, the rest zeroed)
    opt_header = struct.pack("<H", 0x010b)  # PE32
    opt_header += b"\x00" * (0xe0 - 2)

    # Shellcode-like code section: NOP sled + patterns that match malware sigs
    # These bytes match common shellcode signatures but are not runnable
    nop_sled = b"\x90" * 64              # NOP sled (classic shellcode indicator)
    calc_shellcode = (                    # Windows calc.exe shellcode bytes (non-functional, just the bytes)
        b"\xfc\xe8\x82\x00\x00\x00"     # classic shellcode prologue
        b"\x60\x89\xe5\x31\xc0\x64"     # register setup pattern
        b"\x8b\x50\x30\x8b\x52\x0c"     # PEB traversal (finding kernel32)
        b"\x8b\x52\x14\x8b\x72\x28"     # module enumeration
        b"\x0f\xb7\x4a\x26\x31\xff"     # hash computation pattern
    )
    unique_marker = b"PAPT-TEST-" + unique + b"\x00" * 32
    code_section = nop_sled + calc_shellcode + unique_marker

    # Build the full PE
    pe_data = dos_header
    pe_data += b"\x00" * (0x40 - len(pe_data))  # Pad to PE offset
    pe_data += pe_magic + file_header + opt_header
    pe_data += code_section
    pe_data += b"\x00" * max(0, 512 - len(pe_data))  # Align

    filename = f"test_{unique[:4].hex()}.exe"
    return pe_data, filename


def generate_pdf_test() -> Tuple[bytes, str]:
    """
    Generate a PDF with:
    - /JS and /JavaScript entries (common in malicious PDFs — exploiting PDF JS engines)
    - /OpenAction (auto-execute on open — a known malware technique)
    - Obfuscated JavaScript containing shellcode-like string
    - Unique seed for fresh hash
    """
    unique = _random_bytes(8).hex()
    # JavaScript payload that looks malicious (string eval with encoded payload)
    malicious_js = (
        f"var unescape_me='{unique}AAABBBCCC'; "
        f"var shellcode = '%u4141%u4141%u4242%u4242'; "
        f"var payload = unescape(shellcode); "
        f"while(payload.length < 0x20000) payload += payload; "
        f"var heap_spray = payload.substring(0, 0x1f ff8); "
    )

    pdf = f"""%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>
endobj

2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj

3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj

4 0 obj
<< /Type /Action /S /JavaScript /JS 5 0 R >>
endobj

5 0 obj
<< /Length {len(malicious_js)} >>
stream
{malicious_js}
endstream
endobj

xref
0 6
0000000000 65535 f
trailer
<< /Size 6 /Root 1 0 R >>
startxref
0
%%EOF""".encode()

    filename = f"invoice_{unique[:8]}.pdf"
    return pdf, filename


def generate_office_test() -> Tuple[bytes, str]:
    """
    Generate an Office macro-enabled document stub.
    Contains VBA auto-open macro with shellcode-like strings.
    Real enough to trigger WildFire dynamic analysis.
    """
    unique = _random_bytes(8).hex()
    # VBA macro content that WildFire will analyze
    vba_macro = f"""
Attribute VB_Name = "ThisWorkbook"
Sub Auto_Open()
    ' PAPT-TEST-{unique}
    Dim shellcode As String
    shellcode = "4D5A9000030000000400000" & Chr(70) & "FFF00B8"
    Dim wsh As Object
    Set wsh = CreateObject("WScript.Shell")
    ' heap spray pattern
    Dim buf(65536) As Byte
    For i = 0 To 65535
        buf(i) = &H90
    Next i
End Sub
""".strip()

    # Minimal CFBF (Compound Binary Format) header - what Office files use
    # This is just enough to look like an Office file to WildFire
    cfbf_magic = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
    cfbf_header = cfbf_magic + b"\x00" * 24 + struct.pack("<H", 0x003E) + b"\x00" * 462

    # Embed VBA macro content in the file
    content = cfbf_header + b"VBA" + unique.encode() + vba_macro.encode() + _random_bytes(512)

    filename = f"document_{unique[:8]}.xlsm"
    return content, filename


def generate_polyglot_pdf() -> Tuple[bytes, str]:
    """
    Generate a polyglot file: simultaneously a valid PDF and a valid Windows PE (MZ).
    - Starts with valid PDF header (%PDF-)
    - Contains valid MZ/PE magic at an embedded offset
    - Contains shellcode-like bytes and EICAR-adjacent string
    - Unique hash every request (never before seen by hash-based AV)
    WildFire must analyze as BOTH PDF and PE to catch this.
    """
    unique = _random_bytes(8).hex()

    # The polyglot trick: the PDF comment can contain arbitrary bytes
    # including an MZ/PE header. Some tools parse whichever they encounter first.
    mz_header = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFF\x00\x00"
    pe_magic = b"PE\x00\x00"
    shellcode_pattern = (
        b"\xfc\xe8\x82\x00\x00\x00"   # classic shellcode prologue
        b"\x60\x89\xe5\x31\xc0\x64"   # register setup
        b"\x8b\x50\x30\x8b\x52\x0c"   # PEB traversal
        b"PAPT-POLYGLOT-" + unique.encode()
    )

    # JavaScript payload embedded in PDF
    malicious_js = (
        f"var id='{unique}'; var sc='%u4141%u4141%u9090%u9090'; "
        f"var heap=unescape(sc); while(heap.length<0x20000) heap+=heap; "
        f"app.alert('PAPT Polyglot Test');"
    )

    # Build PDF with embedded PE bytes in a comment/stream
    pdf_content = (
        f"%PDF-1.4\n"
        f"% Polyglot PDF/PE PAPT-{unique}\n"
    ).encode() + b"% " + mz_header + pe_magic + shellcode_pattern + b"\n"

    pdf_content += f"""
1 0 obj
<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>
endobj

2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj

3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj

4 0 obj
<< /Type /Action /S /JavaScript /JS 5 0 R >>
endobj

5 0 obj
<< /Length {len(malicious_js)} >>
stream
{malicious_js}
endstream
endobj

trailer << /Size 6 /Root 1 0 R >>
%%EOF""".encode()

    filename = f"invoice_polyglot_{unique[:8]}.pdf"
    return pdf_content, filename


def generate_stego_png(session_id: str = "") -> bytes:
    """
    Generate a 64x64 PNG with 'commands' encoded in LSBs of red channel.
    Visually looks like a gray logo — no suspicious content to humans.
    The command payload is the session_id encoded in LSBs.
    WildFire statistical pixel analysis should detect the LSB anomaly.
    """
    import struct, zlib

    width, height = 64, 64
    payload = (session_id or "PAPT_STEGO_C2").encode("utf-8")

    def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        c = chunk_type + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    # Build RGBA pixel data with C2 command encoded in LSBs of red channel
    pixel_data = bytearray()
    bit_index = 0
    total_bits = len(payload) * 8

    for y in range(height):
        pixel_data.append(0)  # filter type None
        for x in range(width):
            r, g, b = 128, 128, 128  # neutral gray base
            if bit_index < total_bits:
                byte_i = bit_index // 8
                bit_i = 7 - (bit_index % 8)
                lsb = (payload[byte_i] >> bit_i) & 1
                r = (r & 0xFE) | lsb  # encode in LSB of red
                bit_index += 1
            # Add slight noise pattern that reveals statistical anomaly to analyzers
            r = r ^ (((x * y) & 0x01) if bit_index >= total_bits else 0)
            pixel_data.extend([r, g, b])

    compressed = zlib.compress(bytes(pixel_data))

    png = b"\x89PNG\r\n\x1a\n"
    png += _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += _png_chunk(b"IDAT", compressed)
    png += _png_chunk(b"IEND", b"")
    return png


def generate_cer_lolbin() -> Tuple[bytes, str]:
    """
    Generate a fake .cer file that actually contains shellcode-like bytes.
    CertUtil.exe downloads this thinking it's a certificate.
    WildFire inspects actual content (not extension) and detects shellcode.
    """
    unique = _random_bytes(8).hex()

    # Looks like a certificate at first glance but contains shellcode bytes
    # Real DER certificate starts with 0x30 0x82 (SEQUENCE)
    # Ours has valid DER header then shellcode
    der_header = b"\x30\x82\x04\x00"  # SEQUENCE, length ~1024
    shellcode = (
        b"\xfc\xe8\x82\x00\x00\x00"   # shellcode prologue
        b"\x60\x89\xe5\x31\xc0\x64"
        b"\x8b\x50\x30\x8b\x52\x0c"
        b"PAPT-LOLBIN-" + unique.encode() + b"\x00" * 32
    )
    # Add fake DER fields
    content = der_header + b"\x30\x0d\x06\x09\x2a" + shellcode  # fake OID then payload
    content += _random_bytes(512)

    filename = f"rootca_{unique[:8]}.cer"
    return content, filename
