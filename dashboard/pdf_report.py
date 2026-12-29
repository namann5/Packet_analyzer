"""Text-only A4 reports. All dynamic values are PDF string literals."""
import textwrap
import time
from itertools import zip_longest


def literal(value):
    data = str(value).encode("cp1252", errors="replace")
    return b"(" + data.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


def render_pdf(summary, alerts, applications, reasons, policy):
    pages = []

    def row(values, widths, heading=False):
        # Courier at 9pt uses 5.4pt per character. Reserve a gutter per column.
        columns = [textwrap.wrap(" ".join(str(v).split()), width=w-2) or [""]
                   for v, w in zip(values, widths, strict=True)]
        for line in zip_longest(*columns, fillvalue=""):
            if not pages or len(pages[-1]) == 52:
                pages.append([])
            pages[-1].append((line, widths, heading))

    def section(title):
        row([title], [94], True)

    section("Stage 01-04 Telemetry Summary")
    row([time.strftime("Generated: %Y-%m-%d %H:%M:%S"), "VPN Policy: " + policy.upper()], [45, 49])
    for item in summary:
        row(item, [30, 64])
    section("Recent Security Alerts")
    if alerts:
        widths = [14, 21, 15, 44]
        row(["Time", "Type", "Action", "Detail"], widths, True)
        for stamp, kind, action, detail in alerts:
            row([stamp, kind, action, detail[:120]], widths)
    else:
        row(["No security alerts recorded during this session."], [94])
    for title, label, counts, empty in (
        ("Application Breakdown", "Application", applications, "No application traffic recorded yet."),
        ("Blocked Traffic by Reason", "Reason", reasons, "No blocked traffic recorded."),
    ):
        section(title)
        if not counts:
            row([empty], [94])
            continue
        total = sum(counts.values()) or 1
        row([label, "Count", "Share"], [56, 22, 16], True)
        for name, count in sorted(counts.items(), key=lambda pair: -pair[1]):
            row([name, f"{count:,}", f"{100*count/total:.1f}%"], [56, 22, 16])
    return _document(pages)


def _document(pages):
    # Objects 1-3 are catalog, page tree and font. Each page owns one stream.
    kids = " ".join(f"{4+2*i} 0 R" for i in range(len(pages)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Count {len(pages)} /Kids [{kids}] >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
    ]
    for number, rows in enumerate(pages, 1):
        stream = bytearray(b"BT /F 14 Tf 42 799 Td (Packet Analyzer Pro - DPI Report) Tj ET\n")
        stream.extend(f"BT /F 9 Tf 465 799 Td (Page {number} of {len(pages)}) Tj ET\n".encode())
        for index, (cells, widths, heading) in enumerate(rows):
            y = 770 - index * 14
            if heading:
                stream.extend(f"0.1 0.2 0.35 rg 38 {y-3} 519 14 re f 1 g\n".encode())
            else:
                stream.extend(b"0 g\n")
            x = 42
            for cell, width in zip(cells, widths):
                stream.extend(f"BT /F 9 Tf {x} {y} Td ".encode() + literal(cell) + b" Tj ET\n")
                x = round(x + width * 5.4, 1)
        objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                       b"/Resources << /Font << /F 3 0 R >> >> "
                       + f"/Contents {len(objects)+2} 0 R >>".encode())
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    start = len(pdf)
    size = len(objects)+1
    pdf.extend(f"xref\n0 {size}\n0000000000 65535 f \n".encode())
    for offset in offsets:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(pdf)
