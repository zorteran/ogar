#!/usr/bin/env python3
"""Write a small synthetic CTI report as a PDF (stdlib only) for the lab's extractor demo."""

from __future__ import annotations

import sys

LINES = [
    "LAB-CTI-2026-01: Lampart Group activity against defence logistics (synthetic lab report)",
    "",
    "Summary. The intrusion set tracked as APT28 (also known as Fancy Bear) ran a phishing campaign.",
    "",
    "Initial access. Victims received a Word document. When the user opened it, WINWORD.EXE spawned",
    "powershell.exe with a Base64 encoded command line that downloaded the next stage (T1059.001).",
    "",
    "Command and control. The implant checks in over HTTP every 60 seconds to",
    "hxxp://cdn-update[.]example[.]test/api/v1/checkin hosted on 203[.]0[.]113[.]7.",
    "A secondary channel tunnels data through DNS queries with long random labels under",
    "t[.]example-tunnel[.]test.",
    "",
    "Credential access. On servers the operators dumped the memory of lsass.exe with a renamed",
    "ProcDump binary to obtain credentials.",
    "",
    "Lateral movement. Stolen accounts were then used over SMB admin shares between workstations.",
    "",
    "Indicators: 203[.]0[.]113[.]7, cdn-update[.]example[.]test, example-tunnel[.]test,",
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
]


def escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def main() -> None:
    out = sys.argv[1] if len(sys.argv) > 1 else "lab/cti/lab-cti-2026-01.pdf"
    ops = ["BT", "/F1 10 Tf", "50 780 Td", "13 TL"]
    for line in LINES:
        ops.append(f"({escape(line)}) Tj T*")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    body = b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(body))
        body += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    xref = len(body)
    body += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offsets)
    body += b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref
    with open(out, "wb") as fh:
        fh.write(body)
    print(out)


if __name__ == "__main__":
    main()
