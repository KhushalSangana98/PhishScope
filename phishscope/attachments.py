"""Attachment analysis. Files are only hashed and inspected statically, never executed or opened."""
from __future__ import annotations

import io
import os
import zipfile

from .findings import Section
from .parser import ParsedEmail

DANGEROUS = {".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".ps1", ".hta", ".jar", ".lnk", ".iso", ".img", ".msi", ".dll"}
RISKY_WEB = {".html", ".htm", ".svg", ".shtml"}
MACRO_DOCS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlsb"}
OLE_DOCS = {".doc", ".xls", ".ppt"}
ARCHIVES = {".zip", ".rar", ".7z", ".gz", ".tar"}
MAGIC = {
    b"MZ": "Windows executable",
    b"%PDF": "PDF",
    b"PK\x03\x04": "ZIP/Office container",
    b"\xd0\xcf\x11\xe0": "OLE2 (legacy Office)",
    b"Rar!": "RAR archive",
    b"\x7fELF": "Linux executable",
    b"<html": "HTML",
    b"<!DOC": "HTML",
}


def sniff(data: bytes) -> str:
    head = data[:8]
    for sig, name in MAGIC.items():
        if head.startswith(sig):
            return name
    if data[:512].lstrip().lower().startswith((b"<html", b"<!doctype html", b"<svg", b"<script")):
        return "HTML"
    return "unknown"


def analyze_attachments(mail: ParsedEmail) -> Section:
    s = Section()
    s.data["attachments"] = []
    for att in mail.attachments:
        name = att.filename or ""
        low = name.lower()
        parts = low.split(".")
        ext = "." + parts[-1] if len(parts) > 1 else ""
        real = sniff(att.data)
        info = {
            "filename": name, "type": att.content_type, "size": att.size,
            "md5": att.md5, "sha256": att.sha256, "detected": real, "flags": [],
        }
        s.data["attachments"].append(info)

        if ext in DANGEROUS:
            info["flags"].append("dangerous extension")
            s.add("attachment", f"Executable or script attachment ({ext})", "This file type can run code on the recipient's machine.", 30, "T1204.002", name)
        elif ext in MACRO_DOCS:
            info["flags"].append("macro-enabled")
            s.add("attachment", f"Macro-enabled Office file ({ext})", "Macro documents are a leading malware delivery method.", 22, "T1204.002", name)
        elif ext in RISKY_WEB:
            info["flags"].append("html attachment")
            s.add("attachment", "HTML attachment", "HTML attachments often contain fake login forms or redirect scripts.", 18, "T1566.001", name)
        elif ext in ARCHIVES:
            info["flags"].append("archive")
            s.add("attachment", "Archive attachment", "Archives are used to hide payloads from scanners.", 8, "T1027.002", name)
        elif ext in OLE_DOCS:
            s.add("attachment", "Legacy Office document", "Old Office formats can carry macros.", 6, "T1204.002", name)

        # Double extension, e.g. invoice.pdf.exe
        if len(parts) >= 3 and ("." + parts[-2]) in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"} and ext in DANGEROUS | RISKY_WEB:
            info["flags"].append("double extension")
            s.add("attachment", "Double file extension", "The file pretends to be a document but is actually executable.", 20, "T1036.007", name)

        # Extension vs real content
        if real == "Windows executable" and ext not in (".exe", ".dll", ".scr", ".com"):
            info["flags"].append("type mismatch")
            s.add("attachment", "File content does not match its extension", f"The name suggests {ext or 'no type'} but the content is a {real}.", 25, "T1036.008", name)
        if real == "HTML" and ext not in RISKY_WEB and ext:
            info["flags"].append("type mismatch")
            s.add("attachment", "HTML content hidden behind another extension", "", 15, "T1036.008", name)

        # Look inside ZIP containers without extracting anything to disk
        if real == "ZIP/Office container":
            try:
                with zipfile.ZipFile(io.BytesIO(att.data)) as z:
                    names = z.namelist()
                    info["archive_files"] = names[:30]
                    if any(n.lower().endswith("vbaproject.bin") for n in names):
                        info["flags"].append("vba macro")
                        s.add("attachment", "VBA macro project inside the file", "The document contains embedded macro code.", 25, "T1059.005", name)
                    inner_bad = [n for n in names if os.path.splitext(n.lower())[1] in DANGEROUS]
                    if inner_bad:
                        s.add("attachment", "Archive contains executable or script files", ", ".join(inner_bad[:3]), 25, "T1204.002", f"{name}: {inner_bad[0]}")
                    if z.infolist() and any(i.flag_bits & 0x1 for i in z.infolist()):
                        s.add("attachment", "Password-protected archive", "Encryption is used to bypass scanning; the password is usually in the email body.", 12, "T1027.013", name)
            except zipfile.BadZipFile:
                pass

        if att.size == 0:
            s.add("attachment", "Empty attachment", "Zero-byte attachments are unusual.", 3, evidence=name)
    return s
