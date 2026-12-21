import io
import logging
import os
import uuid
import zipfile
from typing import Tuple, Optional

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {'.pdf', '.doc', '.docx', '.txt', '.rtf'}
ALLOWED_MIME_TYPES = {
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'text/plain',
    'application/rtf',
    'text/rtf',
}
# Content kinds the inspection step can recognise. API endpoints pass the
# subset they accept so a valid spreadsheet cannot be uploaded as a resume.
DOCUMENT_KINDS = {'pdf', 'doc', 'docx', 'xlsx', 'text', 'rtf'}
RESUME_KINDS = {'pdf', 'doc', 'docx', 'text'}
MAX_FILE_SIZE = 10 * 1024 * 1024
EXECUTABLE_MAGIC_PREFIXES = [
    b'MZ', b'\x7fELF', b'#!', b'\xca\xfe\xba\xbe', b'\xcf\xfa\xed\xfe',
]
# HTML named as .txt is still an HTML payload; reject it rather than trusting
# the extension.
HTML_PREFIXES = (b'<!doctype html', b'<html', b'<head', b'<body', b'<script')
# Scan the whole PDF for /JavaScript or /JS markers. The previous 64 KiB cap
# missed scripts stored deeper in the document; MAX_FILE_SIZE already caps the
# total bytes at 10 MiB, so the extra work is bounded.
UPLOAD_DIR = os.environ.get('FILE_UPLOAD_DIR', '/data/uploads')

KIND_TO_MIME = {
    'pdf': 'application/pdf',
    'doc': 'application/msword',
    'docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'text': 'text/plain',
    'rtf': 'application/rtf',
}
EXTENSION_TO_KIND = {
    '.pdf': 'pdf',
    '.doc': 'doc',
    '.docx': 'docx',
    '.txt': 'text',
    '.rtf': 'rtf',
}


def validate_file_extension(filename: str) -> bool:
    _, ext = os.path.splitext(filename)
    return ext.lower() in ALLOWED_EXTENSIONS


def _office_kind(file_bytes: bytes) -> Optional[str]:
    """Return docx/xlsx for a ZIP with the expected Office layout.

    A ZIP that does not contain [Content_Types].xml plus a word/ or xl/ part is
    not an Office document, and is treated as an unknown binary.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, ValueError, OSError):
        return None
    if "[Content_Types].xml" not in names:
        return None
    if any(name.startswith("word/") for name in names):
        return "docx"
    if any(name.startswith("xl/") for name in names):
        return "xlsx"
    return None


def detect_content_kind(file_bytes: bytes) -> Optional[str]:
    """Detect the actual document kind from the bytes, never the filename."""
    if not file_bytes:
        return None
    head = file_bytes[:8192]
    if head.startswith(b'%PDF-'):
        return 'pdf'
    if head.startswith(b'\xd0\xcf\x11\xe0'):
        return 'doc'
    if head.startswith(b'PK\x03\x04'):
        return _office_kind(file_bytes)
    if head.lstrip().startswith(b'{\\rtf'):
        return 'rtf'
    for prefix in EXECUTABLE_MAGIC_PREFIXES:
        if head.startswith(prefix):
            return None
    lower_head = head.lstrip().lower()
    if lower_head.startswith(HTML_PREFIXES) or b'<script' in lower_head:
        return None
    try:
        text = file_bytes.decode('utf-8', errors='strict')
    except (UnicodeError, ValueError):
        return None
    if text.strip() and (text.isprintable() or '\n' in text or '\r' in text):
        return 'text'
    return None


def validate_mime_type(file_bytes: bytes) -> bool:
    kind = detect_content_kind(file_bytes)
    return bool(kind) and KIND_TO_MIME.get(kind) in ALLOWED_MIME_TYPES


def validate_file_size(file_bytes: bytes) -> bool:
    return len(file_bytes) <= MAX_FILE_SIZE


def scan_for_executable_content(file_bytes: bytes) -> bool:
    head = file_bytes[:8192].lstrip()
    for prefix in EXECUTABLE_MAGIC_PREFIXES:
        if head.startswith(prefix):
            return False
    return True


def pdf_has_embedded_javascript(file_bytes: bytes) -> bool:
    return b'/JavaScript' in file_bytes or b'/JS' in file_bytes


def validate_file(
    filename: str,
    file_bytes: bytes,
    allowed_kinds: Optional[set] = None,
) -> Tuple[bool, Optional[str]]:
    if not validate_file_extension(filename):
        return False, f"File extension not allowed. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"
    if not validate_file_size(file_bytes):
        return False, f"File exceeds maximum size of {MAX_FILE_SIZE // (1024*1024)}MB"
    if not scan_for_executable_content(file_bytes):
        return False, "File contains executable content patterns"

    kind = detect_content_kind(file_bytes)
    if not kind:
        return False, "File content does not match an allowed document type"

    permitted = allowed_kinds or DOCUMENT_KINDS
    if kind not in permitted:
        return False, f"File type {kind} is not allowed for this upload"

    _, ext = os.path.splitext(filename)
    expected = EXTENSION_TO_KIND.get(ext.lower())
    if expected != kind:
        return False, f"File content is {kind} but the extension is {ext.lower()}"

    if kind == 'pdf' and pdf_has_embedded_javascript(file_bytes):
        return False, "PDF contains embedded JavaScript"

    return True, None


def get_secure_path(original_filename: str) -> str:
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    _, ext = os.path.splitext(original_filename)
    secure_name = f"{uuid.uuid4().hex}{ext.lower()}"
    return os.path.join(UPLOAD_DIR, secure_name)
