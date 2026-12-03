import io
import zipfile

from file_security import RESUME_KINDS, validate_file, validate_mime_type


def _office_zip(kind: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(f"{kind}/document.xml", "<doc/>")
    return buffer.getvalue()


def test_pdf_magic_accepted():
    assert validate_mime_type(b"%PDF-1.4 hello") is True


def test_binary_blob_rejected():
    assert validate_mime_type(b"\x00\x01\x02\x03\xff\xfe") is False


def test_undecodable_bytes_rejected_not_skipped():
    ok, reason = validate_file("notes.txt", b"\x00\x01\x02\x03\xff\xfe")
    assert ok is False
    assert reason == "File content does not match an allowed document type"


def test_executable_prefix_rejected():
    ok, reason = validate_file("report.pdf", b"MZ" + b"\x00" * 100)
    assert ok is False


def test_valid_pdf_uploads():
    ok, reason = validate_file("resume.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", RESUME_KINDS)
    assert ok is True, reason


def test_valid_docx_uploads():
    ok, reason = validate_file("resume.docx", _office_zip("word"), RESUME_KINDS)
    assert ok is True, reason


def test_valid_text_resume_uploads():
    ok, reason = validate_file("resume.txt", b"Jane Doe\nEngineer\n", RESUME_KINDS)
    assert ok is True, reason


def test_renamed_executable_rejected():
    ok, reason = validate_file("resume.docx", b"\x7fELF\x02\x01\x01\x00", RESUME_KINDS)
    assert ok is False
    assert "executable" in reason.lower()


def test_html_payload_named_pdf_rejected():
    html = b"<!DOCTYPE html><html><script>alert(1)</script></html>"
    ok, reason = validate_file("resume.pdf", html, RESUME_KINDS)
    assert ok is False


def test_html_payload_named_txt_rejected():
    ok, _ = validate_file("resume.txt", b"<html><body><script>alert(1)</script>", RESUME_KINDS)
    assert ok is False


def test_empty_file_rejected():
    ok, _ = validate_file("resume.pdf", b"", RESUME_KINDS)
    assert ok is False


def test_pdf_with_embedded_javascript_rejected():
    ok, reason = validate_file("resume.pdf", b"%PDF-1.7\n/JavaScript (app.alert(1))", RESUME_KINDS)
    assert ok is False
    assert "javascript" in reason.lower()


def test_zip_without_office_layout_rejected():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("payload.html", "<script>alert(1)</script>")
    ok, _ = validate_file("resume.docx", buffer.getvalue(), RESUME_KINDS)
    assert ok is False


def test_spreadsheet_rejected_as_resume():
    ok, reason = validate_file("resume.xlsx", _office_zip("xl"), RESUME_KINDS)
    # .xlsx is not an allowed resume extension.
    assert ok is False
    assert "extension" in reason.lower()


def test_text_content_named_pdf_rejected():
    ok, reason = validate_file("resume.pdf", b"plain text pretending to be a pdf", RESUME_KINDS)
    assert ok is False
    assert "extension" in reason.lower()
