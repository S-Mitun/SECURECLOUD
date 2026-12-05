"""
SecureCloud - Safe delivery of user-uploaded content

All user bytes leave the API through `build_file_response`, which:
- serves local files with Range support, or redirects to a presigned S3 URL
- neutralises active content types (HTML, SVG, XML, JS) with a sandboxing CSP so an
  uploaded file can never run script on the SecureCloud origin
- uses RFC 5987 filenames so odd characters cannot break the header
- returns 404 when bytes are missing instead of inventing content
"""

from typing import Any, Optional
from urllib.parse import quote

from fastapi import HTTPException
from fastapi.responses import FileResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from backend.app.services.storage_service import ensure_physical_file, generate_file_presigned_url, load_file_bytes

ACTIVE_CONTENT_MIME_PREFIXES = (
    "text/html", "application/xhtml", "image/svg", "text/xml", "application/xml",
    "application/javascript", "text/javascript", "application/x-javascript",
)
ACTIVE_CONTENT_EXTENSIONS = {".html", ".htm", ".xhtml", ".svg", ".xml", ".js", ".mjs"}

SANDBOX_CSP = "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; media-src 'self'"


def is_active_content(mime_type: Optional[str], extension: Optional[str]) -> bool:
    mime = (mime_type or "").lower()
    ext = (extension or "").lower()
    return mime.startswith(ACTIVE_CONTENT_MIME_PREFIXES) or ext in ACTIVE_CONTENT_EXTENSIONS


def content_disposition(kind: str, filename: str) -> str:
    safe_ascii = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "_" for c in (filename or "file"))
    return f"{kind}; filename=\"{safe_ascii}\"; filename*=UTF-8''{quote(filename or 'file')}"


def build_file_response(file_rec: Any, db: Optional[Session], inline: bool) -> Response:
    disposition = "inline" if inline else "attachment"
    media_type = file_rec.mime_type or "application/octet-stream"
    headers = {
        "Content-Disposition": content_disposition(disposition, file_rec.filename),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, max-age=300",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    if is_active_content(media_type, getattr(file_rec, "extension", "")):
        headers["Content-Security-Policy"] = SANDBOX_CSP
        is_svg = "svg" in media_type.lower() or (getattr(file_rec, "extension", "") or "").lower() == ".svg"
        if inline and not is_svg:
            # Render HTML/XML/JS source as text rather than executing markup.
            # (SVG keeps its type so <img> previews work; the sandbox CSP blocks
            # script if the SVG is opened as a document.)
            media_type = "text/plain; charset=utf-8"

    local_path = ensure_physical_file(file_rec, db)
    if local_path:
        return FileResponse(path=local_path, media_type=media_type, headers=headers)

    presigned = generate_file_presigned_url(file_rec.storage_path or "", expires_in=300)
    if presigned:
        return RedirectResponse(presigned, status_code=307)

    data = load_file_bytes(file_rec, db)  # database storage backend
    if data is not None:
        return Response(content=data, media_type=media_type, headers=headers)

    raise HTTPException(
        status_code=404,
        detail="Stored file content is unavailable. It may have been removed from storage or lost on an ephemeral disk.",
    )
