"""Local QR code image decoder and URL validator for PHISHGUARD.

Decodes QR images in memory using `zxing-cpp` and `Pillow`. Never saves
uploaded files to disk, never trusts filenames/MIME types alone, and never
makes network requests to extracted URLs.
"""

from __future__ import annotations

from io import BytesIO
import os
import re
from typing import Any
from urllib.parse import urlparse

from PIL import Image, ImageOps, UnidentifiedImageError
import zxingcpp

import config

ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "WEBP"}
EXPLICIT_HTTP_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)


class QRScanError(Exception):
    """Raised when a QR upload or decode fails validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _has_allowed_extension(filename: str | None) -> bool:
    if not filename or not isinstance(filename, str):
        return False
    safe_name = os.path.basename(filename)
    _, ext = os.path.splitext(safe_name)
    ext_clean = ext.lstrip(".").lower()
    return ext_clean in config.ALLOWED_QR_EXTENSIONS


def validate_extracted_qr_url(payload: str) -> str:
    """Validate that QR content is a non-empty explicit HTTP or HTTPS URL."""
    cleaned = (payload or "").strip()
    if not cleaned:
        raise QRScanError("QR code is empty and does not contain a URL.", 400)

    if len(cleaned) > 2048:
        raise QRScanError("Extracted QR URL exceeds maximum length of 2048 characters.", 400)

    if not EXPLICIT_HTTP_SCHEME_RE.match(cleaned):
        raise QRScanError(
            "QR code content is not a valid HTTP or HTTPS URL. Plain text and other schemes are not supported.",
            400,
        )

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise QRScanError("Extracted QR content does not contain a valid HTTP/HTTPS host.", 400)

    return cleaned


def decode_qr_image_bytes(
    image_bytes: bytes,
    filename: str | None = None,
    max_bytes: int | None = None,
) -> dict[str, Any]:
    """Validate image bytes in memory and decode a QR code using zxing-cpp."""
    limit = config.MAX_QR_UPLOAD_BYTES if max_bytes is None else max_bytes

    if not isinstance(image_bytes, (bytes, bytearray)) or len(image_bytes) == 0:
        raise QRScanError("Uploaded image file is empty.", 400)

    if len(image_bytes) > limit:
        max_mb = limit / (1024 * 1024)
        raise QRScanError(f"Image exceeds the maximum allowed size of {max_mb:.0f} MB.", 400)

    if not _has_allowed_extension(filename):
        raise QRScanError(
            "Unsupported file extension. Allowed formats: PNG, JPG, JPEG, WEBP.",
            400,
        )

    raw_bytes = bytes(image_bytes)

    # Verify actual image content (not just extension/MIME)
    try:
        with Image.open(BytesIO(raw_bytes)) as probe:
            detected_format = (probe.format or "").upper()
            probe.verify()
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise QRScanError("Uploaded file is not a valid or readable image.") from exc

    if detected_format not in ALLOWED_IMAGE_FORMATS:
        raise QRScanError(
            "Unsupported image format. Allowed formats: PNG, JPG, JPEG, WEBP.",
            400,
        )

    # Re-open for decoding after verify()
    try:
        with Image.open(BytesIO(raw_bytes)) as img:
            normalized = ImageOps.exif_transpose(img).convert("RGB")
            results = zxingcpp.read_barcodes(normalized)
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise QRScanError("Unable to process image for QR decoding.") from exc
    except Exception as exc:
        raise QRScanError("QR decoder could not read the uploaded image.") from exc

    if not results:
        raise QRScanError("No readable QR code was found in the uploaded image.", 400)

    qr_texts = [
        (getattr(item, "text", "") or "").strip()
        for item in results
        if (getattr(item, "text", "") or "").strip()
    ]
    if not qr_texts:
        raise QRScanError("QR code decoded to empty content.", 400)

    extracted_url = validate_extracted_qr_url(qr_texts[0])
    return {
        "extracted_url": extracted_url,
        "format": detected_format.lower(),
        "source_type": "qr",
    }