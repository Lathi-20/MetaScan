
"""
MetaScan - Digital Image Forensics & Privacy Analyzer
Backend Flask Application
"""

from datetime import datetime
from zoneinfo import ZoneInfo
import hashlib
import io
import os
import sqlite3
from pathlib import Path
import re
from xml.sax.saxutils import escape

import exifread
from flask import Flask, jsonify, request, send_file, send_from_directory
from PIL import Image, UnidentifiedImageError
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

# ---------------------------------------------------------------------------
# Application Configuration & Security Constants
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
HASH_HISTORY_DB = BASE_DIR / "metascan_history.db"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB upload limit

ALLOWED_IMAGE_FORMATS = {"JPEG", "PNG", "TIFF", "WEBP", "BMP", "GIF"}
ALLOWED_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".tif", ".tiff",
    ".webp", ".bmp", ".gif"
}

FORMAT_TO_EXTENSIONS = {
    "JPEG": {".jpg", ".jpeg"},
    "PNG": {".png"},
    "TIFF": {".tif", ".tiff"},
    "WEBP": {".webp"},
    "BMP": {".bmp"},
    "GIF": {".gif"},
}

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# India Standard Time
IST = ZoneInfo("Asia/Kolkata")

# Limit Pillow decompression pixels to mitigate decompression bomb DoS attacks
Image.MAX_IMAGE_PIXELS = 50_000_000

# Keywords used as indicators of post-processing / editing software
EDITING_SOFTWARE_KEYWORDS = (
    "photoshop",
    "lightroom",
    "gimp",
    "canva",
    "snapseed",
    "pixlr",
    "affinity",
    "illustrator",
    "paint.net",
    "corel",
    "darktable",
    "rawtherapee",
    "capture one",
    "luminar",
    "acorn",
    "pixelmator",
    "picsart",
    "facetune",
    "inkscape",
    "imagemagick",
    "pillow",
)

# Set static_folder=None so app.py and workspace files are never served automatically
app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES


@app.after_request
def add_security_headers(response):
    """Attach baseline HTTP security headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_error):
    return (
        jsonify({
            "status": "error",
            "error": "Uploaded file exceeds the 10 MB maximum allowed size.",
        }),
        413,
    )


@app.errorhandler(404)
def handle_not_found(_error):
    return jsonify({
        "status": "error",
        "error": "Requested resource was not found."
    }), 404


@app.errorhandler(405)
def handle_method_not_allowed(_error):
    return jsonify({
        "status": "error",
        "error": "HTTP method not allowed."
    }), 405


@app.errorhandler(Exception)
def handle_unexpected_error(_error):
    # Never expose internal stack traces or filesystem paths
    return (
        jsonify({
            "status": "error",
            "error": (
                "An unexpected processing error occurred. "
                "Please try again with a valid image."
            ),
        }),
        500,
    )


# ---------------------------------------------------------------------------
# Helper Functions: Validation, Hashing, EXIF & GPS Extraction
# ---------------------------------------------------------------------------

def format_file_size(num_bytes: int) -> str:
    """Return human-readable byte size."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def init_hash_history_db() -> None:
    """Create the persistent SQLite table used to store generated image hashes."""
    with sqlite3.connect(HASH_HISTORY_DB) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS hash_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                generated_at TEXT NOT NULL
            )
            """
        )
        connection.commit()


def save_hash_history(filename: str, sha256_hash: str, file_size_bytes: int) -> dict:
    """Save one generated SHA-256 hash and return its stored record."""

    # Updated to India Standard Time
    generated_at = datetime.now(IST).strftime(
        "%Y-%m-%d %I:%M:%S %p %Z"
    )

    with sqlite3.connect(HASH_HISTORY_DB) as connection:
        cursor = connection.execute(
            """
            INSERT INTO hash_history (filename, sha256, file_size_bytes, generated_at)
            VALUES (?, ?, ?, ?)
            """,
            (filename, sha256_hash, file_size_bytes, generated_at),
        )
        record_id = cursor.lastrowid
        connection.commit()

    return {
        "id": record_id,
        "filename": filename,
        "sha256": sha256_hash,
        "file_size_bytes": file_size_bytes,
        "file_size_formatted": format_file_size(file_size_bytes),
        "generated_at": generated_at,
    }


def get_hash_history_records() -> list[dict]:
    """Return saved hash records, newest first."""
    with sqlite3.connect(HASH_HISTORY_DB) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT id, filename, sha256, file_size_bytes, generated_at
            FROM hash_history
            ORDER BY id DESC
            """
        ).fetchall()

    return [
        {
            "id": row["id"],
            "filename": row["filename"],
            "sha256": row["sha256"],
            "file_size_bytes": row["file_size_bytes"],
            "file_size_formatted": format_file_size(row["file_size_bytes"]),
            "generated_at": row["generated_at"],
        }
        for row in rows
    ]


# Create the database/table when the Flask application starts.
init_hash_history_db()


def validate_and_read_image(file_storage):
    """
    Validate an uploaded file without trusting filename or MIME type alone.
    Verifies file size, image header integrity via Pillow, and allowed image format.
    Returns (raw_bytes, safe_filename, image_properties).
    """
    if file_storage is None or not file_storage.filename:
        raise ValueError("No image file was provided.")

    safe_name = secure_filename(file_storage.filename)
    if not safe_name:
        safe_name = "uploaded_image"

    raw_bytes = file_storage.read(MAX_UPLOAD_BYTES + 1)

    if not raw_bytes:
        raise ValueError("Uploaded file is empty.")

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError("Uploaded file exceeds the 10 MB maximum limit.")

    # Verify image structure from bytes using Pillow
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img_verify:
            img_verify.verify()

    except Image.DecompressionBombError as exc:
        raise ValueError(
            "Image resolution exceeds safe processing limits."
        ) from exc

    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise ValueError(
            "Invalid or corrupted image content. "
            "Please upload a valid image file."
        ) from exc

    # Re-open verified image to inspect dimensions, format, mode, and text chunks
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img_format = (img.format or "").upper()

            if img_format not in ALLOWED_IMAGE_FORMATS:
                raise ValueError(
                    f"Unsupported image format '{img_format or 'Unknown'}'. "
                    "Supported formats: JPG, JPEG, PNG, WEBP, TIFF, BMP, GIF."
                )

            width, height = img.size
            color_mode = img.mode or "Not Available"
            info_metadata = {}

            for key, val in (img.info or {}).items():
                if (
                    isinstance(val, (str, int, float))
                    and key.lower() not in {"icc_profile", "exif"}
                ):
                    text_val = str(val).strip()
                    if text_val:
                        info_metadata[str(key)] = text_val[:300]

    except ValueError:
        raise

    except Image.DecompressionBombError as exc:
        raise ValueError(
            "Image resolution exceeds safe processing limits."
        ) from exc

    except Exception as exc:
        raise ValueError("Unable to decode image properties.") from exc

    declared_ext = os.path.splitext(safe_name)[1].lower()
    expected_exts = FORMAT_TO_EXTENSIONS.get(img_format, set())
    format_mismatch = bool(declared_ext) and (declared_ext not in expected_exts)

    basic_info = {
        "filename": safe_name,
        "declared_extension": declared_ext or "None",
        "format": img_format,
        "format_mismatch": format_mismatch,
        "file_size_bytes": len(raw_bytes),
        "file_size_formatted": format_file_size(len(raw_bytes)),
        "width": width,
        "height": height,
        "dimensions": f"{width} × {height} px",
        "color_mode": color_mode,
        "container_info": info_metadata,
    }

    return raw_bytes, safe_name, basic_info


def compute_sha256(raw_bytes: bytes) -> str:
    """Calculate the 64-character lowercase SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def _ratio_to_float(ratio_obj):
    """Safely convert an ExifRead Ratio object or numeric value to float."""
    try:
        if hasattr(ratio_obj, "num") and hasattr(ratio_obj, "den"):
            if ratio_obj.den == 0:
                return None
            return float(ratio_obj.num) / float(ratio_obj.den)

        return float(ratio_obj)

    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _clean_tag_str(tag) -> str:
    """Convert an ExifRead tag into a clean printable string."""
    if tag is None:
        return "Not Available"

    val = str(tag.printable if hasattr(tag, "printable") else tag).strip()
    return val if val else "Not Available"


def _format_aperture(tag) -> str:
    """Format EXIF FNumber/ApertureValue nicely (e.g. f/1.8)."""
    if tag is None:
        return "Not Available"

    values = getattr(tag, "values", None)

    if isinstance(values, list) and values:
        f_val = _ratio_to_float(values[0])

        if f_val is not None and f_val > 0:
            return f"f/{f_val:.2f}".rstrip("0").rstrip(".")

    return _clean_tag_str(tag)


def _format_focal_length(tag) -> str:
    """Format EXIF FocalLength nicely (e.g. 26 mm)."""
    if tag is None:
        return "Not Available"

    values = getattr(tag, "values", None)

    if isinstance(values, list) and values:
        mm_val = _ratio_to_float(values[0])

        if mm_val is not None and mm_val > 0:
            return f"{mm_val:.2f}".rstrip("0").rstrip(".") + " mm"

    return _clean_tag_str(tag)


def _format_exposure_time(tag) -> str:
    """Format EXIF ExposureTime nicely."""
    if tag is None:
        return "Not Available"

    printable = _clean_tag_str(tag)

    if printable == "Not Available":
        return printable

    return (
        f"{printable} sec"
        if "sec" not in printable.lower()
        else printable
    )


def extract_exif_metadata(raw_bytes: bytes, container_info: dict) -> tuple[dict, dict]:
    """
    Extract EXIF metadata using ExifRead and return:
    (structured_exif_dict, raw_exif_tags_dict)
    """
    stream = io.BytesIO(raw_bytes)

    try:
        raw_tags = exifread.process_file(stream, details=True)
    except Exception:
        raw_tags = {}

    make = _clean_tag_str(raw_tags.get("Image Make"))
    model = _clean_tag_str(raw_tags.get("Image Model"))
    dt = _clean_tag_str(raw_tags.get("Image DateTime"))
    dt_orig = _clean_tag_str(raw_tags.get("EXIF DateTimeOriginal"))

    software = _clean_tag_str(raw_tags.get("Image Software"))

    if software == "Not Available" and container_info:
        for key in ("Software", "software", "Creator", "creator"):
            if key in container_info:
                software = container_info[key]
                break

    orientation = _clean_tag_str(raw_tags.get("Image Orientation"))
    exposure = _format_exposure_time(raw_tags.get("EXIF ExposureTime"))

    iso_tag = (
        raw_tags.get("EXIF ISOSpeedRatings")
        or raw_tags.get("EXIF PhotographicSensitivity")
    )

    iso = _clean_tag_str(iso_tag)

    aperture = _format_aperture(
        raw_tags.get("EXIF FNumber")
        or raw_tags.get("EXIF ApertureValue")
    )

    focal_length = _format_focal_length(
        raw_tags.get("EXIF FocalLength")
    )

    summary = {
        "camera_make": make,
        "camera_model": model,
        "datetime": dt,
        "datetime_original": dt_orig,
        "software": software,
        "orientation": orientation,
        "exposure_time": exposure,
        "iso": iso,
        "aperture": aperture,
        "focal_length": focal_length,
    }

    primary_keys = {
        "Image Make",
        "Image Model",
        "Image DateTime",
        "EXIF DateTimeOriginal",
        "Image Software",
        "Image Orientation",
        "EXIF ExposureTime",
        "EXIF ISOSpeedRatings",
        "EXIF PhotographicSensitivity",
        "EXIF FNumber",
        "EXIF ApertureValue",
        "EXIF FocalLength",
    }

    binary_skip_keys = {"JPEGThumbnail", "TIFFThumbnail"}
    other_tags = []

    for tag_name in sorted(raw_tags.keys()):
        if tag_name in primary_keys or tag_name in binary_skip_keys:
            continue

        tag_obj = raw_tags[tag_name]

        if tag_name == "EXIF MakerNote":
            val_len = len(getattr(tag_obj, "values", []) or [])
            other_tags.append({
                "tag": tag_name,
                "value": f"Binary MakerNote block ({val_len} bytes)",
            })
            continue

        val_str = _clean_tag_str(tag_obj)

        if val_str != "Not Available":
            if len(val_str) > 220:
                val_str = val_str[:217] + "..."

            other_tags.append({
                "tag": tag_name,
                "value": val_str,
            })

    # Include non-EXIF container text tags (e.g., PNG text chunks)
    if container_info:
        for info_k, info_v in sorted(container_info.items()):
            if info_k.lower() == "software" and software == info_v:
                continue

            other_tags.append({
                "tag": f"Container:{info_k}",
                "value": str(info_v),
            })

    has_exif = (
        len(raw_tags) > 0
        or any(v != "Not Available" for v in summary.values())
    )

    structured_exif = {
        "has_exif": has_exif,
        "tag_count": len(raw_tags),
        "summary": summary,
        "other_tags": other_tags,
    }

    return structured_exif, raw_tags


def _dms_to_decimal(dms_tag, ref_tag):
    """Convert EXIF DMS coordinates and hemisphere reference to signed decimal degrees."""
    if dms_tag is None:
        return None

    values = getattr(dms_tag, "values", None)

    if not isinstance(values, list) or len(values) < 3:
        return None

    deg = _ratio_to_float(values[0])
    minutes = _ratio_to_float(values[1])
    sec = _ratio_to_float(values[2])

    if deg is None or minutes is None or sec is None:
        return None

    decimal = deg + (minutes / 60.0) + (sec / 3600.0)
    ref = _clean_tag_str(ref_tag).upper()

    if ref in ("S", "W"):
        decimal = -abs(decimal)
    elif ref in ("N", "E"):
        decimal = abs(decimal)

    return decimal


def extract_gps_info(raw_tags: dict) -> dict:
    """Extract GPS coordinates and construct a Google Maps link if valid coordinates exist."""
    gps_tag_present = any(k.startswith("GPS ") for k in raw_tags.keys())

    lat = _dms_to_decimal(
        raw_tags.get("GPS GPSLatitude"),
        raw_tags.get("GPS GPSLatitudeRef"),
    )

    lon = _dms_to_decimal(
        raw_tags.get("GPS GPSLongitude"),
        raw_tags.get("GPS GPSLongitudeRef"),
    )

    if (
        lat is None
        or lon is None
        or not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0)
    ):
        return {
            "available": False,
            "partial": gps_tag_present,
            "latitude": None,
            "longitude": None,
            "latitude_formatted": "GPS Data Not Available",
            "longitude_formatted": "GPS Data Not Available",
            "altitude": "Not Available",
            "maps_url": None,
            "warning": None,
        }

    lat_dir = "N" if lat >= 0 else "S"
    lon_dir = "E" if lon >= 0 else "W"

    lat_rounded = round(lat, 6)
    lon_rounded = round(lon, 6)

    altitude_str = "Not Available"
    alt_tag = raw_tags.get("GPS GPSAltitude")

    if alt_tag is not None:
        alt_vals = getattr(alt_tag, "values", None)

        if isinstance(alt_vals, list) and alt_vals:
            alt_m = _ratio_to_float(alt_vals[0])

            if alt_m is not None:
                altitude_str = f"{alt_m:.1f} m"

    return {
        "available": True,
        "partial": False,
        "latitude": lat_rounded,
        "longitude": lon_rounded,
        "latitude_formatted": (
            f"{lat_rounded:.6f}° ({abs(lat_rounded):.6f}° {lat_dir})"
        ),
        "longitude_formatted": (
            f"{lon_rounded:.6f}° ({abs(lon_rounded):.6f}° {lon_dir})"
        ),
        "altitude": altitude_str,
        "maps_url": (
            f"https://www.google.com/maps?q={lat_rounded:.6f},{lon_rounded:.6f}"
        ),
        "warning": (
            "Privacy Warning: Exact geographic coordinates are embedded in this image. "
            "Sharing this file publicly can reveal the precise physical location where it was taken."
        ),
    }


# ---------------------------------------------------------------------------
# Privacy Risk Analyzer & Forensic Analysis Engine
# ---------------------------------------------------------------------------

def analyze_privacy_risk(exif_data: dict, gps_data: dict, raw_tags: dict) -> dict:
    """
    Deterministically evaluate privacy risk (0-100) based strictly on actual metadata found.
    """
    summary = exif_data["summary"]
    score = 0
    reasons = []
    recommendations = []

    # 1. GPS Coordinates (+45)
    if gps_data["available"]:
        score += 45

        reasons.append({
            "factor": "Embedded GPS Coordinates",
            "points": 45,
            "severity": "HIGH",
            "detail": (
                f"Exact latitude ({gps_data['latitude']}) and longitude "
                f"({gps_data['longitude']}) were extracted from EXIF GPS tags."
            ),
        })

        recommendations.append(
            "Strip GPS/EXIF metadata before sharing this image online, "
            "and disable location tagging in your camera settings."
        )

    elif gps_data["partial"]:
        score += 10

        reasons.append({
            "factor": "Partial GPS Metadata Tags",
            "points": 10,
            "severity": "LOW",
            "detail": (
                "Incomplete GPS-related tags are present even though "
                "full coordinates could not be resolved."
            ),
        })

        recommendations.append(
            "Strip residual GPS tags before public distribution."
        )

    # 2. Camera / Device Information (+15)
    has_camera = (
        summary["camera_make"] != "Not Available"
        or summary["camera_model"] != "Not Available"
    )

    if has_camera:
        score += 15

        device_label = " ".join(
            part
            for part in (summary["camera_make"], summary["camera_model"])
            if part != "Not Available"
        )

        reasons.append({
            "factor": "Camera / Device Identification",
            "points": 15,
            "severity": "MEDIUM",
            "detail": (
                f"Device fingerprint detected ({device_label}), "
                "which can help correlate photos to the same hardware."
            ),
        })

        recommendations.append(
            "Remove device make and model metadata if you want to "
            "prevent device-level correlation."
        )

    # 3. Date & Time Metadata (+15)
    has_datetime = (
        summary["datetime_original"] != "Not Available"
        or summary["datetime"] != "Not Available"
    )

    if has_datetime:
        score += 15

        ts_val = (
            summary["datetime_original"]
            if summary["datetime_original"] != "Not Available"
            else summary["datetime"]
        )

        reasons.append({
            "factor": "Capture / File Timestamps",
            "points": 15,
            "severity": "MEDIUM",
            "detail": (
                f"Timestamp metadata ({ts_val}) reveals when "
                "the photo was taken or saved."
            ),
        })

        recommendations.append(
            "Clear capture timestamps if you do not want to "
            "disclose your activity timeline."
        )

    # 4. Software Information (+10)
    if summary["software"] != "Not Available":
        score += 10

        reasons.append({
            "factor": "Software / OS Metadata",
            "points": 10,
            "severity": "LOW",
            "detail": (
                f"Software tag '{summary['software']}' exposes "
                "the operating system, firmware, or editor used."
            ),
        })

    # 5. Owner / Serial / Comment / Thumbnail Metadata (+10)
    identifying_keys = [
        "Image Artist",
        "Image Copyright",
        "EXIF BodySerialNumber",
        "EXIF LensSerialNumber",
        "EXIF CameraOwnerName",
        "EXIF UserComment",
        "Image ImageDescription",
    ]

    found_identifying = [
        k for k in identifying_keys
        if k in raw_tags and _clean_tag_str(raw_tags[k]) != "Not Available"
    ]

    has_thumbnail = (
        "JPEGThumbnail" in raw_tags
        or "TIFFThumbnail" in raw_tags
    )

    if found_identifying or has_thumbnail:
        score += 10
        details_parts = []

        if found_identifying:
            details_parts.append(
                f"identifying tags ({', '.join(found_identifying)})"
            )

        if has_thumbnail:
            details_parts.append("an embedded EXIF thumbnail")

        reasons.append({
            "factor": "Owner, Serial, or Embedded Thumbnail Metadata",
            "points": 10,
            "severity": "MEDIUM",
            "detail": (
                f"Contains {' and '.join(details_parts)}, "
                "which may leak personal or uncropped preview details."
            ),
        })

        recommendations.append(
            "Remove embedded thumbnails, artist/copyright fields, "
            "and serial numbers before publishing."
        )

    # 6. Extensive EXIF Footprint (+5)
    if exif_data["tag_count"] >= 10:
        score += 5

        reasons.append({
            "factor": "Extensive Metadata Footprint",
            "points": 5,
            "severity": "LOW",
            "detail": (
                f"{exif_data['tag_count']} EXIF tags are embedded "
                "in the file header."
            ),
        })

    score = min(score, 100)

    if score >= 60:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"

    if not reasons:
        reasons.append({
            "factor": "Minimal or Stripped Metadata",
            "points": 0,
            "severity": "LOW",
            "detail": (
                "No GPS, camera, timestamp, or software EXIF tags "
                "were detected in this file."
            ),
        })

        recommendations.append(
            "No privacy-sensitive EXIF fields were found. "
            "Continue verifying metadata before sharing sensitive files."
        )

    else:
        recommendations.append(
            "Use a trusted metadata-stripping workflow "
            "(or export a clean copy without EXIF) before sharing publicly."
        )

    return {
        "level": level,
        "score": score,
        "reasons": reasons,
        "recommendations": recommendations,
        "disclaimer": (
            "Metadata presence does not automatically make an image unsafe; "
            "actual privacy risk depends on who receives the image and "
            "the sensitivity of the context."
        ),
    }


def perform_forensic_analysis(
    basic_info: dict,
    exif_data: dict,
    gps_data: dict,
    sha256_hash: str
) -> dict:
    """
    Build structured forensic indicator statuses:
    'Available', 'Not Available', or 'Needs Review'.
    Never claims definitive proof of authenticity or tampering from EXIF alone.
    """
    summary = exif_data["summary"]
    indicators = []

    # 1. EXIF Data Availability
    if exif_data["has_exif"]:
        indicators.append({
            "name": "EXIF Data Availability",
            "status": "Available",
            "detail": (
                f"{exif_data['tag_count']} EXIF metadata tag(s) "
                "extracted from the file."
            ),
        })

    else:
        indicators.append({
            "name": "EXIF Data Availability",
            "status": "Not Available",
            "detail": (
                "No EXIF tags found. Metadata may have been stripped "
                "by messaging apps, social media platforms, or export tools."
            ),
        })

    # 2. GPS Data Availability
    if gps_data["available"]:
        indicators.append({
            "name": "GPS Data Availability",
            "status": "Available",
            "detail": (
                f"Coordinates present ({gps_data['latitude']}, "
                f"{gps_data['longitude']})."
            ),
        })

    elif gps_data["partial"]:
        indicators.append({
            "name": "GPS Data Availability",
            "status": "Needs Review",
            "detail": (
                "Partial GPS tags exist, but complete latitude/longitude "
                "coordinates could not be decoded."
            ),
        })

    else:
        indicators.append({
            "name": "GPS Data Availability",
            "status": "Not Available",
            "detail": "No GPS location tags detected in the image metadata.",
        })

    # 3. Camera Information Availability
    has_camera = (
        summary["camera_make"] != "Not Available"
        or summary["camera_model"] != "Not Available"
    )

    if has_camera:
        cam_str = " ".join(
            p
            for p in (summary["camera_make"], summary["camera_model"])
            if p != "Not Available"
        )

        indicators.append({
            "name": "Camera Information Availability",
            "status": "Available",
            "detail": f"Camera device metadata identified: {cam_str}.",
        })

    else:
        indicators.append({
            "name": "Camera Information Availability",
            "status": "Not Available",
            "detail": "No camera manufacturer or model tags found.",
        })

    # 4. Software Information Availability
    sw = summary["software"]
    dt = summary["datetime"]
    dt_orig = summary["datetime_original"]

    timestamp_diff = (
        dt != "Not Available"
        and dt_orig != "Not Available"
        and dt != dt_orig
    )

    if sw != "Not Available":
        sw_lower = sw.lower()

        is_editor = any(
            keyword in sw_lower
            for keyword in EDITING_SOFTWARE_KEYWORDS
        )

        if is_editor or timestamp_diff:
            extra = (
                " File modification timestamp differs from original capture timestamp."
                if timestamp_diff
                else ""
            )

            indicators.append({
                "name": "Software Information Availability",
                "status": "Needs Review",
                "detail": (
                    f"Software tag '{sw}' indicates editing, conversion, "
                    f"or re-encoding software.{extra} "
                    "This is an indicator only and does not prove manipulation."
                ),
            })

        else:
            indicators.append({
                "name": "Software Information Availability",
                "status": "Available",
                "detail": f"Software/firmware tag recorded as '{sw}'.",
            })

    elif timestamp_diff:
        indicators.append({
            "name": "Software Information Availability",
            "status": "Needs Review",
            "detail": (
                f"No software tag present, but Image DateTime ({dt}) differs "
                f"from DateTimeOriginal ({dt_orig}), which can indicate re-saving."
            ),
        })

    else:
        indicators.append({
            "name": "Software Information Availability",
            "status": "Not Available",
            "detail": "No software or processing application metadata found.",
        })

    # 5. SHA-256 Hash Status
    indicators.append({
        "name": "SHA-256 Hash Status",
        "status": "Available",
        "detail": (
            f"Cryptographic SHA-256 digest generated "
            f"({sha256_hash[:16]}...)."
        ),
    })

    # 6. File Format & Dimensions
    if basic_info["format_mismatch"]:
        indicators.append({
            "name": "File Format & Dimensions",
            "status": "Needs Review",
            "detail": (
                f"File extension '{basic_info['declared_extension']}' "
                f"does not match decoded image header format "
                f"'{basic_info['format']}' ({basic_info['dimensions']})."
            ),
        })

    else:
        indicators.append({
            "name": "File Format & Dimensions",
            "status": "Available",
            "detail": (
                f"Verified {basic_info['format']} image, "
                f"{basic_info['dimensions']}, "
                f"colour mode {basic_info['color_mode']}."
            ),
        })

    return {
        "indicators": indicators,
        "note": (
            "Forensic Notice: Missing, altered, or software-tagged metadata "
            "are indicators only. EXIF metadata can be easily stripped or edited "
            "and cannot conclusively prove authenticity or tampering on its own."
        ),
    }


# ---------------------------------------------------------------------------
# ReportLab PDF Generator
# ---------------------------------------------------------------------------

def _safe_p(text, style):
    """Create a ReportLab Paragraph with XML-escaped text to prevent markup errors."""
    clean = escape(
        str(text if text is not None else "Not Available")
    )
    return Paragraph(clean, style)


def build_forensic_pdf(payload: dict) -> io.BytesIO:
    """Build a structured, professional PDF forensic report in memory."""
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.65 * inch,
        title="MetaScan Forensic Analysis Report",
        author="MetaScan Digital Image Forensics & Privacy Analyzer",
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "MetaTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )

    subtitle_style = ParagraphStyle(
        "MetaSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#0369A1"),
        spaceAfter=10,
    )

    section_style = ParagraphStyle(
        "MetaSection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )

    body_style = ParagraphStyle(
        "MetaBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )

    mono_style = ParagraphStyle(
        "MetaMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#0F172A"),
    )

    small_muted_style = ParagraphStyle(
        "MetaMuted",
        parent=styles["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#475569"),
    )

    basic = payload.get("basic_info") or {}
    exif = payload.get("exif") or {}
    exif_summary = exif.get("summary") or {}
    gps = payload.get("gps") or {}
    risk = payload.get("privacy_risk") or {}
    forensic = payload.get("forensic_analysis") or {}
    hash_cmp = payload.get("hash_comparison")
    sha256_hash = str(payload.get("sha256") or "Not Available")

    # Updated to India Standard Time
    generated_at = datetime.now(IST).strftime(
        "%Y-%m-%d %I:%M:%S %p %Z"
    )

    story = []

    # Title Banner
    story.append(
        _safe_p(
            "MetaScan – Digital Image Forensics & Privacy Report",
            title_style,
        )
    )

    story.append(
        _safe_p(
            f"Generated: {generated_at}  |  "
            f"Target File: {basic.get('filename', 'Not Available')}",
            subtitle_style,
        )
    )

    story.append(
        HRFlowable(
            width="100%",
            thickness=1.5,
            color=colors.HexColor("#0284C7"),
            spaceAfter=10,
        )
    )

    def styled_kv_table(rows, col_widths=(2.1 * inch, 5.1 * inch)):
        table_data = [
            [_safe_p(k, body_style), _safe_p(v, body_style)]
            for k, v in rows
        ]

        tbl = Table(
            table_data,
            colWidths=list(col_widths),
            hAlign="LEFT",
        )

        tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ])
        )

        return tbl

    # 1. Basic Image Information
    story.append(
        _safe_p("1. Basic Image Information", section_style)
    )

    basic_rows = [
        ("Filename", basic.get("filename", "Not Available")),
        ("File Format", basic.get("format", "Not Available")),
        (
            "File Size",
            f"{basic.get('file_size_formatted', 'Not Available')} "
            f"({basic.get('file_size_bytes', 'N/A')} bytes)",
        ),
        ("Image Width", f"{basic.get('width', 'Not Available')} px"),
        ("Image Height", f"{basic.get('height', 'Not Available')} px"),
        ("Colour Mode", basic.get("color_mode", "Not Available")),
    ]

    story.append(styled_kv_table(basic_rows))

    # 2. SHA-256 File Integrity
    story.append(
        _safe_p("2. SHA-256 File Integrity", section_style)
    )

    hash_rows = [
        [
            _safe_p("SHA-256 Digest", body_style),
            _safe_p(sha256_hash, mono_style),
        ],
    ]

    if isinstance(hash_cmp, dict) and hash_cmp.get("result"):
        hash_rows.append([
            _safe_p("Comparison Result", body_style),
            _safe_p(hash_cmp.get("result"), body_style),
        ])

        hash_rows.append([
            _safe_p("Compared Against", body_style),
            _safe_p(
                hash_cmp.get("secondary_hash", "Not Available"),
                mono_style,
            ),
        ])

    hash_tbl = Table(
        hash_rows,
        colWidths=[2.1 * inch, 5.1 * inch],
        hAlign="LEFT",
    )

    hash_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ])
    )

    story.append(hash_tbl)
    story.append(Spacer(1, 4))

    story.append(
        _safe_p(
            "Note: SHA-256 detects byte-level differences between files. "
            "A matching hash confirms identical file content for the compared "
            "inputs, but a hash alone does not prove historical authenticity.",
            small_muted_style,
        )
    )

    # 3. GPS Location Information
    story.append(
        _safe_p("3. GPS Location Information", section_style)
    )

    if gps.get("available"):
        gps_rows = [
            ("GPS Status", "Available (Privacy Sensitive)"),
            (
                "Latitude",
                gps.get(
                    "latitude_formatted",
                    gps.get("latitude", "Not Available"),
                ),
            ),
            (
                "Longitude",
                gps.get(
                    "longitude_formatted",
                    gps.get("longitude", "Not Available"),
                ),
            ),
            ("Altitude", gps.get("altitude", "Not Available")),
            ("Google Maps Link", gps.get("maps_url", "Not Available")),
        ]

    else:
        gps_rows = [
            ("GPS Status", "GPS Data Not Available")
        ]

    story.append(styled_kv_table(gps_rows))

    # 4. Privacy Risk Assessment
    story.append(
        _safe_p("4. Privacy Risk Analysis", section_style)
    )

    risk_level = risk.get("level", "LOW")
    risk_score = risk.get("score", 0)

    story.append(
        styled_kv_table([
            (
                "Assigned Risk Level",
                f"{risk_level} (Score: {risk_score} / 100)",
            ),
            (
                "Assessment Scope",
                risk.get(
                    "disclaimer",
                    "Metadata presence does not automatically make an image unsafe.",
                ),
            ),
        ])
    )

    story.append(Spacer(1, 5))

    for reason in risk.get("reasons", []):
        factor = reason.get("factor", "Indicator")
        pts = reason.get("points", 0)
        detail = reason.get("detail", "")

        story.append(
            _safe_p(
                f"• {factor} (+{pts} pts): {detail}",
                body_style,
            )
        )

    # 5. Forensic Analysis Indicators
    story.append(
        _safe_p("5. Forensic Analysis Indicators", section_style)
    )

    forensic_rows = [[
        _safe_p("Indicator", body_style),
        _safe_p("Status", body_style),
        _safe_p("Details", body_style),
    ]]

    for item in forensic.get("indicators", []):
        forensic_rows.append([
            _safe_p(item.get("name", ""), body_style),
            _safe_p(item.get("status", ""), body_style),
            _safe_p(item.get("detail", ""), body_style),
        ])

    if len(forensic_rows) > 1:
        f_tbl = Table(
            forensic_rows,
            colWidths=[
                2.0 * inch,
                1.15 * inch,
                4.05 * inch,
            ],
            hAlign="LEFT",
        )

        f_tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ])
        )

        story.append(f_tbl)

    story.append(Spacer(1, 4))

    story.append(
        _safe_p(
            forensic.get(
                "note",
                "Missing or unusual metadata are indicators only and "
                "do not conclusively prove manipulation or authenticity.",
            ),
            small_muted_style,
        )
    )

    # 6. Extracted EXIF Metadata
    story.append(
        _safe_p("6. Extracted EXIF Metadata", section_style)
    )

    exif_rows = [
        ("Camera Manufacturer", exif_summary.get("camera_make", "Not Available")),
        ("Camera Model", exif_summary.get("camera_model", "Not Available")),
        ("Date and Time", exif_summary.get("datetime", "Not Available")),
        (
            "Original Date and Time",
            exif_summary.get("datetime_original", "Not Available"),
        ),
        ("Software Used", exif_summary.get("software", "Not Available")),
        ("Orientation", exif_summary.get("orientation", "Not Available")),
        ("Exposure Time", exif_summary.get("exposure_time", "Not Available")),
        ("ISO", exif_summary.get("iso", "Not Available")),
        ("Aperture", exif_summary.get("aperture", "Not Available")),
        ("Focal Length", exif_summary.get("focal_length", "Not Available")),
    ]

    story.append(styled_kv_table(exif_rows))

    other_tags = exif.get("other_tags") or []

    if other_tags:
        story.append(Spacer(1, 6))

        story.append(
            _safe_p(
                f"Additional Extracted Metadata Tags ({len(other_tags)} total):",
                body_style,
            )
        )

        story.append(Spacer(1, 4))

        extra_rows = [[
            _safe_p("Tag Name", body_style),
            _safe_p("Value", body_style),
        ]]

        for tag_entry in other_tags[:120]:
            extra_rows.append([
                _safe_p(tag_entry.get("tag", ""), body_style),
                _safe_p(tag_entry.get("value", ""), body_style),
            ])

        ex_tbl = Table(
            extra_rows,
            colWidths=[2.4 * inch, 4.8 * inch],
            hAlign="LEFT",
        )

        ex_tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ])
        )

        story.append(ex_tbl)

    # 7. Security & Privacy Recommendations
    story.append(
        _safe_p("7. Security & Privacy Recommendations", section_style)
    )

    for rec in risk.get("recommendations", []):
        story.append(
            _safe_p(f"• {rec}", body_style)
        )

    def draw_footer(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.setFillColor(colors.HexColor("#64748B"))

        canvas_obj.drawString(
            0.6 * inch,
            0.4 * inch,
            "MetaScan – Digital Image Forensics & Privacy Analyzer | "
            "Indicators only; verify critical evidence independently.",
        )

        canvas_obj.drawRightString(
            letter[0] - 0.6 * inch,
            0.4 * inch,
            f"Page {doc_obj.page}",
        )

        canvas_obj.restoreState()

    doc.build(
        story,
        onFirstPage=draw_footer,
        onLaterPages=draw_footer,
    )

    buffer.seek(0)
    return buffer


# ---------------------------------------------------------------------------
# Flask Routes
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    """Serve the MetaScan dashboard page."""
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/style.css", methods=["GET"])
def serve_css():
    """Serve the application stylesheet."""
    return send_from_directory(
        BASE_DIR,
        "style.css",
        mimetype="text/css",
    )


@app.route("/script.js", methods=["GET"])
def serve_js():
    """Serve the application frontend script."""
    return send_from_directory(
        BASE_DIR,
        "script.js",
        mimetype="application/javascript",
    )


@app.route("/analyze", methods=["POST"])
def analyze_image():
    """Upload, validate, hash, extract metadata/GPS, and perform privacy & forensic analysis."""

    if "image" not in request.files:
        return jsonify({
            "status": "error",
            "error": "No image field found in upload request.",
        }), 400

    try:
        raw_bytes, _safe_name, basic_info = validate_and_read_image(
            request.files["image"]
        )

    except ValueError as exc:
        return jsonify({
            "status": "error",
            "error": str(exc),
        }), 400

    sha256_hash = compute_sha256(raw_bytes)

    save_hash_history(
        basic_info["filename"],
        sha256_hash,
        basic_info["file_size_bytes"],
    )

    exif_data, raw_tags = extract_exif_metadata(
        raw_bytes,
        basic_info.pop("container_info", {}),
    )

    gps_data = extract_gps_info(raw_tags)

    privacy_risk = analyze_privacy_risk(
        exif_data,
        gps_data,
        raw_tags,
    )

    forensic_analysis = perform_forensic_analysis(
        basic_info,
        exif_data,
        gps_data,
        sha256_hash,
    )

    return jsonify({
        "status": "success",

        # Updated to India Standard Time
        "analyzed_at": datetime.now(IST).strftime(
            "%Y-%m-%d %I:%M:%S %p %Z"
        ),

        "basic_info": basic_info,
        "sha256": sha256_hash,
        "exif": exif_data,
        "gps": gps_data,
        "privacy_risk": privacy_risk,
        "forensic_analysis": forensic_analysis,
    })


@app.route("/generate-hash", methods=["POST"])
def generate_hash():
    """Generate an image SHA-256 hash and save it to persistent history."""

    if "image" not in request.files:
        return jsonify({
            "status": "error",
            "error": "No image field found in upload request.",
        }), 400

    try:
        raw_bytes, safe_name, basic_info = validate_and_read_image(
            request.files["image"]
        )

    except ValueError as exc:
        return jsonify({
            "status": "error",
            "error": str(exc),
        }), 400

    sha256_hash = compute_sha256(raw_bytes)

    record = save_hash_history(
        safe_name,
        sha256_hash,
        basic_info["file_size_bytes"],
    )

    return jsonify({
        "status": "success",
        "message": "SHA-256 hash generated and saved.",
        "record": record,
    }), 200


@app.route("/hash-history", methods=["GET"])
def get_hash_history():
    """Return all saved hash records, newest first."""
    return jsonify({
        "status": "success",
        "history": get_hash_history_records(),
    }), 200


@app.route("/hash-history/<int:record_id>", methods=["DELETE"])
def delete_hash_history_record(record_id):
    """Delete one hash-history record without touching the original image file."""

    with sqlite3.connect(HASH_HISTORY_DB) as connection:
        cursor = connection.execute(
            "DELETE FROM hash_history WHERE id = ?",
            (record_id,),
        )

        connection.commit()
        deleted = cursor.rowcount > 0

    if not deleted:
        return jsonify({
            "status": "error",
            "error": "Hash history record was not found.",
        }), 404

    return jsonify({
        "status": "success",
        "message": "Hash history record deleted.",
    }), 200


@app.route("/hash-history", methods=["DELETE"])
def clear_hash_history():
    """Delete all hash-history records without deleting original image files."""

    with sqlite3.connect(HASH_HISTORY_DB) as connection:
        connection.execute("DELETE FROM hash_history")
        connection.commit()

    return jsonify({
        "status": "success",
        "message": "All hash history records cleared.",
    }), 200


@app.route("/compare-hash", methods=["POST"])
def compare_hash():
    """
    Compare a primary SHA-256 hash against either a user-provided
    64-char SHA-256 hex string or a second uploaded image file.
    """

    if request.is_json:
        data = request.get_json(silent=True) or {}

        primary_hash = str(
            data.get("primary_hash", "")
        ).strip().lower()

        secondary_hash = str(
            data.get("secondary_hash", "")
        ).strip().lower()

        secondary_source = "Provided SHA-256 Hash String"

    else:
        primary_hash = str(
            request.form.get("primary_hash", "")
        ).strip().lower()

        secondary_hash = str(
            request.form.get("secondary_hash", "")
        ).strip().lower()

        second_file = request.files.get("second_image")

        if second_file and second_file.filename:
            try:
                second_bytes, safe_second_name, _ = validate_and_read_image(
                    second_file
                )

            except ValueError as exc:
                return jsonify({
                    "status": "error",
                    "error": str(exc),
                }), 400

            secondary_hash = compute_sha256(second_bytes)
            secondary_source = f"Uploaded Image ({safe_second_name})"

        else:
            secondary_source = "Provided SHA-256 Hash String"

    if not SHA256_HEX_RE.match(primary_hash):
        return (
            jsonify({
                "status": "error",
                "error": (
                    "Primary SHA-256 hash is missing or invalid "
                    "(must be 64 hexadecimal characters)."
                ),
            }),
            400,
        )

    if not SHA256_HEX_RE.match(secondary_hash):
        return (
            jsonify({
                "status": "error",
                "error": (
                    "Comparison SHA-256 hash must be exactly 64 "
                    "hexadecimal characters (0-9, a-f), or upload "
                    "a valid second image."
                ),
            }),
            400,
        )

    is_match = primary_hash == secondary_hash
    result_label = "MATCH" if is_match else "MISMATCH"

    explanation = (
        "Both inputs produce the exact same 64-character SHA-256 digest, "
        "confirming identical byte-level content."
        if is_match
        else (
            "The SHA-256 digests differ. Even a single byte change "
            "(metadata edit, re-compression, or pixel modification) "
            "changes the hash completely."
        )
    )

    return jsonify({
        "status": "success",
        "primary_hash": primary_hash,
        "secondary_hash": secondary_hash,
        "secondary_source": secondary_source,
        "result": result_label,
        "is_match": is_match,
        "explanation": explanation,
        "disclaimer": (
            "A matching hash confirms identical file content for the "
            "compared inputs, but a hash alone does not prove that an "
            "image is authentic or unmodified historically."
        ),
    })


@app.route("/compare-hashes", methods=["POST"])
def compare_image_hashes():
    """Compare SHA-256 hashes of two uploaded images without modifying hash history."""

    image1 = request.files.get("image1")
    image2 = request.files.get("image2")

    if (
        (image1 is None or not image1.filename)
        and (image2 is None or not image2.filename)
    ):
        return (
            jsonify({
                "status": "error",
                "error": "Please upload both Image 1 and Image 2 to compare.",
            }),
            400,
        )

    if image1 is None or not image1.filename:
        return jsonify({
            "status": "error",
            "error": "Please upload Image 1.",
        }), 400

    if image2 is None or not image2.filename:
        return jsonify({
            "status": "error",
            "error": "Please upload Image 2.",
        }), 400

    try:
        raw_bytes_1, safe_name_1, basic_info_1 = validate_and_read_image(
            image1
        )

    except ValueError as exc:
        return jsonify({
            "status": "error",
            "error": f"Image 1: {exc}",
        }), 400

    try:
        raw_bytes_2, safe_name_2, basic_info_2 = validate_and_read_image(
            image2
        )

    except ValueError as exc:
        return jsonify({
            "status": "error",
            "error": f"Image 2: {exc}",
        }), 400

    hash_1 = compute_sha256(raw_bytes_1)
    hash_2 = compute_sha256(raw_bytes_2)

    is_match = hash_1 == hash_2

    return (
        jsonify({
            "status": "success",
            "image1": {
                "filename": safe_name_1,
                "format": basic_info_1["format"],
                "file_size_formatted": basic_info_1["file_size_formatted"],
                "sha256": hash_1,
            },
            "image2": {
                "filename": safe_name_2,
                "format": basic_info_2["format"],
                "file_size_formatted": basic_info_2["file_size_formatted"],
                "sha256": hash_2,
            },
            "is_match": is_match,
            "result": "MATCH" if is_match else "NO MATCH",
            "message": (
                "MATCH – Both images have identical SHA-256 hashes."
                if is_match
                else "NO MATCH – The images have different SHA-256 hashes."
            ),
        }),
        200,
    )


@app.route("/generate-report", methods=["POST"])
def generate_report():
    """Generate a downloadable PDF forensic report from verified analysis data."""

    payload = request.get_json(silent=True)

    if (
        not isinstance(payload, dict)
        or not payload.get("basic_info")
        or not payload.get("sha256")
    ):
        return (
            jsonify({
                "status": "error",
                "error": (
                    "Valid analysis data is required before "
                    "generating a PDF report."
                ),
            }),
            400,
        )

    pdf_buffer = build_forensic_pdf(payload)

    orig_name = secure_filename(
        str(payload["basic_info"].get("filename", "image"))
    ) or "image"

    stem = os.path.splitext(orig_name)[0] or "image"

    download_filename = (
        f"MetaScan_Forensic_Report_{stem}.pdf"
    )

    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=download_filename,
    )


# ---------------------------------------------------------------------------
# Run Application
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
