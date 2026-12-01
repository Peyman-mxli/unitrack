"""Strict profile-photo validation and safe, metadata-free image storage.

All registration and role settings routes use this one entrypoint.
Existing photo files remain valid and are never removed during this migration.
"""
import re
from io import BytesIO
from pathlib import Path
from uuid import uuid4

from flask import current_app
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.utils import secure_filename

from app.services.cloud_photo_response import CLOUD_PREFIX, EXTENSION
from app.services.supabase_photo_storage import StorageError

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 12_000_000
MAX_IMAGE_DIMENSION = 6000
OUTPUT_DIMENSION = 1024
VALID_EXTENSIONS = {"jpg", "jpeg", "png", "webp", "gif"}
VALID_FORMATS = {"JPEG", "PNG", "WEBP", "GIF"}


def save_profile_photo(uploaded_file, *, kind="profile"):
    """Save a verified JPEG and return a private filesystem or cloud reference.

    Local storage remains the default. Cloud writes require both an explicit
    application opt-in and an injected backend. Cloud references are returned
    only after exact byte readback; uncertain objects are retained for review.
    The caller remains responsible for committing the database reference.
    """
    filename = secure_filename(getattr(uploaded_file, "filename", "") or "")
    if not filename or "." not in filename:
        raise ValueError("Selecciona un archivo de imagen válido.")
    extension = filename.rsplit(".", 1)[-1].lower()
    if extension not in VALID_EXTENSIONS:
        raise ValueError("Formato inválido. Usa JPG, PNG, WEBP o GIF.")

    content = uploaded_file.stream.read(MAX_UPLOAD_BYTES + 1)
    if not content:
        raise ValueError("El archivo de imagen está vacío.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise ValueError("La imagen supera el límite de 5 MB.")

    try:
        with Image.open(BytesIO(content)) as source:
            if source.format not in VALID_FORMATS:
                raise ValueError("El contenido no es una imagen compatible.")
            width, height = source.size
            if (width <= 0 or height <= 0 or
                    width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION or
                    width * height > MAX_IMAGE_PIXELS):
                raise ValueError("La imagen tiene dimensiones demasiado grandes.")

            # Force a full decode before writing any file. This catches
            # corrupted images and rejects scripts disguised as .jpg/.png.
            source.load()
            image = ImageOps.exif_transpose(source)
            image.thumbnail((OUTPUT_DIMENSION, OUTPUT_DIMENSION), Image.Resampling.LANCZOS)
            if image.mode in {"RGBA", "LA"} or "transparency" in image.info:
                rgba = image.convert("RGBA")
                flattened = Image.new("RGB", rgba.size, (255, 255, 255))
                flattened.paste(rgba, mask=rgba.getchannel("A"))
                image = flattened
            else:
                image = image.convert("RGB")

            output = BytesIO()
            # Metadata, embedded comments and animation are intentionally dropped.
            image.save(output, format="JPEG", quality=86, optimize=True)
            clean_data = output.getvalue()
    except (UnidentifiedImageError, OSError, SyntaxError, OverflowError,
            Image.DecompressionBombError) as exc:
        raise ValueError("No se pudo verificar la imagen. Selecciona una foto válida.") from exc

    # The original name is never used in the final path.
    safe_kind = "".join(c for c in str(kind) if c.isascii() and c.isalnum())[:24] or "profile"
    filename = f"{safe_kind}_{uuid4().hex}.jpg"
    if current_app.config.get("UNITRACK_CLOUD_PHOTO_WRITES") is True:
        backend = current_app.extensions.get(EXTENSION)
        if backend is None:
            # Never silently fall back to an ephemeral filesystem.
            raise ValueError("El almacenamiento privado no está disponible.")
        name = "photos/" + filename
        try:
            if backend.upload(name, clean_data) != name:
                raise StorageError("Unexpected object reference")
            if backend.download(name) != clean_data:
                raise StorageError("Photograph readback mismatch")
        except StorageError:
            # An upload may have succeeded before a transport failure. Do not
            # delete uncertain objects or return a reference to unverified bytes.
            current_app.logger.warning("Cloud photograph write requires reconciliation")
            raise ValueError("No se pudo guardar la foto de forma segura.") from None
        return CLOUD_PREFIX + name

    relative_path = f"private_uploads/profile_photos/{filename}"
    destination = Path(current_app.root_path).parent / relative_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Unique name, exclusive creation: no overwrites of existing user photos.
    with destination.open("xb") as target:
        target.write(clean_data)
    return relative_path


def delete_profile_photo(relative_path):
    """Clean up local files; retain cloud objects until reference-aware review.

    Existing callers invoke this after rollback and, for visitor replacement,
    after commit. A commit failure may have an uncertain outcome, so this
    generic helper must never delete a cloud object. Orphan reconciliation is
    a separate maintenance operation against a verified database inventory.
    """
    if isinstance(relative_path, str) and relative_path.startswith(CLOUD_PREFIX):
        current_app.logger.info("Cloud photograph retained for reference reconciliation")
        return
    prefix = "private_uploads/profile_photos/"
    if not isinstance(relative_path, str) or not relative_path.startswith(prefix):
        return
    # In either cloud mode retain legacy local files and newly staged local
    # files: generic cleanup cannot establish reference ownership.
    if current_app.config.get("UNITRACK_PHOTO_STORAGE_MODE", "local") != "local":
        current_app.logger.info("Local photograph retained for migration reconciliation")
        return
    filename = relative_path[len(prefix):]
    if not re.fullmatch(r"[A-Za-z0-9]{1,24}_[0-9a-f]{32}\.jpg", filename):
        return
    root = Path(current_app.root_path).parent.resolve()
    directory = root / "private_uploads" / "profile_photos"
    path = directory / filename
    try:
        if (directory.parent.is_symlink() or directory.is_symlink()
                or path.is_symlink() or path.resolve().parent != directory):
            return
        path.unlink(missing_ok=True)
    except OSError:
        current_app.logger.exception("Failed to discard uncommitted profile photo")
