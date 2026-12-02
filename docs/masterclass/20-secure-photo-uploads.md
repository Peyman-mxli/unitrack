# Lesson 20 — Secure photograph uploads

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/profile_photo_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

An upload is untrusted binary input. UniTrack centralizes photo handling using Pillow and Werkzeug. It checks the original filename extension, reads at most 5 MB plus one byte, rejects empty or oversized content, opens the actual image, verifies format and bounds dimensions to 6000 pixels per side and 12 million total pixels. Supported content is JPEG, PNG, WEBP or GIF.

### Safe storage
The service forces a full decode to catch corrupted inputs, applies EXIF orientation, scales to fit 1024 × 1024, flattens transparency, converts to RGB and creates a new JPEG at quality 86. This discards original comments, animation and metadata. A UUID-based filename prevents reuse of the supplied name; exclusive creation prevents accidental overwrite. In the reviewed historical revision, photos were stored under private_uploads/profile_photos rather than public static files. Current online deployment uses private Supabase Storage. The explicit local, supabase-read and supabase modes select local files, application-level cloud reads without cloud writes, or authorized cloud reads/writes respectively. See [online architecture](../deployment/ONLINE-ARCHITECTURE.md). The server credential itself may have write privileges; never expose it to the browser. Authenticated routes enforce viewing permissions. VisitorPassPhoto is an additive table that avoids destructive changes to existing visitor records. If a database commit fails, the caller can discard the newly created photo.

### Practice
In a disposable environment upload a valid small image, a renamed non-image text file and an oversized image; confirm only the valid one is accepted. Inspect the private output format and test unauthorized photo access. Replace a visitor photo and verify the QR stays stable. Do not upload real student photos for practice.

### Check your understanding
Q: Why check actual bytes? A: A filename extension can be falsified.
Q: Why re-encode the image? A: To normalize data and remove unnecessary original metadata.
Q: Is UUID filename secrecy enough? A: No, enforce authorization on retrieval.

## Actual source excerpt
From `app/services/profile_photo_service.py`, lines 22–58 at the reviewed revision. Excerpt may require surrounding code.

```python
def save_profile_photo(uploaded_file, *, kind="profile"):
    """Save a verified, re-encoded JPEG and return its app/static relative path.

    The caller must commit the user record, or call delete_profile_photo()
    if its database transaction fails.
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
```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)
