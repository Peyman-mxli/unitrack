# Lesson 16 — JavaScript camera scanner and QR decoding

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/js/qr-camera.js)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

JavaScript executes in the browser. qr-camera.js locates the scanner widget and containing form with DOM methods, identifies the qr_text field, and creates a canvas for pixel processing. const declares a binding that cannot be reassigned. Optional chaining prevents errors when an intermediate object is absent. The code uses an immediately invoked function expression and strict mode to isolate state.

### Camera pipeline
Browser media APIs request camera permission and provide a stream. The video element displays frames. Canvas extracts pixel data; the locally bundled jsQR library decodes the QR and returns text and corner coordinates. The UI can highlight the QR and populate the form for authorized submission. QR image upload and manual fallback support devices without a working camera. The browser requires HTTPS or a trusted local context for camera access. Stop media tracks when finished and handle missing cameras or denied permission.

JavaScript decodes; the Flask backend verifies credentials, permissions, and entry/exit state. Client-side checks are not security boundaries. The vendor jsQR source is third-party code, not authored as UniTrack business logic.

### Practice
On a demo instance, try camera permission denial, file-based QR input, and manual entry. Inspect browser network requests and confirm an official scan is a deliberate authorized state-changing submission. Hide active QR text and session cookies from screenshots.

### Check your understanding
Q: What does canvas do? A: Provides image pixels for browser-side processing.
Q: What does jsQR do? A: Decodes QR images into data.
Q: Can a camera script authorize campus access? A: No, server checks are required.

## Actual source excerpt
From `app/static/js/qr-camera.js`, lines 9–30 at the reviewed revision. Excerpt may require surrounding code.

```javascript
    const widget = document.getElementById("unitrackQrCamera");
    if (!widget) return;
    const form = widget.closest("form");
    const field = form?.querySelector('[name="qr_text"]');
    if (!form || !field) return;

    const startButton = widget.querySelector("[data-qr-start]");
    const stopButton = widget.querySelector("[data-qr-stop]");
    const photoButton = widget.querySelector("[data-qr-photo]");
    const video = widget.querySelector("[data-qr-video]");
    const stage = widget.querySelector("[data-qr-stage]");
    const overlay = widget.querySelector("[data-qr-overlay]");
    const outline = widget.querySelector("[data-qr-outline]");
    const detectedBadge = widget.querySelector("[data-qr-detected-badge]");
    const status = widget.querySelector("[data-qr-status]");
    const cameraChoice = widget.querySelector("[data-qr-camera-choice]");
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("2d", { willReadFrequently: true });
    const spanish = document.documentElement.lang.toLowerCase().startsWith("es");
    const messages = spanish ? {
      start: "Escanear con cámara", stop: "Detener cámara",
      help: "La cámara requiere HTTPS o localhost.",
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## Current browser scan behavior

PR #15 uses HTTP 303 Post/Redirect/Get after browser scan submissions to prevent a refresh of the result page from replaying the previous POST. This complements, rather than replaces, duplicate-scan and transactional safeguards. PR #19 hardened responsive scanner layouts. See [refresh regression](../testing/QR-FORM-RESUBMISSION.md) and [mobile regression](../testing/MOBILE-ROLE-LAYOUT.md).
