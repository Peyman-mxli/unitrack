# UT-010 — Copyable permanent QR credentials

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** Medium (engineering priority, not a CVSS rating)
- **Status:** Design limitation; not a signature forgery
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I identified a physical-security limitation inherent in permanent printable QR credentials.

## Root cause / evidence

Digital signatures establish integrity and authenticity of the encoded credential, but an unchanged copy retains the same signed information. A valid QR does not itself prove that the person presenting it is the rightful owner.

## Impact

Without an operator identity check, a copied or lost card may be presented by the wrong person. This is not evidence that signing is broken.

## My proposed fix

I will preserve the permanent printable-card requirement. I will strengthen the authorized operator workflow with identity/photo comparison, clear revocation procedures, operator training and appropriate audit records. Additional challenge-based verification can be evaluated only if compatible with the university's requirements.

## How I will verify the fix

Use synthetic cards and authorized staff in a controlled demonstration. Verify that the operator can distinguish credential validity from physical identity verification and that a revoked card is rejected. Do not publish scannable credentials.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/services/permanent_credential_service.py#L35-L90](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/permanent_credential_service.py#L35-L90)
- [app/routes/student_views.py#L959-L1009](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/routes/student_views.py#L959-L1009)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
