# UT-011 — Extra page in credential PDF output

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** Low (engineering priority, not a CVSS rating)
- **Status:** Manually documented in academic report; regression pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I recorded a print-layout defect from the project's PF-05 acceptance evidence. The digital card exports successfully, but an unnecessary second page appears.

## Root cause / evidence

The academic report (pages 25–28, evidence cutoff 21 November 2026) confirms a two-page output. The precise CSS rule causing overflow has not yet been isolated. Browser print margins, page sizing and elements outside the intended print region need examination.

## Impact

The exported credential wastes paper and reduces presentation quality, though its QR and main card content remain available.

## My proposed fix

I will inspect @media print styles and page dimensions, hide non-card content from printing, eliminate accidental overflow and preserve the 85.6 × 54 mm card design. I will avoid cropping the QR or identity details.

## How I will verify the fix

Export synthetic cards from the supported browsers using Save as PDF, verify exactly one page, validate card dimensions and visually inspect the complete QR and text. Repeat for all permanent roles.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/templates/credential_card.html](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/templates/credential_card.html)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
