# HTTP Status Codes — UniTrack Engineering Reference

[Masterclass home](README.md) | [Project README](../../README.md) | [Testing and debugging](24-automated-testing-debugging.md)

**Reference date:** December 1, 2026. **Language:** English.

I use HTTP response codes to investigate UniTrack browser requests, API behavior, authentication, private profile photo delivery, and deployment errors. This guide is a learning and troubleshooting reference, not a claim that every listed status is emitted by UniTrack.

## 1. Reading a Flask/Werkzeug access log

```text
127.0.0.1 - - [01/Dec/2026 11:05:39] "GET /admin/dashboard HTTP/1.1" 200 -
```

This is an illustrative redacted log format.

| Field | Meaning |
| --- | --- |
| 127.0.0.1 | Loopback client address in this example |
| Date and time | When the server logged the request; timezone depends on server configuration |
| GET | HTTP request method |
| /admin/dashboard | Requested application path |
| HTTP/1.1 | HTTP protocol version |
| 200 | Response status |
| Final dash | Unavailable or omitted size field in this log format |

GET retrieves a representation; HEAD requests headers without a body; POST submits data or initiates processing; PUT replaces a resource representation; PATCH applies a partial modification; DELETE requests removal; OPTIONS describes communication options. An endpoint need not support every method. A query string is additional request data, not a status code.

## 2. Status categories

| Range | Meaning |
| --- | --- |
| 100–199 | Interim information |
| 200–299 | Successful processing |
| 300–399 | Redirection or cache validation |
| 400–499 | Request-side error or refusal |
| 500–599 | Server-side or upstream failure |

## 3. Complete named-code reference

The tables cover 64 named or reserved entries appearing in the retrieved IANA registry, including historic codes and the temporary 104 entry (whose listed expiry has passed). The registry's displayed update date is September 15, 2025; check its live entry before relying on experimental assignments. Unassigned ranges are listed separately. Names are protocol identifiers; explanations are independently written.

### 1xx — Informational

| Code | Status | Meaning |
| --- | --- | --- |
| 100 | Continue | Send the remaining request body if necessary. |
| 101 | Switching Protocols | The server accepts a requested protocol upgrade. |
| 102 | Processing | Legacy WebDAV interim response; removed from later WebDAV specification. |
| 103 | Early Hints | Preliminary resource hints while the final response is prepared. |
| 104 | Upload Resumption Supported | Experimental resumable upload response; the retrieved IANA entry is temporary and lists expiration 2026-11-13. Renewal or permanent allocation is not confirmed. |

### 2xx — Success

| Code | Status | Meaning |
| --- | --- | --- |
| 200 | OK | The request succeeded; the result depends on the method. |
| 201 | Created | A new resource was created. |
| 202 | Accepted | Work was accepted but completion is not guaranteed. |
| 203 | Non-Authoritative Information | A transforming intermediary changed the origin's successful response. |
| 204 | No Content | The operation succeeded without a response body. |
| 205 | Reset Content | The client should reset the document view that initiated the request. |
| 206 | Partial Content | The server supplies the requested byte range or ranges. |
| 207 | Multi-Status | WebDAV reports outcomes for multiple resources. |
| 208 | Already Reported | WebDAV avoids enumerating the same collection members again inside a multi-status response. |
| 226 | IM Used | A delta-encoded GET response reflects applied instance manipulations. |

### 3xx — Redirection

| Code | Status | Meaning |
| --- | --- | --- |
| 300 | Multiple Choices | Several representations are available. |
| 301 | Moved Permanently | Use the new permanent URI; some clients may change POST to GET. |
| 302 | Found | Use a temporary URI; some clients may change POST to GET. |
| 303 | See Other | Retrieve the result using GET or HEAD at another URI. |
| 304 | Not Modified | A conditional GET or HEAD can reuse a cached representation; no response body. |
| 305 | Use Proxy | Deprecated instruction to use a proxy. |
| 306 | Unused | Reserved historical code; do not use. |
| 307 | Temporary Redirect | Temporary URI change without changing the request method. |
| 308 | Permanent Redirect | Permanent URI change without changing the request method. |

### 4xx — Client errors

| Code | Status | Meaning |
| --- | --- | --- |
| 400 | Bad Request | Malformed or otherwise invalid request. |
| 401 | Unauthorized | Valid authentication credentials are absent; a challenge is required. |
| 402 | Payment Required | Reserved for future use; implementations may define their own payment behavior. |
| 403 | Forbidden | The server refuses the requested action. |
| 404 | Not Found | No current representation found, or the server will not disclose one. |
| 405 | Method Not Allowed | The endpoint does not allow that method; inspect Allow. |
| 406 | Not Acceptable | No suitable representation under the client's negotiation constraints. |
| 407 | Proxy Authentication Required | Authenticate to the intermediary proxy. |
| 408 | Request Timeout | The server did not receive the complete request in time. |
| 409 | Conflict | The request conflicts with the current resource state. |
| 410 | Gone | The resource is no longer available and the condition is likely permanent. |
| 411 | Length Required | The server requires a defined Content-Length. |
| 412 | Precondition Failed | A request-header condition evaluated false. |
| 413 | Content Too Large | The request content exceeds what the server will process. |
| 414 | URI Too Long | The request URI exceeds the accepted length. |
| 415 | Unsupported Media Type | The request content format is not supported. |
| 416 | Range Not Satisfiable | The requested range cannot be supplied. |
| 417 | Expectation Failed | The server cannot satisfy the Expect header. |
| 418 | Unused (I'm a Teapot) | Reserved by RFC 9110; historic joke and widely recognized informal use. |
| 421 | Misdirected Request | The server cannot provide an authoritative response for the requested origin. |
| 422 | Unprocessable Content | The content syntax and media type are understood, but its instructions cannot be processed. |
| 423 | Locked | A WebDAV resource is locked. |
| 424 | Failed Dependency | The operation failed because another required operation failed. |
| 425 | Too Early | The server declines a request because replay could be unsafe. |
| 426 | Upgrade Required | The server requires a different protocol before proceeding. |
| 428 | Precondition Required | A conditional request is required, often to avoid lost updates. |
| 429 | Too Many Requests | The client exceeded a rate limit; Retry-After may be supplied. |
| 431 | Request Header Fields Too Large | One or more request headers exceed permitted size. |
| 451 | Unavailable For Legal Reasons | A legal restriction prevents access. |

### 5xx — Server errors

| Code | Status | Meaning |
| --- | --- | --- |
| 500 | Internal Server Error | An unexpected server-side condition prevented completion. |
| 501 | Not Implemented | Required functionality is not supported by the server. |
| 502 | Bad Gateway | An intermediary received an invalid upstream response. |
| 503 | Service Unavailable | The service is temporarily unable to handle the request; Retry-After may be supplied. |
| 504 | Gateway Timeout | An intermediary did not receive a timely upstream response. |
| 505 | HTTP Version Not Supported | The server refuses or does not support the request's HTTP major version. |
| 506 | Variant Also Negotiates | A content negotiation configuration error creates a recursive selection. |
| 507 | Insufficient Storage | The server cannot store the representation needed to complete the operation. |
| 508 | Loop Detected | A WebDAV operation encountered a processing loop. |
| 510 | Not Extended | Obsoleted extension-framework status; historical reference only. |
| 511 | Network Authentication Required | A network intermediary requires authentication, such as a captive portal. |

## 4. Unassigned and nonstandard codes

The retrieved IANA registry lists these unassigned ranges: 105–199, 209–225, 227–299, 309–399, 419–420, 427, 430, 432–450, 452–499, 509, 512–599. They have no universal assigned meaning. The temporary 104 entry has a separate expiry note above. Numbers outside 100–599 are not valid HTTP status codes under RFC 9110.

Examples of implementation-specific conventions (not universal standards):

| Code | Example usage |
| --- | --- |
| 419 | Some frameworks report an expired session or CSRF token |
| 440 | Some Microsoft products indicate login timeout |
| 444 | NGINX can close the connection without sending an HTTP response |
| 499 | NGINX access logs can record that the client closed the request |
| 509 | Some hosting software reports a bandwidth limit |
| 520–526 | Cloudflare-specific origin, connection, timeout, or TLS errors |

Always consult the specific gateway or framework documentation rather than assuming these codes have portable meanings.

## 5. UniTrack examples and verification

On December 1, 2026, I observed 200, 302 and 304 responses in the local Flask terminal. The administrator photo request returned 200 after configuring cloud photo reads. This supports successful HTTP delivery, but visual rendering and correct image content must be checked separately. The other rows below are illustrative diagnostic scenarios, not verified endpoint contracts.

| Code | Example | What to inspect |
| --- | --- | --- |
| 200 | Dashboard or private photo response | Confirm correct content and authorization, not just the status |
| 201 | API creates a record | Verify the expected record in an isolated test database |
| 302 | Login or navigation redirect | Inspect Location and the final response; redirects can also indicate login failure |
| 304 | Browser reuses campus logo | Check ETag or Last-Modified and cached content |
| 400 | Invalid input | Validate form or JSON fields |
| 401 | Authentication needed | Session or API authentication |
| 403 | Unauthorized role attempts a protected operation | Server-side authorization and CSRF |
| 404 | Missing image or route | URL, routing, storage mode and object existence |
| 405 | Wrong method | Route methods and Allow header |
| 409 | Conflicting update | Transaction and state validation |
| 413 | Oversized photo | Application and proxy upload limits |
| 422 | Semantically invalid content | Business rules and field validation |
| 429 | Rate limit | Retry policy and throttling controls |
| 500 | Unexpected Flask failure | Redacted exception logs and regression test |
| 502 | Gateway upstream failure | Render service health and upstream logs |
| 503 | Service unavailable | Deployment health and service readiness |
| 504 | Gateway timeout | Slow database, storage or upstream operations |

### Actual local troubleshooting context

The managed database was configured for PostgreSQL with TLS verification. Local profile photos initially failed because the app used local storage while the records referred to private cloud objects. The application was restarted with `UNITRACK_PHOTO_STORAGE_MODE=supabase-read` and a private server credential; application-level cloud writes were disabled. A photo request subsequently returned 200. The storage key itself is not guaranteed to be read-only, so keep it server-side and do not export it. A shared production database is not a disposable test environment.

An earlier `ERR_SSL_PROTOCOL_ERROR` was a browser/TLS failure, not an HTTP status code. A successful HTTPS HEAD request and later browser load verified recovery; the exact cause of the earlier error was not conclusively established.

## 6. Safe diagnostic commands

Windows PowerShell, while the local trusted HTTPS server is running:

```powershell
curl.exe --ssl-revoke-best-effort --noproxy "*" --max-time 30 -I https://127.0.0.1:5000/auth/login-page
curl.exe --ssl-revoke-best-effort --noproxy "*" --max-time 30 -sS -o NUL -w "HTTP: %{http_code}; Time: %{time_total}s" https://127.0.0.1:5000/auth/login-page
Get-NetTCPConnection -LocalPort 5000 -State Listen
```

The revocation option is specific to curl's Schannel backend and tolerates missing revocation information for the local CA; trust and hostname validation remain enabled. Do not disable TLS verification globally. HEAD checks headers, not image rendering or login success. The second command performs GET and prints only status and duration. In browser DevTools > Network, inspect status, method, response headers, redirect chain and timing. Redact cookies, authorization headers, credentials, private photo URLs, user records and QR tokens before sharing evidence.

## 7. Review questions and answers

| Question | Answer |
| --- | --- |
| Is 304 an error? | No. It tells a conditional request client to reuse its cached representation. |
| Is a 302 proof of successful login? | No. Inspect the destination and authenticated page. |
| How do 401 and 403 differ? | 401 requests valid authentication; 403 refuses the operation. |
| How do 302 and 307 differ? | 307 preserves the request method; 302 can allow POST to become GET. |
| Does 200 prove the business rule passed? | No. Verify content, authorization and expected application state. |
| How do 502 and 504 differ? | 502 indicates an invalid upstream response; 504 indicates an upstream timeout. |
| Is a TLS protocol failure an HTTP response? | No. The connection can fail before any HTTP exchange. |
| Where should destructive tests run? | In isolated test environments with synthetic records, not the shared production database. |

## 8. References

- [IANA HTTP Status Code Registry](https://www.iana.org/assignments/http-status-codes/)
- [RFC 9110 — HTTP Semantics, section 15](https://www.rfc-editor.org/rfc/rfc9110.html#name-status-codes)
- [MDN HTTP response status codes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status)
- [RFC 4918 — WebDAV](https://www.rfc-editor.org/rfc/rfc4918.html)
- [RFC 6585 — Additional HTTP Status Codes](https://www.rfc-editor.org/rfc/rfc6585.html)
- [curl command-line reference](https://curl.se/docs/manpage.html)
- [Cloudflare 5xx troubleshooting](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/)


## UniTrack MFA access: interpreting 200, 302, 401 and 403

At deployed revision e4c4806, the MFA challenge requires an authenticated administrator session. Expected anonymous GET: 401; authenticated non-admin GET: 403; password-authenticated admin challenge: 200; access to a protected dashboard before MFA: redirect to the challenge (or JSON rejection when applicable); invalid second factor: 400. These are source-derived expectations, not a claim that every production case was retested. A 200 challenge page does not prove an authorization bypass, just as a 302 does not prove successful login. See [current evidence](../testing/ADMIN-MFA-BRANDING.md).
