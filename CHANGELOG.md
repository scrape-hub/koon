# Changelog

All notable changes to koon will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.4.0] - 2026-12-17

### Security

- A compressed certificate (RFC 8879) is decoded only up to the length the
  handshake announces. A few hundred bytes of brotli could decode to gigabytes
  before, so any TLS server could exhaust the client's memory.
- Python and R allocate the length a gzip or zstd body announces only when its
  input could decode to that much, so a few bytes that claim 100 MiB no longer
  allocate it first. R reports a body its memory cannot hold as an error.
- `koon proxy` can take its credentials from the `KOON_PROXY_AUTH` and
  `KOON_PROXY` environment variables instead of `--auth` and `--proxy` (which
  may carry `user:pass@`). Other users of the machine can read a command line
  but not these variables. The flags keep working.

### Performance and memory

- HTML pages that koon checks for a bot protection challenge (navigations, by
  default) are decompressed once. In Python a 31 KB Brotli page that decodes to
  200 KB costs about a fifth more CPU than with `solve_challenges=False`; it
  cost almost twice as much before.
- Cookies: a request's Cookie header is built from the cookies of its host and
  its parent domains instead of the whole jar (1.5 instead of 14 microseconds
  with 3300 cookies), and a response with `Set-Cookie` counts only the domains
  it set (with 3300 cookies and 100 requests at once, 80 instead of 339
  microseconds of CPU per request).
- koon parses only the root certificates a verification needs: the first
  verified connection of a process spends 0.2 ms on the root store instead of 5.
- Python's and Node's async streams hand over a chunk that has already arrived
  without a trip through the event loop: reading 64 MiB in Python takes 0.016 s
  of CPU instead of 0.22. Node sends a request without an `AbortSignal` in one
  native call, and Python uploads `bytes` and `str` bodies without copying them.
- Large bodies: Python and R decode a gzip or zstd body that states its decoded
  length straight into the `bytes` object or raw vector they return, Python
  without the GIL (a 90 MiB download adds 92 MB at its peak instead of 182), and
  `StreamingResponse::collect_body` reserves the Content-Length it is told
  (Python's `stream.collect()` of 90 MiB: 181 MB instead of 219).
- gzip and deflate bodies decode with zlib-rs instead of miniz_oxide: 90 MiB of
  HTML-like text in 154 ms instead of 256.
- `blocked_by` scans a page once, without a lowercase copy of it first.
- The CLI binary is smaller: 7.7 instead of 11.3 MB on Windows x64, 9.0
  instead of 10.8 MB on Linux x64 and 7.0 instead of 9.1 MB on macOS arm64,
  partly because it is now built with `panic = "abort"`.
- Building from source compiles fewer crates: 13 fewer because koon reads the
  system's nameserver without `hickory-resolver` (Windows, Linux and macOS
  answer as before), and 20 fewer because it writes its own DNS messages, SOCKS5
  handshakes and public suffix lookups instead of using hickory-proto,
  tokio-socks and psl. BoringSSL builds without bindgen, libclang or Go.
- `koon proxy`: its leaf certificates share one key pair, so a new host costs no
  key generation, and a decoded chunk goes out in one TLS record instead of
  three.

### Added

- Profiles for Firefox 162 (`firefox162`; `firefox` without a version is now
  162), Edge 159, Opera 142 and Brave 1.101 (all Chromium 159), Samsung Browser
  31 and Opera for Android 104.
- Samsung Browser 31 reports its new name, `Samsung Browser`, in client hints
  and accepts zstd. Opera for Android 104 puts Chromium first in its brand list
  and sends Chrome's HTTP/2 settings.
- When a server leaves an intermediate certificate out of its chain, koon
  fetches it from the URL in the certificate's Authority Information Access
  extension, as Chrome does, through the request's proxy (#19). Such servers
  failed verification before.
- Firefox 162 profiles send each request's priority over HTTP/3 in a
  PRIORITY_UPDATE frame, as the browser does.
- `StreamingResponse::collect_raw`, `decode_collected`, `decoded_len`,
  `content_encoding` and `decode_into`, with which a binding reads a compressed
  body into a buffer of its own.

### Changed

- `chrome` without a version is now Chrome 159, the version Google's updater
  installs on new machines. Chrome 158 and 159 and Brave report the full
  versions of their latest releases in client hints.
- Building from source needs Rust 1.95 (before: 1.85, and 1.88 for the Node
  addon).
- A rejected server certificate says why, for example
  `TLS error: [CERTIFICATE_VERIFY_FAILED] certificate has expired`, so an
  expired certificate, a wrong host name and a missing intermediate no longer
  look the same (#19). In Rust this is the new `Error::Certificate`; the code
  stays `TLS_ERROR`.
- `koon verify` checks more profiles: Firefox for Android 135 to 145, and over
  QUIC also Opera 124 to 135, Edge 135 to 152 and Firefox 135 to 154. It matches
  a profile to a reference by the fingerprint the profile sends.
- The TLS session cache keeps 1024 hosts, as Chromium's does, instead of 2000.
- Custom profiles: a Safari User-Agent with a version no Safari has (19 to 25,
  or `Version/18` without a minor version on macOS) is treated as the newest
  Safari release at or below it, and HTTP/2 PRIORITY frames declared in
  `priorities` go out with the connection's first frames, as older Firefox
  versions sent them, instead of with the first request. Built-in profiles are
  not affected.

### Fixed

- Challenge pages are cleared for hosts with non-ASCII letters and for URLs
  with spaces. The check parsed such URLs more strictly than the request did
  and skipped them.
- HTTP/2 uploads cut DATA frames and TLS records like the profile's browser:
  Chrome sends 16375-byte frames that each fill one record, Firefox ends frames
  at the edges of its 32 KiB request buffer, Safari writes full records
  (reading 128 KiB at a time from macOS 15 and iOS 18 on), and OkHttp writes
  8 KiB segments. Every profile used to send 16384-byte frames, each split over
  two records.
- Firefox profiles honour a server's record size limit (RFC 8449) and accept a
  delegated credential (RFC 9345). They only advertised both before, so a
  server that used either could break the connection.
- Firefox profiles send ECH GREASE as Firefox does: 240 bytes of padding to an
  IP address instead of 144, and random bytes in `enc` instead of an X25519 key,
  whose top bit is never set (Firefox sets it in about half of its
  connections).
- Firefox profiles acknowledge HTTP/3 packets as Firefox does, once a round trip
  has passed since the last acknowledgement. They waited for the 20 ms delay
  timer before, so servers saw late acknowledgements and probed with PINGs.
- WebSockets offer `permessage-deflate` as the browser does (Chrome, Edge,
  Opera, Brave, Firefox and OkHttp; Safari offers no extension) and compress
  their messages once the server accepts it. The handshake lacked the
  `Sec-WebSocket-Extensions` header that every browser sends.
- A full TLS session, QUIC token or Alt-Svc cache drops its least recently used
  host instead of all of them. A long run past 256 HTTP/3 hosts made every
  known host connect like a first visit again, without its remembered RTT,
  settings and tickets.
- Whether the first request on a new HTTP/3 connection may use the QPACK
  dynamic table no longer depends on how busy the machine is.
- HTTP/2: a streamed body of known length ends with its last DATA frame instead
  of an extra empty one, a 1xx response or a 2xx answer to CONNECT may carry a
  Content-Length, and a long-lived connection is closed only after 100 empty
  DATA frames in a row, not 100 in all.
- HTTP/2 fixes from upstream h2: a reset stream drops its buffered data and is
  freed, control frames no longer wait behind a stalled upload, an error GOAWAY
  keeps its reason when the connection closes while idle, the 1xx responses
  buffered per stream are capped, and push promises a GOAWAY cancelled are
  dropped.
- HTTP/3 fixes from upstream h3: a request body is written in full before its
  stream ends (a write cut off by a timeout could truncate a frame or close the
  connection), a response with a duplicate or misplaced pseudo-header, a frame
  too short or too many unknown frames is rejected as RFC 9114 requires, and a
  cut-off DATA frame is reported as an unexpected end.
- QUIC fixes from quinn 0.11.19: a connection ID leak, a stream that could
  stall after a cancelled read, and panics on unusual ACK delays and loss
  timing. QUIC sends DATA_BLOCKED and STREAM_DATA_BLOCKED when flow control
  stalls it, as Chrome and Firefox do, and rejects a final stream size below the
  data already received.
- `blocked_by` names Cloudflare's precursor page `cloudflare`: an error page
  whose script checks the browser with Cloudflare and then reloads, such as
  Quora's sign-in wall on some networks.
- `Client::load_session` keeps the jar's limits (180 cookies per domain, 3300 in
  all) like every other way into it.
- R: streaming responses have `bytes_sent` and `bytes_received`, as documented,
  and Ctrl-C interrupts WebSocket, streaming, proxy and `verify` calls.

## [2.3.0] - 2026-12-01

Mostly speed and memory: many requests at once run four to six times as fast
with a sixth of the CPU or less, on a few threads instead of hundreds, and large
downloads are no longer held in memory twice. Desktop profiles without an OS now
take the system koon runs on, so on Linux and macOS they send Linux instead of
Windows fingerprints (except Edge, which has no Linux profile).

### Performance and memory

- Requests sent at once to a new site wait for the first connection and share
  it over HTTP/2 and HTTP/3 instead of each opening one. Many requests at once
  run four times as fast in Python and six times as fast in Node.
- Python and Node run requests on one worker thread, the CLI on two, instead of
  one per CPU core. Under load Python uses a few threads instead of hundreds
  and 60 % less memory.
- Python: responses reach the event loop in batches, which saves about a third
  of the CPU when many requests run at once.
- Python: an uncompressed body of 1 MiB or more is read straight into the
  `bytes` you get instead of being copied: a 90 MiB download peaks at 97 MB
  instead of 228 MB.
- A Chrome client waits for a DNS HTTPS record at most 50 ms past its addresses
  instead of up to 300 ms, and not at all for IP addresses and `localhost`.
- An idle HTTP/2 connection takes 45 KB instead of 150 KB, an HTTP/3 connection
  reserves 64 KiB for incoming packets instead of up to 4 MiB, and certificates
  are held once however many connections use them.
- A large body with a Content-Length goes into one buffer of its size instead
  of one that keeps doubling.
- `blocked_by` is six times faster (0.1 ms for a typical page).
- R: an uncompressed body of 1 MiB or more is read straight into the raw vector
  instead of being copied: a 90 MiB download peaks at 187 MB instead of 312 MB.
- R on Windows: TLS uses AES-NI (the package lacked BoringSSL's assembly).
  Together with the direct read, a 90 MiB download takes 0.27 s instead of
  1.04 s.
- Python and R: a body under 1 MiB is copied twice instead of three times, and
  a large compressed body is decoded on a worker thread again.
- A cookie jar with fewer than 180 cookies is no longer counted per domain after
  every response, and matching cookies checks once whether the host is an IP
  address.
- The connection pool picks the connection to evict without copying every key.
- Decoded bodies reserve room up front instead of growing by doubling.
- A request that cannot be restarted by a Critical-CH response no longer copies
  its headers, and `blocked_by` copies a body only when it is a page.
- Python and Node: `blocked_by` is worked out when first read.
- QUIC session state per site is bounded, so a long-running client no longer
  grows with every site it meets.
- Concurrent lookups of one host's DNS HTTPS record ask the nameserver once.
- R: `text` is decoded when first read (small requests 10 % cheaper), and the
  data frames of headers and cookies are built directly (0.17 ms less per
  response).

### Added

- Chrome 159, Firefox 160 and 161 (`firefox` is now 161), Edge 158, Brave 1.100
  (Chromium 158) and Opera 140 and 141 (Chromium 157 and 158).
- Akamai's bm-verify page is solved, so the request gets the real page. A
  streaming GET navigation then returns after the first part of an HTML body
  instead of at the head. `solveChallenges: false` (CLI: `--no-solve`) turns it
  off.
- `socksHttp3` (CLI: `--socks-http3`): HTTP/3 through SOCKS5 proxies that relay
  UDP. Off by default: many proxies relay no UDP, and one whose UDP leaves from
  another IP than its TCP would switch a session's IP. Suggested in
  [#16](https://github.com/scrape-hub/koon/pull/16).
- `resendPosts` (CLI: `--no-resend-posts`): when false, koon no longer sends a
  POST again after a reused HTTP/1.1 connection drops it before the response,
  unless the upload broke off midway. It is on by default because Chrome and
  Firefox resend too. Usually the server closed the idle connection before the
  POST arrived, but it may have handled it. The `retries` docs wrongly said a
  POST is never sent twice
  ([#18](https://github.com/scrape-hub/koon/issues/18)).
- `earlyHints` (CLI: `--early-hints`): Chromium and Firefox clients load what a
  103 response preloads, Safari 18 clients open its preconnects, as the
  browsers do. Off by default.
- `geoip` (CLI: `--geoip`): Accept-Language from the country of the proxy's exit
  IP (ipinfo.io, else ipwho.is). Off by default, a `locale` you set wins.
- An OPTIONS request with `Access-Control-Request-Method` goes out as Chrome's
  or Firefox's CORS preflight.
- Rust: `koon_core::header_value`, `PartitionKey::from_export`,
  `PartitionKey::top_level_site`, `Client::effective_timeout` and
  `StreamingResponse::max_body`.

### Changed

- Desktop profiles without an OS (`chrome`, `firefox`, `opera`, `brave`) take
  the system koon runs on: Windows on Windows, Linux on Linux and macOS.
  Before, they were always Windows. Add `-windows` to keep the old profile.
  `edge` stays Windows, as Edge has no Linux profile.
- `chrome` without a version is the release Google's updater installs (now
  158), not the newest one koon knows, so it matches what most users run.
- Chrome and Firefox clients move from HTTP/2 to HTTP/3 once a site offers it,
  as the browsers do. Suggested in
  [#16](https://github.com/scrape-hub/koon/pull/16).
- A 0-RTT request the server answers with 425 is sent again after the
  handshake. Suggested in [#16](https://github.com/scrape-hub/koon/pull/16).
- BoringSSL of Chrome 158 (October 2026) instead of November 2025. Fingerprints
  are unchanged.
- HTTP/2 fixes of http2 0.5.20 and h2 up to November 2026, among them a request
  that hung after a stream reset and window lost to padding and cancelled
  streams.
- Chrome 157 and 158, Edge 158 and Brave on Chromium 157 report the full
  versions of their latest releases.
- Rust: DNS-over-HTTPS is always built in, the `doh` feature of koon-core no
  longer does anything.
- `blocked_by` names Cloudflare's block page (error 1020, "Attention Required!
  | Cloudflare") `cloudflare` instead of `block-page`.
- `retries` treat a request with an `Idempotency-Key` or `X-Idempotency-Key`
  header like a GET and repeat it even if the server may already have it.
- Chrome and Edge on Windows and Chrome on Linux send the device client hints
  of a 1920x1080 display at 100 % scaling: pixel ratio 1 and the viewport of a
  new default window (Chrome 929x917 on Windows and 913x887 on Linux, Edge
  921x920), and 32 GB of device memory on Linux too.

### Fixed

- The file `saveSessionToFile` writes (cookies and TLS session secrets) is
  readable by its owner only on Linux and macOS.
- A cookie can no longer set `Domain` to a top-level name that is not on the
  public suffix list (`Domain=corp` from `a.corp`); a Domain equal to the host
  still gives a host-only cookie.
- User name and password in a URL are no longer sent to an HTTP proxy.
- The MITM proxy compares the proxy password in constant time and refuses to
  start without a home directory unless `ca_dir` names where to keep its CA.
- The MITM proxy's error for a listen address that is not loopback is one line;
  it had two line breaks with runs of spaces.
- Python: a body shorter than its Content-Length no longer reads past the data
  that arrived.
- Python and R: a request that was retried had only the rest of the first
  attempt's timeout left for its body. The body now gets the timeout from when
  its head arrived, and a timeout while reading it reports phase `body`.
- A lost DNS packet or a SERVFAIL answer to an HTTPS record lookup is no longer
  remembered for five minutes as "no record".
- Python: errors of async requests are turned into exceptions without waiting
  for the GIL on a worker thread.
- A request on a dead pooled HTTP/1.1 connection that is tried again on another
  one no longer reports a timeout as sent.
- Python adapters: a timeout while connecting raises `ConnectTimeout` in httpx
  and in requests, not `ReadTimeout`.
- Python: a chunked body is no longer allocated by its Content-Length.
- The `CookieParams` documentation said `sameSite` defaults to `Lax`; without
  one the attribute is unspecified.
- A request to an origin whose HTTP/3 handshake is already under way waits for
  that handshake instead of starting a second one, as Chrome does.
- A body with more than five Content-Encoding codings is passed on as it came,
  like curl does. Each coding set up its decoder before the body arrived, so a
  server could use up the memory with one long header.
- `blocked_by` no longer flags a successful answer other than HTML because its
  data quotes a marker, such as a JSON record that mentions `cf_chl_opt` or a
  script of the bot protection itself
  ([#17](https://github.com/scrape-hub/koon/issues/17)). DataDome's JSON that
  points to its captcha still counts, and DataDome's challenges are also
  recognised by their `x-dd-b` header, as DataDome's own script does.
- CORS preflights carry no cookies and store none. Firefox and Safari profiles
  sent the jar's cookies, every profile stored the response's.
- An Alt-Svc header without HTTP/3 withdraws an earlier HTTP/3 offer (RFC 7838).
- A failed direct HTTP/3 connection that falls back to HTTP/1.1 counts toward
  the six connections per origin.
- After an address fails, the next one is tried at once (RFC 8305).
- `blocked_by` recognises eBay's Akamai error page and the verification pages
  of Ticketmaster, Shopify and Friendly Captcha's Friendly Guard (heise.de,
  `javascript`). It no longer flags pages that only mention
  `bm-verify`, small pages with a hidden form but no script, 202 HTML answers
  without a script, or pages with Imperva's `_Incapsula_Resource` script.
- Requests with `Sec-Fetch-Dest: iframe` no longer send `Sec-Fetch-User`.
- Firefox profiles send a caller's `Pragma` and `Cache-Control` on navigations
  where Firefox does.
- Node and R: `setCookies()` and `set_cookies()` reject a `partitionKey` of the
  wrong type also when `partitionKeyOpaque` is set, as Python does.

## [2.2.0] - 2026-11-14

### Added

- Node.js: the request methods (`get()`, `post()` and the other verbs,
  `postMultipart()`, `requestStreaming()`) take a `signal`. An abort stops the
  request, an upload included, and rejects with the signal's reason; during a
  streamed body it drops the rest
  ([#14](https://github.com/scrape-hub/koon/issues/14)).

### Changed

- Node.js: invalid request options reject the returned Promise instead of
  throwing when the method is called.

### Fixed

- An upload over plain `http://` stops as soon as its request is cancelled or
  times out, on Windows too.
- Expired cookies leave the jar when it is read or saved: `cookies()` and
  `saveSession()`/`save_session()` (CLI: `--save-session`) no longer return
  them, and loading a saved session drops them
  ([#15](https://github.com/scrape-hub/koon/issues/15)).
- R: installing from source on Windows works with Rust 1.100 and later.

## [2.1.0] - 2026-11-11

### Added

- Profiles for Chrome 158, Edge 157 and Brave 1.99 (Chromium 157).
- Rust: a response to a redirect the client did not follow carries it in
  `redirect`. Passed back in `RequestOptions::redirect`, the next request goes
  out as the browser's next hop.

### Changed

- Chrome 156 and 157, Opera 139 and Brave 1.97 and 1.98 report the full
  versions of their latest releases in client hints.

### Fixed

- Redirects work as in the browser: a fetch() stays a fetch(), a form
  submission stays one, and Referer, Origin and header order follow the chain.
  This also covers the redirects the httpx and requests adapters follow.
- A POST goes out as a form submission only with a form encoding and the
  browser's navigation Accept, or with your own `Sec-Fetch-Mode: navigate`.
  Otherwise it is a fetch() call, also in the MITM proxy. The docs of
  `koonFetch()` and the adapters explain this
  ([#13](https://github.com/scrape-hub/koon/issues/13)).
- A fetch() to another origin than the page's sends the page's Origin.
- Safari profiles from Safari 18 on (macOS 15.1, iOS 18) put the headers you
  set where Safari does, and add the headers Safari adds itself, for example
  to conditional and Range requests.

## [2.0.0] - 2026-11-04

### Breaking changes

- Python 3.9 and 3.10 are no longer supported; pip installs 1.2.2 there.
- Node: unknown option keys throw `INVALID_ARGUMENT` instead of being ignored.
- A cookie without SameSite keeps none; `cookies()` leaves `sameSite` out for it.

Rust only:

- `Error`, `SameSite` and `BoundaryStyle` are `#[non_exhaustive]`, with the new
  variants `Error::ResponseTooLarge`, `SameSite::Unspecified`,
  `BoundaryStyle::OkHttp4` and `BoundaryStyle::OkHttp5`.
- `Cookie` has a `partition_key` field, `BrowserProfile` a `multipart` field.
- `ServerPaddingTrial` has an `ends_at` field, and `draw` takes the time.
- A request's transport failure is `Error::InPhase`; `Error::phase()`
  gives the phase, `Error::kind()` the error to match on. `code()` and the
  `is_*` checks are no longer `const`.

### Added

- Linux arm64 packages for Node, Python and the CLI.
- Python: free-threaded wheels (3.14t, 3.15t) for Windows and macOS.
- Rust: `Client::boundary_style()`.
- Rust: `koon_core::options`, every option of the bindings and the CLI with its
  kind, default and docs, and the checks they share.
- Node: `Koon.verify()` takes the connection options of `new Koon()`; `ipVersion`
  also takes names such as `"v4"`.
- Python: `verify()` takes the connection options of `Koon`; `ip_version` also
  takes names such as `"v4"`.
- Python: `KoonSync.websocket()`, a blocking `KoonSyncWebSocket`.
- `phase` on errors in Node, Python and R: how far a request got before a
  transport failure, `connect` (nothing sent), `request` or `body`.
- R: `$post_multipart()`, `$request_streaming()`, `$websocket()`,
  `$save_session_to_file()`, `$load_session_from_file()`, `KoonProxy$start()`,
  `koon_verify()` and `koon_blocked_by()`, as in Node and Python.
- Alpine Linux (musl, x64 and arm64) and Windows on arm64 packages for Node,
  Python and the CLI.
- Profiles for Chrome 156 and 157, Firefox 159, Edge 155 and 156, Opera 137 to
  139 and Brave on Chromium 155 and 156 (1.97, 1.98).

### Changed

- Python: one abi3 wheel per platform for Python 3.11 and later.
- Rust: `doh` is a default feature of `koon-core`.
- Building the Node addon from source needs Rust 1.88.
- CLI: the flags of the options and their help come from the bindings' option
  table; `--doh`, `--header-mode` and `--ip-version` take any case and the same
  names, such as `--ip-version v4`.
- Building from source needs neither libclang nor git: BoringSSL's patches
  are applied without git, and its bindings come prebuilt for Linux, macOS and
  Windows on x64 and arm64.
- Chrome 154 and 155 and Opera 136 report the full versions of their latest
  releases in client hints.

### Fixed

**Cookies**

- Cookies without SameSite count as Lax for Chromium profiles, as None for
  Firefox and Safari.
- Third-party cookies follow each browser: Chrome allows them, Firefox
  partitions them, Safari blocks them.
- `Partitioned` cookies (CHIPS) stay with their top-level site, also in imports
  and exports; Safari profiles only in 18.4 and from 26.2.
- Cross-site responses that are no navigation set no `SameSite=Strict` or
  `Lax` cookies.
- Cookies from an IP address host are host-only.
- `load_session()` skips the cookies `set_cookies()` skips.
- R: malformed `set_cookies()` fields raise `koon_invalid_argument`.

**Requests and connections**

- Chromium, Firefox and Safari profiles open at most 6 HTTP/1.1 connections per
  host.
- A request whose response has arrived is not retried.
- `sec-fetch-site` covers the whole redirect chain.
- An IPv4 address is a site of its own.
- Proxy credentials in the URL are percent-decoded.
- Proxy URLs may start with `socks5h://`.
- Chrome profiles no longer join the ended handshake-padding trial.
- The system nameserver for DNS HTTPS records is looked up once per process.
- A client takes about 9 KiB of memory instead of 280 KiB.
- Brave profiles vary Accept-Language by the page's site also when only Origin
  names the page.
- A host's addresses and its DNS HTTPS record are looked up at once, as
  browsers do, not one after the other.
- Idle connections stay pooled as long as the profile's browser keeps them,
  instead of 90 s for every browser.
- OkHttp profiles encode multipart forms as OkHttp does: a UUID as boundary,
  and in OkHttp 4 a Content-Length in every part.

**Responses and errors**

- A streaming response yields no empty chunks.
- An oversized response fails with "Response body exceeded N bytes"; the CLI
  exits with 63.
- A refused WebSocket upgrade fails with `WEBSOCKET_ERROR`.
- A proxy dropping the connection during CONNECT fails with `PROXY_ERROR`.
- `blockedBy`/`blocked_by` reports fewer ordinary pages as blocks.

**Bindings and CLI**

- Node and the CLI on Linux need glibc 2.28 instead of 2.38.
- Node and Python: a `KoonProxy` runs until `shutdown()`.
- Node and Python: a multipart field with both `value` and `fileData` is an
  error.
- Python: a hook waiting for the GIL no longer holds up other requests.
- R: the binary packages include the vignettes.
- CLI: `--timeout` covers the body.
- CLI: `koon --help` no longer claims to pass every bot protection.
- Node: `postMultipart()` and `Koon.verify()` reject unknown option keys too.
- Python: `None` keeps the default for every option, also for
  `follow_redirects`, `retries` and the like, which raised `TypeError`.
- R: `Koon$new(browser = NULL)` keeps the default profile instead of failing.
- R on Windows: Chrome, Edge, Opera, Brave, Samsung and OkHttp profiles put
  AES-GCM before ChaCha20 in TLS 1.3, as the browsers do; the package's
  BoringSSL, built without assembly, put ChaCha20 first.

### Security

- Decompression stops at `max_response_body`, so a decompression bomb no longer
  fills memory.

## [1.2.2] - 2026-11-02

### Fixed

- Node: HTTP/2 and HTTP/3 errors have `err.code` `HTTP2_ERROR` or
  `HTTP3_ERROR`, not napi's `GenericFailure`
  ([#11](https://github.com/scrape-hub/koon/issues/11)).

## [1.2.1] - 2026-11-01

### Added

- `blockedBy(response, body)` in Node and `koon.blocked_by(response, body)`
  in Python name the bot protection that answered, like `blockedBy` on a
  response, for responses whose body you read yourself: from `koonFetch()`,
  streaming requests and the httpx and requests transports
  ([#10](https://github.com/scrape-hub/koon/issues/10)).

### Fixed

- Node: the types of `koonFetch()` used `RequestInfo`, which only the DOM
  library of TypeScript has, so a project without it (and without
  `skipLibCheck`) failed to compile against `index.d.ts`.

### Deprecated

- Python 3.9 and 3.10. The next minor release requires Python 3.11.

## [1.2.0] - 2026-10-30

### Breaking changes

Rust only:

- `CookieParams::partitioned` is now `partition_key` (`Option<PartitionKey>`).
- `Error::Dns` exists without the `doh` feature, so a `match` on `Error`
  without a catch-all arm needs a `Dns` arm.

### Added

- Firefox 158 (`firefox158`) on Windows, macOS, Linux and Android.
- Rust: `language_source` on profiles, how a browser builds its
  Accept-Language.

### Changed

- A host that does not resolve fails with `DNS_ERROR` instead of
  `CONNECTION_FAILED` ([#7](https://github.com/scrape-hub/koon/issues/7)). The
  CLI exits with 6, as curl does. In Rust, `is_connection_error()` includes it.

### Fixed

- `locale` sets the Accept-Language each browser sends for that language
  (for `de-AT`, Chrome sends `de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7`) instead of
  one list for every browser.
- `koonFetch()` respects the client's `followRedirects: false` when a request
  sets no `redirect` mode ([#6](https://github.com/scrape-hub/koon/issues/6)).
- Cookie import keeps cookies a site partitioned under itself, such as
  Cloudflare's `cf_clearance`.
- Cookie import skips a cookie whose `domain` is not a valid host
  ([#8](https://github.com/scrape-hub/koon/issues/8)), and in Node, Python and
  R also one with an empty domain or a path not starting with `/`.
  Internationalized domains are stored as punycode, so their cookies are sent.
- The `setCookies()`/`set_cookies()` docs say that a past `expires` deletes
  the stored cookie ([#9](https://github.com/scrape-hub/koon/issues/9)).

## [1.1.0] - 2026-09-30

### Added

- Responses name the bot protection that answered instead of the page:
  `blockedBy` in Node, `blocked_by` in Python, R and Rust (also as a function
  for streaming responses), in the CLI's `--json` output and in `-v`.

### Fixed

- Python: the project page on PyPI showed `../../README.md` instead of the
  README.

## [1.0.1] - 2026-09-29

### Fixed

- R: `remotes::install_github()` failed. On Windows the package now builds in
  `%LOCALAPPDATA%\koon-r` (`KOON_R_TARGET_DIR` to change).
- R: callbacks failed on R before 4.5 ("koon_run_callback() not found").

### Added

- R: prebuilt packages for Windows and macOS (Apple silicon), no Rust needed.
- Python: `koon.__version__`.

## [1.0.0] - 2026-09-28

This release rebuilds koon's fingerprints against real browser traffic:
Chrome, Firefox, Safari, Edge, Opera, Brave, Samsung Internet and OkHttp are
now reproduced on every layer a server can check: TLS, HTTP/2 frames, QUIC
and HTTP/3, DNS, and the request headers of every kind of request. It also
reworks the Rust API, parts of the bindings, and the file formats.

### Breaking changes

Upgrading from 0.8.1:

- Files written by koon 0.8 are rejected. Export custom profiles again
  (`koon --export-profile`, `exportProfile()`) and reapply your edits, save
  sessions again, and delete the MITM proxy's `koon-ca.pem` and
  `koon-ca-key.pem` so it generates a new CA for you to trust.
- Profile names without an OS now resolve to Windows instead of macOS,
  which was the default from 0.7.0 through 0.8.1. Add `-macos`
  (`chrome-macos`) to keep the old profile. Safari still defaults to macOS.
- `randomize` is removed from all bindings and the CLI.
- Streaming responses in Python and Node now deliver the decoded body by
  default, matching buffered responses and the CLI. Pass `decode=False` /
  `{ decode: false }` for the raw bytes.
- A hook that throws or raises now fails its request with that error;
  previously the error was only logged and the request went on regardless.
  `onRedirect` still follows the redirect unless it returns `false`.
- Node's byte counters (`bytesSent`, `bytesReceived`) are plain `number`
  instead of `BigInt`.
- Python's `Koon` methods now start the request only when awaited, so a
  call made without `await` sends nothing.
- The CLI exits with curl's own exit codes instead of exit code 1 for every
  error.
- The MITM proxy now refuses to bind a non-loopback `listen_addr` unless
  `allow_non_loopback` is set. New `auth` (HTTP Basic) and `max_connections`
  (default 512) options are available in the CLI, Node and Python.
- A failed TLS handshake now fails with `TLS_ERROR` instead of
  `CONNECTION_FAILED`.
- Invalid header names and values now fail the request with
  `INVALID_HEADER` instead of being silently dropped.
- Rust: `send` and `send_streaming`, taking `RequestOptions`, replace the
  `request_with_headers`, `request_with_headers_and_proxy`,
  `request_streaming`, `request_streaming_with_headers` and
  `request_streaming_with_headers_and_proxy` methods.
  `Chrome::version(154, Os::Windows)` replaces per-version constructors
  such as `Chrome::v154_windows()`. Hooks now return `Result`, and
  `ProxyServerConfig.client` replaces its separate `profile` and
  `timeout_secs` fields. The `Quic`, `Http3`, `Proxy`, `InvalidHeader`,
  `Body`, `ConnectionFailed`, `Protocol`, `Config`, `InvalidArgument` and
  `Dns` variants of `Error` now carry a `(message, source)` pair and expose
  the cause through `source()` (`Display` is unchanged). Some profile
  fields and API types were renamed or given different types.

### Added

#### Browsers and versions

- **Chrome** 153 to 155, **Firefox** 155 to 157, **Edge** 152 to 154 and
  **Opera** 135 and 136, plus **Safari** 15.6, 16.1, 16.6, 17.6, 18.0 to
  18.6, 26.0 and 27.0: profiles for the current stable release of each, on
  every platform it ships on.
- **Brave** (`brave153`, `brave154`, covering Brave 1.95 and 1.96) on
  Windows, macOS, Linux and Android: Chrome's TLS and HTTP/2 fingerprint
  without the trust_anchors extension, plus Brave's own `sec-gpc` header,
  reduced client hints and per-site Accept-Language.
- **Samsung Internet** 29 and 30 (`samsung`, Chromium 136 and 143) on
  Android, with the device values of a real Galaxy phone; no zstd, no
  HTTP/3.
- **Opera for Android** 102 (`opera-mobile`) and **Edge for Android** 131 to
  154 (`edge-mobile`), plus Android profiles for Chrome Mobile, Firefox
  Mobile (which report the device's actual Android release in their
  User-Agent) and OkHttp 4 and 5.

koon now ships 357 profiles in total. List them with `koon --list-browsers`
or `browsers()` in the bindings.

#### Fingerprint fidelity

- **TLS**: Chromium 152 and later fills the trust_anchors extension with
  the IDs of the Chrome Root Store its release ships, and puts a GREASE
  value first in its signature algorithms. Chrome 151 and later also runs
  Google's server-padding field trial: about 6% of clients, chosen once
  per client, ask the server to pad its own handshake. koon enrolls the
  same way, and `server_padding` pins the group instead of leaving it to
  chance.
- **HTTP/2**, frame by frame: stream IDs, HEADERS priorities, window
  updates, each browser's HPACK encoder, TLS record layout, PING timing
  and how the connection closes, all per browser family.
- **HTTP/3 and QUIC**: koon's QUIC and HTTP/3 implementation reproduces
  Chrome's, Firefox's and Safari's QUIC stacks, including the ClientHello,
  transport parameters, packet layout, ACK timing, 0-RTT and QUIC
  version 2 (Firefox 155 and later), SETTINGS, QPACK and header rules. The
  QUIC JA4 matches the real browsers', on both a full and a resumed
  handshake.
- **Safari** now follows three network-stack generations instead of the
  Safari version number: Sonoma (macOS 12 through 15.0, iOS 16 and 17),
  Sequoia (macOS 15.1 and later, iOS 18), and Tahoe (macOS 26 and 27,
  iOS 26 and 27). Each profile reproduces the generation its actual OS
  release ships, HTTP/3 included from macOS 13 and iOS 17 on (macOS 12 has
  none). `SETTINGS_ENABLE_PUSH` still varies within Sonoma: macOS 14,
  macOS 15.0 and iOS 17 send it explicitly with a value of 0, while
  macOS 12, macOS 13 and iOS 16.x send no such setting at all.
- **HTTP/3 discovery from DNS**: like real browsers, koon now queries the
  target's DNS HTTPS record before the first connection (over plain DNS or
  DoH) and goes straight to QUIC when it lists `h3`. Previously the first
  request to a host always went over TCP. Real ECH now comes from the same
  record, over both TCP and QUIC; Safari and OkHttp still send no ECH,
  matching the real clients.
- **WebSockets** can now open over HTTP/2 (RFC 8441), the way Chrome, Edge,
  Opera, Firefox and Safari 26 and later do it; OkHttp and older Safari
  versions still use HTTP/1.1.
- **Request headers** now follow each browser's order and casing per kind
  of request (navigation, form post, fetch, subresource, WebSocket, plain
  `http://`), including where cookies, Referer, Origin and your own
  headers land.
- **Client hints**: Chromium browsers now send the device hints (memory,
  pixel ratio, viewport) and network hints of real devices when an origin
  asks for them, via ALPS, `Accept-CH` or `Critical-CH`. They are cached
  per origin, up to 10,000 entries, with the least recently used evicted
  first.

#### Features

- **`koon verify`** checks that your installed koon still produces the
  real browsers' fingerprints, by connecting to tls.browserleaks.com and
  quic.browserleaks.com and comparing JA4, JA3N, JA3 and the Akamai HTTP/2
  fingerprint (it works through a proxy too, and exits with code 20 on a
  mismatch). The same check is available as `verify()` in Python and Node,
  and as `koon_core::verify` in Rust.
- **Drop-in adapters** add koon's fingerprint to existing code with a
  one-line change: `koon.httpx.KoonTransport` and `AsyncKoonTransport` for
  httpx, `koon.requests.Session` and `KoonAdapter` for requests, and
  `koonFetch()` for Node's fetch API.
- **HTTPS proxies**: an `https://` proxy URL now speaks TLS to the proxy,
  instead of sending the CONNECT request and its credentials in plain
  text as 0.8.1 did. `proxy_ca_certs` and `ignore_proxy_tls_errors` are
  available in every binding, `--proxy-cacert` and
  `--ignore-proxy-tls-errors` in the CLI.
- **Per-request options** ([#4](https://github.com/scrape-hub/koon/issues/4)):
  override headers, proxy, timeout, redirects and hooks for a single call
  instead of the whole client (`send`/`send_streaming` with
  `RequestOptions` in Rust).
- **Request headers on the response** ([#2](https://github.com/scrape-hub/koon/issues/2)):
  `request_headers`/`requestHeaders` on a response shows exactly what was
  sent for the final request, as it went on the wire.
- **`max_response_body`** caps a decompressed response body at 100 MiB by
  default, so an unbounded or malicious response, including a
  decompression bomb, fails the request with `Error::Body` instead of
  filling memory. Set it to `0` to disable the cap: `--max-response-body`
  (CLI), `maxResponseBody` (Node), `max_response_body` (Python and R).
- **`server_padding`** pins the group of Chrome, Edge and Opera 151+'s
  `PqcBandwidthExperiment` server-padding trial (`none`, or a byte count)
  instead of letting koon draw one per client: `--server-padding` in the
  CLI (shared with `koon verify`), `serverPadding` in Node,
  `server_padding` in Python and R.
- **Cookie import and export** ([#5](https://github.com/scrape-hub/koon/issues/5)):
  `set_cookies()`/`cookies()` read and write cookies in Playwright/CDP
  format, validated the way a browser validates them. Contributed by
  @privatenumber.
- **Plain `http://` URLs** ([#3](https://github.com/scrape-hub/koon/issues/3))
  now send the header set browsers use for insecure origins, and `ws://`
  WebSockets are supported too.
- **Streaming** request bodies no longer need to be buffered in memory
  (`Body::stream`; the CLI streams `-d @file` from disk). `KoonSync`
  supports streaming as well, and a streaming response can be released
  before it finishes.
- **`shutdown()`** ends HTTP/3 connections the way a browser does when it
  quits.
- **`resolve`** pins a hostname to a fixed address, like curl's
  `--resolve`.
- **`SSLKEYLOGFILE`** is now supported for TCP, QUIC and DoH connections,
  for decrypting traffic in Wireshark.
- **Profile API**: `version(major, Os)` constructors, public `Os` and
  `Browser` enums, `BrowserProfile::names()` and `ContentDecoder`.
  `koon_core::ConnectionOptions` assembles a client's proxy, DoH, locale,
  retry and TLS settings into one struct, shared by the CLI and every
  binding.
- **Bindings**: Node gets `Koon.browsers()`, header pairs and `Headers`
  objects, and async-iterable streaming responses. Python gets
  `koon.browsers()`, context managers, `py.typed`, picklable errors and
  `KoonInvalidArgument`. R gets `$close()`, `$shutdown()`, classed
  conditions and a testthat suite. The npm packages, Python wheels and
  GitHub Release now ship third-party license notices.
- **CLI**: new `-F`/`--form`, `-I`/`--head`, `-i`/`--include` and
  `-f`/`--fail` flags. curl's `-L`, `-s`, `-S` and `--compressed` are
  accepted without changing behavior, so a curl command line copied as is
  still runs.

### Changed

- **Default OS**: profile names without an OS now resolve to Windows
  rather than macOS, since it is the more common desktop platform. Safari
  still defaults to macOS, and mobile browsers to Android or iOS.
- **Rust API**: streaming responses now follow redirects and apply
  backpressure, and `HttpResponse::text()` returns a `Cow<str>`. Hooks
  return `Result`, and a hook's error fails the request without a retry.
  See Breaking changes for the renamed methods and the new `Error`
  variants.
- **Profile JSON**: an unknown or misspelled field now fails with that
  field's name instead of being silently ignored. `danger_accept_invalid_certs`
  is no longer read from JSON, so a shared profile file can no longer
  disable certificate verification.
- **Certificate verification** now uses one root store for every profile:
  Mozilla's roots plus every trust anchor of the embedded Chrome Root
  Stores.
- **Connection behavior now matches Chrome**: parallel requests to the
  same origin share one new HTTP/2 or HTTP/3 connection, QUIC races TCP
  instead of always going first, a broken HTTP/3 alternative backs off and
  recovers on its own, and DNS results are cached for 60 seconds.
- **OkHttp** profiles are now `okhttp/5.5.0` and `okhttp/4.12.0`, with the
  headers, HTTP/2 behavior and ClientHello of OkHttp running on Android 14
  and later.
- **MITM proxy**: `ProxyServerConfig.client` now takes every connection
  option. Its default `Impersonate` mode forwards the client's own request
  headers, so cookies, auth headers and form posts work as expected, and
  request and response bodies stream instead of being buffered.
- **Errors**: new codes `PROTOCOL_ERROR`, `BODY_ERROR`,
  `COOKIE_JAR_DISABLED`, `INVALID_COOKIE`, `INVALID_ARGUMENT` and
  `HOOK_ERROR`. Non-ASCII header values are now allowed.
- **Performance**: BoringSSL now builds fully optimized on every platform,
  cutting the CPU time of a Windows TLS 1.3 handshake from 3.7 ms to
  1.1 ms (release builds use `opt-level = 3`). Response bodies are copied
  less, and large ones are decoded off the async runtime; a QUIC
  connection to an ECH-supporting origin now reuses the client's shared
  TLS context instead of rebuilding one.
- **Bindings**: Node uses plain `number` byte counters, stable
  `headers`/`body` objects, fractional timeouts and stricter argument
  checks. Python's `Koon` methods are coroutines, `KoonSync` is now a
  native implementation that releases the GIL, works inside a running
  event loop and responds to Ctrl+C, and timeouts accept floats. R's
  `timeout = 0` now means no timeout, timeouts accept fractions, and
  `koon_browsers()` returns full profile names. The CLI uses curl's exit
  codes, `--timeout` takes fractions, `-o` writes the file as the body
  arrives, and `-v` masks proxy credentials in its output.
- **R install from GitHub**: the package now ships its `Cargo.lock`, so
  `remotes::install_github()` builds with the dependency versions koon was
  tested with instead of whatever is newest at install time.

### Removed

- **`randomize`** is gone: it produced fingerprints no real browser sends,
  which made clients using it easier to single out, not harder.
- **Files from koon 0.8**: profile JSON, session files and MITM CA
  certificates written by 0.8 are rejected, with an error that says what
  to do instead.
- **Rust**: the per-version profile constructors such as `v154_windows()`,
  `latest_android()`, `latest_ios()`, `OkHttp::v4()` and `v5()`, the
  `request_with_headers`, `request_with_headers_and_proxy`,
  `request_streaming`, `request_streaming_with_headers` and
  `request_streaming_with_headers_and_proxy` methods, `AlpsProtocol`, a few
  `QuicConfig` fields the stack now decides on its own, and internal types
  that are no longer public (`TlsConnector`, `SessionCache`,
  `Multipart::content_type()`).
- **`CertAuthority`** is now crate-internal: everything a caller could do
  with the MITM proxy's CA is available through `ProxyServer` instead
  (`ca_cert_path()`, `ca_cert_pem()`).

### Security

- **Multipart header injection**: field names and filenames passed to
  `Multipart`/`post_multipart()` are now escaped before they go into the
  `Content-Disposition` header. Before this fix, CR, LF and `"` went
  through unescaped, so a caller-controlled name or filename (for example,
  a user's uploaded filename) could inject extra part headers into the
  request body. This affected every released version through 0.8.1.
- **DNS-over-HTTPS responses** are now capped at a DNS message's maximum
  size and read under a single timeout, so a misbehaving DoH server can no
  longer hang a lookup or grow memory without limit.

### Fixed

- **Chrome 152** lacked the trust_anchors extension, so its JA4 was wrong.
- **Firefox's ClientHello** had several mismatches, now fixed: `server_name`
  was out of place in the pinned extension order, which produced the wrong
  JA3 for every request to a hostname; resumed handshakes still sent
  `session_ticket`; it offered two key shares instead of three; ECH GREASE
  used BoringSSL's shape instead of NSS's; and Firefox 154 still offered
  cipher `0xc00a`. Its QUIC ClientHello no longer repeats the ffdhe groups
  from the TCP one.
- **OkHttp's ClientHello** used values from another TLS library; it now
  sends OkHttp's own (no 3DES, `psk_key_exchange_modes`, TLS 1.3
  resumption, and each version's own cipher order).
- **Firefox 147 and later** now weights Accept-Language in 0.1 steps,
  matching real Firefox.
- **Safari on iOS 26** reports the frozen OS version real Safari sends
  (`18_6` or `18_7`) instead of the actual iOS version.
- **Request headers**: fixed the header order for each browser; POSTs and
  other unsafe methods are now sent as a fetch() request with an Origin
  header; a GET with a non-HTML `Accept` header is now treated as a
  fetch() too; `sec-fetch-site` is now derived correctly from Referer and
  Origin; and HTTP/1.1 header casing was corrected.
- **Safari before fetch metadata** (`safari156`, `safari160`, `safari161`,
  covering macOS 12/13 and iOS 16.0/16.1) wrongly sent the
  macOS-14-and-later header order and `Sec-Fetch-*` headers on
  subresources, fetch(), form posts and its WebSocket handshake, even
  though these releases never send fetch metadata. A fetch()/XHR request
  without an explicit `Accept` header also kept the navigation's
  `text/html` instead of `*/*`.
- **WebSocket handshakes** now follow the browser's own (Origin, cookies,
  fetch metadata); sending and receiving no longer block each other, and
  the socket closes properly on the server's Close frame.
- **Multipart and content decoding**: the multipart body now uses the
  browser's boundary format, and decoding now handles empty encoded
  bodies, stacked and upper-case encodings, truncated bodies and both
  `deflate` variants correctly.
- **Retries** no longer repeat a request that may already have been
  processed. A POST partway through a redirect chain used to be resent;
  retries now work correctly per redirect hop.
- **Timeouts** now cover the whole request, including the TLS handshake,
  the proxy connection and the body.
- **Redirects** now follow the Fetch Standard.
- **Proxy and ECH**: a retry after an ECH failure could bypass the proxy,
  and DoH/ECH lookups ran from the local IP even when a proxy was
  configured. A host's ECH config also lived in one shared, per-client map
  rather than following the connection, so two connections to the same
  host starting close together could race on or clear each other's entry;
  each connection now carries its own.
- **Connections**: TLS session tickets are now scoped to origin and proxy
  (previously one ticket was shared across an entire proxy rotation);
  Happy Eyeballs now tries all resolved addresses; `local_address` and
  `ip_version` had several fixes; and a dead pooled connection is now
  detected before it is reused.
- **HTTP/3**: Chromium 150 and later profiles could not set up an HTTP/3
  connection at all. Also fixed: bodies truncated by an empty DATA frame
  (seen from Cloudflare), 1xx responses, IPv6, `local_address` and
  `danger_accept_invalid_certs` over QUIC, a roughly 1-second handshake
  delay on Windows, and lost first packets on small-MTU paths.
- **Cookie jar**: fixed public-suffix and prefix checks, date formats and
  RFC 6265bis parsing; a manual `Cookie` header is now merged with the jar.
- **Profile names**: an unsupported browser/OS combination used to
  silently fall back to a macOS profile; it now fails with an error.
- **`tlsResumed`** ([#1](https://github.com/scrape-hub/koon/issues/1)) now
  reports the connection that actually carried the request.
- **MITM proxy**: fixed long hostnames and IP literals, pipelining,
  session resumption, and certificates that strict verifiers accept. A
  stalled client socket no longer blocks a connection forever, unbounded
  connections now time out and are capped by `max_connections`, and the
  leaf-certificate cache evicts the least recently used entry, not an
  arbitrary one, once it reaches its 10,000-host limit.
- **Bindings**: Node's `ws.receive()` used to block `send()`. Python's
  `bytes_received` was always 0. R had fixes to error handling, interrupts
  and binary bodies, and previously failed to install on Linux and macOS
  without the OpenSSL development files. The CLI used to abort on binary
  output to the Windows console.

## Earlier versions

Versions 0.4.4 to 0.8.1 were released as 0.x on PyPI and npm. 1.0.0 replaces
them; the breaking changes above list everything needed to upgrade from
0.8.1.
