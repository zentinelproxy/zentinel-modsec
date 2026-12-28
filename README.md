<p align="center">
  <a href="https://zentinelproxy.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/zentinelproxy/design/main/marks/readme/zentinel-modsec-dark.webp">
      <img alt="Zentinel ModSecurity engine: The OWASP rule set without C." src="https://raw.githubusercontent.com/zentinelproxy/design/main/marks/readme/zentinel-modsec-light.webp">
    </picture>
  </a>
</p>

<h3 align="center">ModSecurity engine in Rust</h3>

<p align="center">A pure Rust ModSecurity (SecLang) rule engine that runs the OWASP Core Rule Set, for Rust applications that want a WAF without libmodsecurity.</p>

<p align="center">
  <a href="https://github.com/zentinelproxy/zentinel-modsec/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zentinelproxy/zentinel-modsec/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-9b4d8a?style=flat&labelColor=1f161e">
  <img alt="Rust 1.94.1+" src="https://img.shields.io/badge/rust-1.94.1%2B-f68d31?style=flat&labelColor=1f161e&logo=rust&logoColor=white">
</p>

<p align="center">
  <a href="https://docs.rs/zentinel-modsec">API reference</a> &middot;
  <a href="https://docs.zentinelproxy.io">Docs</a> &middot;
  <a href="https://github.com/zentinelproxy">All repositories</a>
</p>

`zentinel-modsec` parses ModSecurity `.conf` rule files and evaluates them
against requests and responses, with no C or C++ dependency and no FFI
(`#![deny(unsafe_code)]`). SQL injection and XSS detection (`@detectSQLi`,
`@detectXSS`) are a pure Rust port of libinjection v4.0.2, the version
ModSecurity v3 uses, with the same verdicts. CRS compatibility is
reported as a number, not asserted: CI runs the CRS regression corpus on every
push and fails if the pass count changes (see [CRS conformance](#crs-conformance)).

It is the engine behind Zentinel's
[ZentinelSec agent](https://registry.zentinelproxy.io/zentinelsec/). The
[ModSecurity agent](https://github.com/zentinelproxy/zentinel-agent-modsec) is
a different thing: it wraps the C++ libmodsecurity.

## Quick start

```toml
[dependencies]
zentinel-modsec = "0.13"
```

```rust
use zentinel_modsec::ModSecurity;

fn main() -> zentinel_modsec::Result<()> {
    // Compile rules once; reuse the engine for every request.
    let modsec = ModSecurity::from_string(r#"
        SecRuleEngine On
        SecRule REQUEST_URI "@contains /admin" \
            "id:1,phase:1,deny,status:403,msg:'Admin access blocked'"
    "#)?;

    let mut tx = modsec.new_transaction();
    tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")?;
    tx.add_request_header("Host", "example.com")?;
    tx.process_request_headers()?; // runs phase 1

    if let Some(i) = tx.intervention() {
        println!("blocked: status={}, rules={:?}", i.status, i.rule_ids);
    }
    Ok(())
}
```

## Install

As a library, from crates.io: `cargo add zentinel-modsec`. For a profile-guided release of your WAF, see [PGO for applications that embed the engine](docs/pgo.md).

The crate also builds a small CLI for checking rule files:

```bash
cargo install zentinel-modsec

zentinel-modsec check -r rules.conf                 # parse, print the rule count
zentinel-modsec dump  -r rules.conf                 # list rule IDs by phase
zentinel-modsec test  -r rules.conf -u "/search?q=' OR 1=1--" -b ''
```

`test` runs phase 2 only when a body is given, so pass `-b ''` to evaluate
phase-2 rules (which is where most CRS rules live) on a request without a body.

## Usage

### Phases

Each `process_*` call runs one ModSecurity phase. Rules marked `phase:2` (all
argument and body rules, including the CRS SQLi and XSS rules) only run when
you call `process_request_body()`, even for a `GET` with no body:

```rust
let modsec = ModSecurity::from_string(r#"
    SecRuleEngine On
    SecRule ARGS "@detectSQLi" \
        "id:942100,phase:2,deny,status:403,msg:'SQL injection'"
"#)?;

let mut tx = modsec.new_transaction();
tx.process_uri("/search?q=' OR 1=1--", "GET", "HTTP/1.1")?;
tx.process_request_headers()?; // phase 1: no intervention yet
tx.process_request_body()?;    // phase 2: the rule runs here
assert!(tx.has_intervention());
```

Request bodies need `SecRequestBodyAccess On`; feed them with
`append_request_body()` before `process_request_body()`. Response phases are
`process_response_headers()` and `process_response_body()`.

Always pair `SecRequestBodyLimit` or `SecResponseBodyLimit` with its corresponding
`LimitAction Reject` (or `ProcessPartial`). Without an action, an overflowing
chunk is discarded without an intervention. If the entire request body is
appended in one call, an over-limit body is not inspected at all and the limit
alone does not block the request. Check `intervention()` after each append.

Body access `Off` now disables inspection, and `SecResponseBodyMimeType` restricts
response inspection to the listed media types. These previously ignored settings
can reduce inspection in existing configurations after upgrading. MIME matching
is exact and case-insensitive, ignoring parameters such as `; charset=utf-8`.


### Detection only and anomaly scoring

Under `SecRuleEngine DetectionOnly` rules match but never intervene;
`tx.matched_rules()` lists what matched. `setvar` on `TX` works as in CRS, and
`tx.anomaly_score()` returns the accumulated score:

```rust
let modsec = ModSecurity::from_string(r#"
    SecRuleEngine On
    SecRule REQUEST_URI "@contains /admin" \
        "id:1,phase:1,pass,setvar:'TX.anomaly_score=+5'"
    SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" \
        "id:2,phase:1,pass,setvar:'TX.anomaly_score=+10'"
    SecRule TX:anomaly_score "@ge 10" \
        "id:100,phase:1,deny,status:403,msg:'Anomaly score exceeded'"
"#)?;
// a request to /admin with User-Agent sqlmap/1.0 scores 15 and is denied
```

### Loading the OWASP CRS

```bash
git clone https://github.com/coreruleset/coreruleset /etc/modsecurity/crs
cp /etc/modsecurity/crs/crs-setup.conf.example /etc/modsecurity/crs/crs-setup.conf
cat > /etc/modsecurity/main.conf <<'EOF'
Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/rules/*.conf
EOF
```

```rust
let modsec = zentinel_modsec::ModSecurity::from_file("/etc/modsecurity/main.conf")?;
println!("loaded {} rules", modsec.rule_count());
```

`ModSecurity` is `Send + Sync`: build it once, share it behind an `Arc`, and
create one `Transaction` per request. The API is synchronous, so it can be
called from any async runtime. A minimal Axum middleware:

```rust
async fn waf(
    State(modsec): State<Arc<ModSecurity>>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let mut tx = modsec.new_transaction();
    let uri = request.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    tx.process_uri(uri, request.method().as_str(), "HTTP/1.1")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    for (name, value) in request.headers() {
        if let Ok(v) = value.to_str() {
            let _ = tx.add_request_header(name.as_str(), v);
        }
    }
    tx.process_request_headers().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Phase 2 (arguments; add the body first if you inspect bodies).
    tx.process_request_body().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if let Some(i) = tx.intervention() {
        return Err(StatusCode::from_u16(i.status).unwrap_or(StatusCode::FORBIDDEN));
    }
    Ok(next.run(request).await)
}
```

## What is supported

**Directives:** `SecRule`, `SecAction`, `SecMarker`, `SecRuleEngine`,
`SecDefaultAction`, `SecRuleRemoveById`, `SecRuleRemoveByTag`,
`SecRuleRemoveByMsg`, `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag`,
`SecRuleUpdateTargetByMsg`, `SecRuleUpdateActionById`, `SecComponentSignature`,
`SecRequestBodyAccess`, `SecResponseBodyAccess`, `SecRequestBodyLimit`,
`SecResponseBodyLimit`, `SecRequestBodyLimitAction`, `SecResponseBodyLimitAction`,
`SecResponseBodyMimeType`, `SecResponseBodyMimeTypesClear`, `SecUnicodeMapFile`, `Include`. Other directives, including
`SecRequestBodyNoFilesLimit`, are logged and skipped.

A relative `Include` is tried as given, relative to the working directory, and
then beside the declaring file, as in ModSecurity v3. A glob with no matches is
allowed, and a match that cannot be read, such as a dangling symlink, is
skipped with a warning. Includes may nest up to 100 levels deep, and a file
that includes itself, directly or through other files, is an error. If a parse
fails, the parser retains the configuration it held before the call.

**Changed in 0.7.0:** an `Include` of a literal path that does not exist is
now a load error. It used to be skipped silently. [`CHANGELOG.md`](CHANGELOG.md)
lists the other changes in 0.7.0.

**Operators:** `@rx`, `@pm`, `@pmf`, `@pmFromFile`, `@contains`, `@beginsWith`,
`@endsWith`, `@streq`, `@within`, `@eq`, `@ne`, `@gt`, `@ge`, `@lt`, `@le`,
`@detectSQLi`, `@detectXSS`, `@ipMatch`, `@ipMatchFromFile`,
`@validateUrlEncoding`, `@validateUtf8Encoding`, `@validateByteRange`,
`@verifyCC`, `@verifySSN`, `@verifyCPF`, `@unconditionalMatch`, `@noMatch`,
`@containsWord`. `@strmatch` is approximated by `@contains`.

These parse but **never match**: `@validateHash`, `@validateDTD`,
`@validateSchema`, `@rbl`, `@geoLookup`, `@gsbLookup`, `@inspectFile`,
`@fuzzyHash`, `@rsub`. A rule that depends on one of them is inert.

**Transformations:** `lowercase`, `uppercase`, `urlDecode`, `urlDecodeUni`,
`urlEncode`, `base64Decode`, `base64DecodeExt`, `base64Encode`, `hexDecode`,
`hexEncode`, `sqlHexDecode`, `htmlEntityDecode`, `jsDecode`, `cssDecode`,
`escapeSeqDecode`, `utf8toUnicode`, `removeWhitespace`, `compressWhitespace`,
`removeNulls`, `replaceNulls`, `trim`, `trimLeft`, `trimRight`,
`normalizePath`, `normalizePathWin`, `removeComments`, `removeCommentsChar`,
`replaceComments`, `cmdLine`, `md5`, `sha1`, `sha256`, `length`, `parityZero7bit`,
`none`.

**Body processors:** URL-encoded forms, multipart (including
`MULTIPART_PART_HEADERS`, `MULTIPART_NAME`, `MULTIPART_FILENAME`,
`MULTIPART_FILENAME_CHARSET`, `MULTIPART_FILENAME_LANGUAGE`,
`MULTIPART_STRICT_ERROR` and the other `MULTIPART_*` flags), JSON and XML.
XML is read with `quick-xml`, which does not expand entities. XPath is not
supported: `XML:/*` and `XML://@*` (every `XML:` target in stock CRS)
resolve against the flattened body, and richer XPath expressions are reported
when the rules load.

**Transaction and uploads:** `UNIQUE_ID` is generated for each transaction
(`Transaction::set_unique_id` replaces it with the application's own request
ID). `FILES_SIZES` and `FILES_COMBINED_SIZE` are measured in bytes by the
multipart processor. `REQUEST_BODY` always holds the raw body, whichever
processor ran, so `ctl:forceRequestBodyVariable` is accepted and has nothing
left to do.

**Warnings when the rules load:** what the engine accepts but cannot honour
loads anyway and is reported once, through
[`tracing`](https://docs.rs/tracing) at `WARN`. That covers a `ctl:` control
it does not implement, with the number of rules using it (for example
`ctl:responseBodyAccess`, `ctl:requestBodyLimit` and `ctl:responseBodyLimit`,
which ModSecurity v3 does not have either); a `setvar` outside `TX`; an XPath
expression richer than `XML:/*` and `XML://@*`; a rule that can never match;
and an unknown directive. The crate does not install a subscriber, so these
are dropped unless the application sets one up, for example with
`tracing_subscriber::fmt::init()`.

## CRS conformance

The OWASP CRS ships a regression suite of request/expectation pairs, each
naming the rule IDs that must, or must not, appear in the log for a request.
`tests/crs_conformance.rs` runs that corpus against this engine, and the CI
`OWASP CRS conformance` job fails if the pass count differs from
`MIN_PASSING` in either direction.

| | |
|---|---|
| Corpus | CRS `main` (4.31.0-dev), pinned commit in `.github/workflows/ci.yml` |
| Passing | **5,064 of 5,184 runnable cases (97.7%)** (`MIN_PASSING`) |

```bash
mkdir -p test-rules
git clone https://github.com/coreruleset/coreruleset.git test-rules/crs
git -C test-rules/crs checkout 30cb436   # the commit CI pins
cp test-rules/crs/crs-setup.conf.example test-rules/crs/crs-setup.conf
cargo test --release --test crs_conformance -- --nocapture
```

Against another CRS checkout the count differs from CI.

### What that number does and does not tell you

The corpus runs in the configuration CRS documents for it: `DetectionOnly` at
paranoia level 4. In that mode `block` never blocks, the paranoia gates never
fire, and the anomaly score never reaches rule 949110. It measures whether
individual rules **match**, not whether the WAF **decides** correctly.

That distinction is not academic. A set of defects that made a stock CRS
deployment deny every request, `GET /` included
([#29](https://github.com/zentinelproxy/zentinel-modsec/issues/29)), moved
this number by 23 cases, because none of the machinery they broke runs in this
configuration. `stock_crs_blocks_attacks_and_passes_ordinary_traffic` in the
same file covers the other half: real blocking mode, default paranoia,
asserting the decision for ordinary requests and for attacks. Neither
substitutes for the other.

| | corpus |
|---|---|
| Before the 2026 evaluation fixes | 4,080 |
| Stock CRS evaluation: `skipAfter` in phase 2+, `TX` key case, `block` semantics, `REQUEST_LINE` ([#29](https://github.com/zentinelproxy/zentinel-modsec/issues/29)) | 4,103 |
| `+` decoded as a space in form arguments ([#34](https://github.com/zentinelproxy/zentinel-modsec/issues/34)) | 4,228 |
| Form parameter with no `=` kept rather than dropped ([#38](https://github.com/zentinelproxy/zentinel-modsec/issues/38)) | 4,541 |
| `t:cmdLine` completed ([#31](https://github.com/zentinelproxy/zentinel-modsec/issues/31)) | 4,608 |
| Later fixes, 0.5.0 (`setvar`/`t:`/`ctl:` accumulate, CRLF rule files) | 4,806 |
| Every chain link's `setvar` runs, captures fill `TX:0`..`TX:9`, collections iterate in insertion order, 0.6.0 ([#52](https://github.com/zentinelproxy/zentinel-modsec/pull/52), [#55](https://github.com/zentinelproxy/zentinel-modsec/pull/55)) | 4,900 |
| `t:normalizePathWin` emits forward slashes ([#70](https://github.com/zentinelproxy/zentinel-modsec/pull/70)) | 4,944 |
| `t:urlDecodeUni` folds full-width ASCII, `t:utf8toUnicode` encodes non-ASCII ([#71](https://github.com/zentinelproxy/zentinel-modsec/pull/71), [#72](https://github.com/zentinelproxy/zentinel-modsec/pull/72)) | 4,947 |
| `ctl:ruleRemoveByTag`, `ctl:ruleRemoveTargetByTag`, `UNIQUE_ID`, 0.7.0 ([#67](https://github.com/zentinelproxy/zentinel-modsec/pull/67)) | 4,949 |
| `@detectSQLi` ported from libinjection rather than approximated ([#84](https://github.com/zentinelproxy/zentinel-modsec/issues/84)) | 4,952 |
| Regex key selections compare keys case-insensitively, as in v3, 0.8.0 ([#83](https://github.com/zentinelproxy/zentinel-modsec/pull/83)) | 4,969 |
| `@detectXSS` ported from libinjection rather than approximated | 4,971 |
| `multiMatch` runs the operator at every transformation stage | 4,975 |
| `t:normalizePath`, `t:normalizePathWin` and `t:escapeSeqDecode` ported from v3 | 4,978 |
| Macros expand any variable (`%{ARGS._method}`, `%{REQUEST_METHOD}`) | 4,979 |
| Bytes that are not UTF-8 kept for `@validateUtf8Encoding` | 4,983 |
| `t:urlDecode` and `t:urlDecodeUni` decode `+` and bytes that are not UTF-8 as v3 | 5,001 |
| `REQUEST_FILENAME`, `REQUEST_BASENAME`, `REQUEST_URI` URI-decoded, as v3 sets them | 5,029 |
| `@rx` matches bytes with DOTALL, as PCRE without UTF | 5,043 |
| Multipart processor follows v3, with `MULTIPART_STRICT_ERROR` and the `MULTIPART_*` flags | 5,060 |
| `SecUnicodeMapFile` maps `%uXXXX` in `t:urlDecodeUni` ([#176](https://github.com/zentinelproxy/zentinel-modsec/issues/176)) | 5,063 |
| `REQBODY_PROCESSOR` set before phase 1 ([#200](https://github.com/zentinelproxy/zentinel-modsec/issues/200)) | 5,064 |

Two of those were bypasses: the `+` encoding and the missing `=` each let a
payload reach the application while the engine inspected nothing.

## Performance

Measured with criterion in `benches/libmodsec_compare.rs` on 0.8.0: both
engines run the same rules and the same requests, single thread, on an Apple
M4 (16 GB) with libmodsecurity 3.0.16 from Homebrew. Before anything is timed,
each engine must block the attack inputs and pass the clean ones, so neither
side can be measuring an empty hot path. Absolute numbers depend on hardware;
the ratios are the point.

**Full OWASP CRS 4.25.0** (698 rules; connection, headers, body and logging;
median of three runs):

| Request | zentinel-modsec | libmodsecurity 3 (C++) |
|---|---|---|
| `GET` with a query | 106 µs | 345 µs |
| Form `POST` | 132 µs | 424 µs |
| JSON `POST` | 146 µs | 446 µs |

**A few rules** (request phases 1 and 2):

| Benchmark | zentinel-modsec | libmodsecurity 3 (C++) |
|---|---|---|
| Clean request | 0.61 µs | 5.76 µs |
| SQLi in the query | 1.98 µs | 15.21 µs |
| SQLi in a form body | 1.93 µs | 12.31 µs |
| Parsing one complex rule | 10.69 µs | 10.04 µs |

The full CRS is the number to plan with: most of a request's time goes into
evaluating several hundred rules, which both engines have to do, so the lead
is about 3x rather than the 6-9x of a small ruleset. Parsing is a one-off cost
at load and is no faster than libmodsecurity's.

Reproduce with `cargo bench --features libmodsec-compare` (needs
libmodsecurity installed; set `CRS_BENCH_DIR` to a CRS v4.25.0 checkout for
the full-CRS group, see `benches/README.md`); `cargo bench` alone runs the
engine's own benches. An earlier version of this table claimed 10-30x; that
benchmark never reached the phase-2 detection rule on either engine
([#15](https://github.com/zentinelproxy/zentinel-modsec/issues/15)).

## Development

```bash
cargo build
SKIP_CRS_CONFORMANCE=1 cargo test --all-targets   # unit and integration tests
cargo test --release --test crs_conformance        # needs test-rules/crs, see above
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
```

Minimum Rust: 1.94.1 (`rust-version` in `Cargo.toml`).

## Related

- [`docs/`](docs/): [architecture](docs/architecture.md), [CRS conformance](docs/conformance.md) (running the gate, reading a count change, bumping CRS) and [ModSecurity v3 compatibility](docs/v3-compatibility.md) (known divergences and gaps)
- [`CHANGELOG.md`](CHANGELOG.md): changes per release, including behavior changes
- [ZentinelSec agent](https://registry.zentinelproxy.io/zentinelsec/): the Zentinel agent built on this engine
- [OWASP CRS](https://coreruleset.org)
- [libmodsecurity](https://github.com/owasp-modsecurity/ModSecurity): the reference C++ implementation

## License

Apache-2.0, see [`LICENSE`](LICENSE).

---

<p align="center">
  <sub>Part of <a href="https://zentinelproxy.io">Zentinel</a>, the security-first reverse proxy. The shisa guards the gate.</sub>
</p>
