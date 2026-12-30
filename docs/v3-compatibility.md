# ModSecurity v3 compatibility

## The reference

Behavior is measured against libmodsecurity, the C++ ModSecurity v3, at
[`owasp-modsecurity/ModSecurity`](https://github.com/owasp-modsecurity/ModSecurity)
branch `v3/master`. When the engine and v3 disagree, v3 is right unless this
page lists the difference as deliberate.

- Cite the v3 source file when claiming parity, as the code comments do
  (`operators/rx.cc`, `actions/set_var.cc`, `seclang-scanner.ll`,
  `rule_with_operator.cc`). A claim without a source is a guess.
- Coraza and ModSecurity v2 are not the reference. Where they differ from v3,
  follow v3.
- Where this engine accepts something v3 rejects or ignores, it logs a warning
  when the rules load. Where it cannot do what v3 does, it says so at load and
  fails toward "the rule does not match", never toward "the rule matches
  everything".

## Known divergences and gaps

Each row is either deliberate (a decision with a reason) or a gap (to be
closed). A new divergence gets a row in the change that introduces it.

### Parsing and loading

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| Lone `\r` in a rule file | Treated as whitespace anywhere between tokens, without a warning (`skip_whitespace` in `src/parser/lexer.rs`). | The scanner accepts `\n` and `\r\n` as line ends and `[ \t]` as whitespace. | Deliberate, no warning yet |
| `multiMatch` | The operator runs on the value before any transformation and after each transformation that changed it; the first stage that matches is the match. `setvar` and logging run once, and `MATCHED_VAR`/`TX:0` come from that stage (`run_phase` in `src/engine/transaction.rs`). | Every matching stage runs `updateMatchedVars`, the rule's `setvar`s and `performLogging` (`RuleWithOperator::evaluate`, `src/rule_with_operator.cc`), so `t:lowercase,multiMatch,setvar:tx.c=+1` on `../ETC` adds 2 and `MATCHED_VAR` is the last matching stage. CRS anomaly scores can differ; block decisions at default thresholds do not. | Deliberate |
| `Include` nesting | Limited to 100 levels; a file that includes itself is an error. | No depth limit. | Deliberate |
| `Include` resolution | A relative path is tried as given, then beside the declaring file (v3's `find_resource` order). A missing literal path is a load error (since #76). A glob with no matches is allowed; a glob match that cannot be inspected (dangling symlink) is skipped with a warning; one that exists but cannot be read fails the load. | Same search order. Error handling for unreadable glob matches not compared in detail. | Matches for the search order |
| `SecUnicodeMapFile` | A relative path is tried beside the declaring file, then as given, as a `@pmFromFile` file is (`ParserHost::data_file`). A code page the file has no section for maps only the full stops, with a warning. | A relative path is tried as given, then beside the declaring file (`find_resource`, `seclang-parser.yy`); an unlisted code page maps the full stops silently (`ConfigUnicodeMap::loadConfig` in `src/rules_set_properties.cc`). | Deliberate |
| Unknown directives | Logged and skipped. | Implemented or rejected. | Gap |
| `SecRuleUpdateActionById` | Merged into the rule's actions at load. An ID that is not a number, or a missing or invalid action list, is skipped with a warning. The update's `msg`, `log` and the like win over the `SecDefaultAction` but not over the rule's own; a rule's own action equal to a default it overrides, written before its first action that is not a default (usually `id`), counts as the default (`apply_action_update` in `src/engine/ruleset.rs`). Loading warns when an update takes away a rule's `deny`, `drop`, `redirect` or `block`, including through a `block` that resolves to the `SecDefaultAction`'s `pass`, and when it names an ID no rule has. | Rejects those at load (`seclang-parser.yy:1541-1566`). Keeps the defaults apart from the rule's actions. Says nothing about a removed disruptive action or an unknown ID. | Deliberate |
| `SecRuleRemoveByTag` / `SecRuleRemoveByMsg` / `SecRuleUpdateTargetByTag` / `SecRuleUpdateTargetByMsg` | Compared exactly against the tag or message as written in the rule, once at load. | Compared per transaction against the macro-expanded tag or message (`RuleWithActions::containsTag`, `containsMsg`, used in `src/rules_set.cc` and `src/rule_with_operator.cc`). A rule with `tag:'%{tx.foo}'` differs. | Deliberate |

### Variables and collections

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| Regex key selections (`ARGS:/.../`, `TX:/.../`, `!ARGS:/.../`) | Compiled once with the rule (`KeyRegex`, `src/variables/key_regex.rs`): caseless, Unicode off, DOTALL and multi-line as `@rx`, matched against the key's bytes, so only ASCII letters fold, and CRS 922110's `TX:/MULTIPART_HEADERS_CONTENT_TYPES_*/` finds the lowercased TX keys 922150 sets. | Built case-insensitively (`VariableRegex`, `KeyExclusionRegex` in `src/variables/variable.h` pass `ignoreCase`) with `Utils::Regex`'s DOTALL and MULTILINE, compiled without PCRE's UTF flag, so only ASCII letters fold (`src/utils/regex.cc`). | Matches |
| `REQUEST_LINE` | Always built as `METHOD URI PROTOCOL`. An HTTP/0.9 line (`GET /`, no protocol) is never produced, so CRS 905100 is inert. 905110 works. | Built from the request as received. | Gap, low impact |
| Persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`) | Not implemented. A `setvar` into one is removed when the rules load, with one warning per collection (since #78). | Persistent, stored across transactions. | Gap |
| `%{...}` on collections this engine does not resolve (`ENV`, `IP`, ...) | Expands to an empty string; in a numeric operator the rule never matches, with a load warning (#80). A member of any collection it resolves (`%{ARGS._method}`) expands, as in v3. | Resolved. | Gap |
| `XML:` targets | No XPath. `XML:/*` and `XML://@*` resolve against the flattened body; other expressions are reported at load. | XPath via libxml2. | Gap |
| `SecParseXmlIntoArgs` / `ctl:parseXmlIntoArgs` | `Off` (default), `On` and `OnlyArgs` as in v3: with `On` or `OnlyArgs` each leaf element is an argument named `xml.` and the local names of its path, its value the text as written, attributes never; `OnlyArgs` leaves `XML:` empty; `REQUEST_BODY` stays raw (`parse_xml_body` in `src/variables/request.rs`). The arguments are also in `ARGS_POST`, as JSON arguments are, and past 4,096 arguments the rest are dropped with `REQBODY_ERROR`. | The arguments are in `ARGS` only, with origin `XML` (`Transaction::addArgument`, `src/transaction.cc`); a second SAX parser fills them and stops at `SecArgumentsLimit` (`MSCSAXHandler`, `src/request_body_processor/xml.cc`). | Deliberate (`ARGS_POST`, the limit) |
| XML names | An element or attribute name that is no `Name` (XML 1.0, section 2.3) is a body error, reported after the rest of the document is read. Names are not converted from another encoding the XML declaration gives, so there only names in plain ASCII are judged (`is_xml_name` in `src/variables/request.rs`). | libxml2 converts the document, judges every name and stops at the first invalid one. | Deliberate |
| Multipart processor (`src/variables/multipart.rs`) | Follows `request_body_processor/multipart.cc`, with three departures: an empty boundary (`boundary=`) is a body error; lines are read whole, so a part header line longer than 4 KiB is accepted; `MULTIPART_FILE_LIMIT_EXCEEDED` is always 0, since uploads are never written to disk. | Stops without an error on an empty boundary, leaving the body uninspected; reads lines through a 4 KiB buffer and rejects a longer header line; checks the file limit while writing uploads (`SecUploadFileLimit`). | Deliberate |
| Capture slots `TX:0`..`TX:9` | All ten are cleared before a capturing match stores its groups (`store_captures` in `src/engine/transaction.rs`). | Each capture is stored on its own and nothing is removed (`operators/rx.cc`), so a stale higher slot can survive. | Deliberate |

### Operators and macros

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| Bare `%{NAME}` in an operator argument | A variable this engine resolves is read as that variable (`%{REQUEST_METHOD}`, `%{REMOTE_PORT}`), as in v3. A name that is no variable is looked up as `TX:NAME`; in a numeric operator it never matches, with a load warning (#87). | A bare name is a variable, never TX. | Deliberate (the `TX:NAME` fallback for a name that is no variable) |
| Numeric operand macro on an unresolvable collection | Rule never matches; one load warning per macro with a count (#80). | Resolves the macro. | Deliberate fallback for a gap |
| Mixed macro operand (`@gt %{tx.a}%{env.b}`) | Treated as unresolvable as a whole. | Resolves both. | Deliberate |
| Numeric operator width | 64-bit, saturating (`leading_integer` in `src/operators/comparison.rs`). | `atoll` for `@gt`/`@lt`/`@ge`/`@le`; `stoi` (32-bit, 0 on overflow) for `@eq`. | Deliberate |
| `@strmatch` | Implemented as `@contains`. | Plain substring search after macro expansion (`operators/str_match.cc`), so the result is the same for a literal argument. | Matches for literal arguments |
| `@validateHash`, `@validateDTD`, `@validateSchema`, `@rbl`, `@geoLookup`, `@gsbLookup`, `@inspectFile`, `@fuzzyHash`, `@rsub` | Parse, never match. | Implemented (some need build options or external data). | Gap |
| `@rx` matching | Compiled with `regex::bytes`, Unicode off, `.` matching a newline, `^` and `$` matching at each line feed, and run over the value's bytes, as PCRE without UTF and with DOTALL and MULTILINE; `\x{HH}` is rewritten to `\xHH` first, since `regex` reads the braced form as a code point (`src/operators/pattern.rs`). A pattern only Unicode mode can express (`\p{Greek}`, a class of non-ASCII characters) is compiled in Unicode mode instead, still over bytes. `^` does not match after a line feed that ends the value, as in PCRE, except where it follows a consumed byte and nothing after it has to match one (`\n^`, `a\n^$`, `.*^$`). Such a pattern can match where v3 does not, or match more: `.*^$` matches `a\n`, and on `a\n\n` sets `TX:0` to `a\n\n` where v3 sets `a\n`. No CRS pattern has that shape (`LineRegex`, `src/line_regex.rs`). | PCRE with `PCRE_DOTALL` and `PCRE_MULTILINE`, without `PCRE_UTF8` (`utils/regex.cc`, `operators/rx.cc`; a build with `MODSEC_REGEX_DOLLAR_ENDONLY` drops MULTILINE); such a pattern is matched byte by byte or rejected. PCRE's multi-line `^` does not match after a newline that ends the subject, so `^$` does not match `a\n`. | Deliberate (the Unicode-mode fallback); a `^` after a consumed final line feed is a `regex` limitation |
| Invalid `@rx`, `@verifyCC`, `@verifySSN` or `@verifyCPF` pattern | Rule never matches, with a warning; a `!` on it is dropped so it cannot match everything. | Load error (`Rx::init` in `operators/rx.cc`, `VerifyCC::init` in `operators/verify_cc.cc`). `@verifySSN` and `@verifyCPF` load, their `Utils::Regex` holding no compiled pattern (`utils/regex.cc`). | Deliberate: `regex` rejects some valid PCRE (lookaround, backreferences), and refusing the whole ruleset for one such rule would leave nothing loaded |
| Malformed `@validateByteRange` entry (`256`, `1-`, `x`, `5-2`) | Skipped, with a load warning naming the rule and the entry; the rule checks the other entries. An argument expanded from a macro with such an entry leaves the rule unmatched, negated or not. Entries are otherwise read as v3 reads them. | Load error (`ValidateByteRange::init` in `operators/validate_byte_range.cc`). | Deliberate: a configuration that loaded before still loads |
| `@detectSQLi` | Pure Rust port of libinjection v4.0.2 (`src/libinjection/sqli.rs`), with the same verdict and fingerprint (#84). Assumes signed `char`, as on x86-64. | C libinjection v4.0.2 (the `others/libinjection` submodule on `v3/master`), through `libinjection_sqli` (`operators/detect_sqli.cc`). | Matches |
| `@detectXSS` | Pure Rust port of libinjection v4.0.2 (`src/libinjection/xss.rs`, with its HTML5 tokenizer in `html5.rs`), with the same verdict. libinjection has no XSS fingerprint, so the match (`TX:0` with `capture`) is the whole input, as v3 stores it. | C libinjection v4.0.2, `libinjection_xss` (`operators/detect_xss.cc`). | Matches |

### Transformations

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| A byte that is not UTF-8 (`%c0%af` in an argument, `t:urlDecode` `%ff`, `t:escapeSeqDecode` `\xff`, a binary body) | Values are UTF-8 strings, so each byte of an invalid sequence is kept as a stand-in character, U+F700 plus the byte (`src/bytes.rs`). `@rx`, `@validateUtf8Encoding`, `@validateByteRange`, `t:length` and the encoders and hashes (`t:base64Encode`, `t:hexEncode`, `t:urlEncode`, `t:md5`, `t:sha1`, `t:sha256`) read it back as the byte; other operators (`@pm`, `@contains`, `@streq`, ...) compare the stand-in's text. A request that sends the UTF-8 of U+F780..U+F7FF itself is read as the byte it stands for. | Kept as the raw byte (`std::string`). | Deliberate |
| `t:normalizePath` / `t:normalizePathWin` on a path ending in a back-reference (`/a/b/..`), under `multiMatch` | The value is normalized as in v3 (`/a`), and it counts as a change: the operator runs on it as a stage. | `normalize_path_inplace` leaves `changed` unset there (`if (done) goto skip_copy;` in `normalise_path.cc`), so the value is normalized but adds no `multiMatch` stage. | Deliberate |

### Actions and `ctl:`

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| `setvar` arithmetic | 64-bit, saturating at `i64::MIN`/`i64::MAX` (#82). | `int` via `stoi` (`actions/set_var.cc`). | Deliberate |
| `block` with no `SecDefaultAction` | Denies. | Inherits the built-in default, which passes. | Deliberate: a hand-written `block` is not silently downgraded. CRS always sets a default. |
| `ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag` | The target is parsed like a rule variable. A keyed target compares the key exactly for arguments and ASCII case-insensitively for header names; a regex target (`ARGS:/.../`) is refused and removes nothing (`target_matches_resolved` in `src/engine/control.rs`), with a load warning. | Compares the target string with the variable's name ASCII case-insensitively at the collection level, and exactly against `COLLECTION:key` per value (`src/rule_with_operator.cc`). | Deliberate |
| `ctl:ruleRemoveByTag` | Exact, case-sensitive tag comparison. | Compared through `containsTag`, macro-expanded. | Deliberate; every CRS use is a literal tag |
| `ctl:auditEngine`, `ctl:auditLogParts` | Exposed through `Transaction::audit_engine_override` and `audit_log_parts`; the embedding application writes the log. Add/remove operations follow `src/actions/ctl/audit_log_parts.cc`. | Control the audit log. | Connector-owned output |
| Rule messages (`Transaction::messages`, `RuleMessage::log_line`) | One per matched rule whose last `log`, `nolog`, `auditlog` or `noauditlog`, counting its phase's `SecDefaultAction` first and a chain's links before its starter, is not `nolog` or `noauditlog`, written as `RuleMessage::_details` writes the fields this engine knows (`id`, `rev`, `msg`, `data`, `severity`, `ver`, `maturity`, `accuracy`, `tag`), in its order and with its escaping, then through `toHexIfNeeded` as `RuleMessage::log` sends it. The file, line, hostname, URI, unique id and reference, and the match description `RuleMessage::log` puts before them, are left to the embedding application. | `RuleMessage::log` (`rule_message.cc`) writes them all. | Deliberate |
| `ctl:forceRequestBodyVariable` | Accepted, no effect: `REQUEST_BODY` always holds the raw body. | Not among the `ctl:` actions in `src/actions/ctl/` on `v3/master`. | Deliberate: CRS uses it |

## Matching v3 more closely

Closing a gap is a normal change: cite the v3 file, add a test, record the CRS
count (`conformance.md`), add a `CHANGELOG.md` entry, and delete the row here.

### Body limits

`SecRequestBodyLimit` and `SecResponseBodyLimit` and their limit actions follow
`Transaction::appendRequestBody` and `appendResponseBody` in v3's
`src/transaction.cc` (reference revision `475aece84b0823a4318cf31c558a9584d660dc47`).
A limit of zero is unbounded, and a body exactly at its limit is accepted.
On overflow, ProcessPartial retains only the prefix that fits. Reject discards
the overflowing chunk and records a 403 intervention only in enabled mode.
Without an explicit limit action the overflowing chunk is discarded without a
limit-generated intervention. The corresponding data-error variable becomes 1.
Callers must check `intervention()` after appending a body, before forwarding it.

Request access can be overridden by `ctl:requestBodyAccess`. Response MIME
lists accumulate; `SecResponseBodyMimeTypesClear` clears them. An empty list
imposes no filter, as in v3. Limits do not retroactively shrink an acquired body.
`SecRequestBodyNoFilesLimit` is not implemented by this change.
`SecRequestBodyInMemoryLimit` remains unsupported: v3 rejects it and delegates
buffering to the connector (`src/parser/seclang-parser.yy`).

When setting a body limit, explicitly set the corresponding limit action to
`Reject` or `ProcessPartial`. With no action, overflow discards the entire
incoming chunk without a limit-generated intervention. A caller appending an
entire over-limit request body in one call therefore inspects no body, and the
limit alone allows the request. This is v3 behavior, not a safe default policy.

Previously ignored body access and response MIME directives now take effect:
`Off` disables inspection, and a MIME allowlist can reduce response inspection
for existing configurations. MIME matching is exact and case-insensitive after
removing parameters such as `; charset=utf-8`.
