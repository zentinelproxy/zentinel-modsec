# Changelog

Notable changes to `zentinel-modsec`. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/).

CRS figures are passing cases of the regression corpus at the CRS commit CI
pins (see [`docs/conformance.md`](docs/conformance.md)).

## [Unreleased]

### Changed

- A request body is decoded as a form only when its Content-Type starts with `application/x-www-form-urlencoded`, as in ModSecurity v3 (`Transaction::processRequestBody`, `src/transaction.cc`, calls `extractArguments("POST", ...)` for that type only). A body of another type that no processor reads (`application/octet-stream`, `image/png`, `text/plain`), or of no declared type, was decoded as a form too: an upload became arguments, split at every `&` and `=`, and the rules on `ARGS`, `ARGS_NAMES` and `ARGS_POST` matched its bytes. Such a body now gives no arguments, so rules on those collections match less; `REQUEST_BODY` still holds it, and `ctl:requestBodyProcessor=URLENCODED` still decodes it. A caller that posts a form without a Content-Type has to send the header, as go-ftw does. CRS conformance: 5,064 of 5,184, unchanged; the harness now adds the form Content-Type to a body without one, as go-ftw does (`ftwhttp/request.go`).
- `\r` and `\n` at the start of an `@rx` pattern stay part of it, as in ModSecurity v3 (`src/operators/rx.cc`, #199). They were dropped, so `@rx \r\nQUIT` matched every `QUIT`. A rule with such a pattern matches fewer requests than before, and its negation more. In CRS these are 932301 and 932321 (paranoia level 3), which look for an SMTP or POP3 command after CRLF: they no longer fire on the same word after a bare LF or within a line.
- `REQBODY_PROCESSOR` is set before phase 1 runs, as in ModSecurity v3 (#200): to `MULTIPART` or `URLENCODED` from the Content-Type (`Transaction::addRequestHeader`, `src/transaction.cc`), and to the processor `ctl:requestBodyProcessor` names as soon as the action runs. It was empty until the body was processed, so CRS 920400 never fired and `tx.max_file_size` was not enforced. With `tx.enforce_bodyproc_urlencoded` set, CRS 901350 now forces the form processor only on a request that has none, where it used to replace the multipart, JSON or XML processor too.

## [0.20.0] - 2026-12-22

CRS conformance: 5,063 of 5,184 runnable cases, unchanged. Read **Changed**
before upgrading: an XML request body is no longer in `ARGS` or `ARGS_NAMES`
unless `SecParseXmlIntoArgs On` (or `OnlyArgs`) says so, as in ModSecurity v3.

### Added

- `SecParseXmlIntoArgs On|Off|OnlyArgs` and `ctl:parseXmlIntoArgs=On|Off|OnlyArgs`, as in ModSecurity v3 (`request_body_processor/xml.cc`, #189). With `On`, each leaf element of an XML body is also an argument named `xml.` and the local names of its path (`<order><item>w</item></order>` gives `ARGS:xml.order.item`), its value the element's text as written; attributes never are. `OnlyArgs` does the same and leaves `XML:` empty. The ctl action, set in phase 1, decides for one transaction. An invalid value fails the load.

### Changed

- The XML body processor no longer flattens every element's text and every attribute into `ARGS` and `ARGS_NAMES`. The default is `SecParseXmlIntoArgs Off`, as in v3, so the document is only in `XML:/*` and `XML://@*`, which CRS names next to `ARGS` in every rule that reads XML. A rule written only against `ARGS` no longer sees XML bodies; set `SecParseXmlIntoArgs On` to keep it working, and note the names changed: attributes (`xml.order.item.@id`) are gone, an element with a child element is no argument, a namespaced element is named by its local name, and the value is no longer trimmed. `REQUEST_BODY` still holds the raw body. The CRS count is unchanged; its 30 cases expecting no match on Java keywords in XML element and attribute names still fail, as they match `REQUEST_BODY`, which v3 also sets with the XML processor (`Transaction::processRequestBody`, `src/transaction.cc`).

## [0.19.0] - 2026-12-11

CRS conformance: 5,063 of 5,184 runnable cases, unchanged. Read **Changed**
before upgrading: `@within` now finds the value anywhere in the expanded list,
as ModSecurity v3 does, and matches an empty value, so `!@within` no longer
fires on either.

### Changed

- `@within` matches when the value occurs anywhere in the expanded list, and always matches an empty value, as ModSecurity v3 finds it with `std::string::find` (`src/operators/within.cc`). It compared whole space-separated words, so `1.1` was not within `HTTP/1.0 HTTP/1.1` and an empty value was within nothing; `!@within` now leaves both alone. CRS lists carry delimiters (`/proxy/`, `.bak/`) for this search, and the CRS count is unchanged.

## [0.18.0] - 2026-12-09

CRS conformance: 5,063 of 5,184 runnable cases, unchanged. Read **Changed**
before upgrading: `auditlog` and `noauditlog` now decide whether a matched rule
leaves a message, so with CRS the messages of rules 980170 (the anomaly score
summary) and 901450 are gone from `Transaction::messages`; the logging actions
of chain links and of a `SecAction`'s phase defaults now apply; a chain link
inherits the defaults of its starter's phase, not phase 2's; and a JSON body
that cannot be parsed in full keeps its values before the error in
`ARGS_POST`, so `ARGS` rules now see a body cut short by `ProcessPartial`.
`RuleMessage` is now `#[non_exhaustive]`.

### Changed

- `auditlog` and `noauditlog` decide whether a matched rule leaves a message, as `log` and `nolog` do, the last of the four written deciding after the phase's `SecDefaultAction`, as in ModSecurity v3 (`actions/audit_log.cc`, `actions/no_audit_log.cc`). Both were ignored. A rule with `nolog,auditlog` now leaves a message, and one with `log,noauditlog` no longer does. With CRS, `Transaction::messages` no longer holds the message of rule 980170, the "Anomaly Scores" summary in `RESPONSE-980-CORRELATION.conf`, nor that of the sampling rule 901450; both carry `noauditlog`, as CRS's `nginx-overrides.yaml` notes for v3. Matched rules and interventions are unchanged, and a disruptive action still intervenes under `noauditlog`.
- A chain's links run `log`, `nolog`, `auditlog` and `noauditlog` before its starter, as in v3 (`RuleWithOperator::evaluate`, `src/rule_with_operator.cc`), so a link's `nolog` or `noauditlog` holds unless the starter or its phase's `SecDefaultAction` sets the flag again. They were ignored on links. A `SecAction` runs the logging actions of its phase's `SecDefaultAction` before its own (`src/rule_unconditional.cc`); it ignored them. CRS is unaffected, as its `SecDefaultAction` sets both.
- A chain link inherits the `SecDefaultAction` of its starter's phase, as v3 gives a link its starter's phase (`Driver::addSecRule`, `src/parser/driver.cc`). It inherited phase 2's, transformations included, whatever the chain's phase. CRS is unaffected, as its defaults are the same for every phase.
- A JSON request body that cannot be parsed in full keeps in `ARGS_POST` every complete value before the error, as v3 adds each scalar from yajl's callbacks as it is parsed (`src/request_body_processor/json.cc`); `REQBODY_ERROR` is still set. Before, any parse error left `ARGS_POST` empty, so a body cut short by `SecRequestBodyLimitAction ProcessPartial` (or by a proxy's inspection limit), or a document followed by other data, reached no `ARGS` rule (#188). A string cut off at the end is not added, as in v3. A body past the limit of 4,096 arguments or 64 levels of nesting likewise keeps the arguments before the limit.

### Added

- `RuleMessage::no_audit_log` says whether the message is not for the audit log, as v3's `m_noAuditLog`: set by `noauditlog`, cleared by `auditlog`. v3 keeps a transaction in a `RelevantOnly` audit log, whatever its status, while any of its messages is for the audit log. `RuleMessage` is now `#[non_exhaustive]`, so code outside the crate can no longer build one with a struct literal; fields added later will not break it again.

## [0.17.0] - 2026-12-07

CRS conformance: 5,063 of 5,184 runnable cases, up from 5,060. Read **Changed**
before upgrading: `SecRuleUpdateActionById`, which was ignored, now takes
effect, and an update without a disruptive action turns off the blocking of the
rule it names; `^` and `$` in `@rx` and in regex key selections now match at
every line of a value, not only at its ends; without `SecUnicodeMapFile`,
`t:urlDecodeUni` now decodes `%uXXXX` to its low byte, so `%u2019` is no longer
an apostrophe, and a configuration whose `SecUnicodeMapFile` v3 refuses no
longer loads; `@verifyCC`, `@verifySSN` and `@verifyCPF` now match, so negated
ones no longer match every value; `compile_operator` returns an error for a
malformed `@validateByteRange` entry, and entries such as `48-57abc` are now
read as ranges.

### Changed

- `SecRuleUpdateActionById` runs its actions with the rule it names, wherever it is written, as in ModSecurity v3. It was skipped as an unknown directive, and no longer reaches `ParserHost::unknown_directive`. Its transformations follow the rule's own; any other action replaces the rule's disruptive action, so an update with no disruptive action leaves the rule without one, as in v3: a tuning line such as `SecRuleUpdateActionById 949110 "nolog"` (or `status:403`, `msg:'...'`, `setvar:...`) did nothing before and now stops CRS's rule 949110 from blocking. Loading warns, naming the rule, when an update takes away a `deny`, `drop`, `redirect` or `block`, the rule's own or one inherited from `SecDefaultAction`, also through a `block` in the update that resolves to `pass` as in CRS's anomaly scoring mode, and when an update names an ID no rule has. The rule's own `msg`, `severity`, `logdata`, `status` and `log` win over the update's, tags are added, and `setvar` runs once the rule's chain has matched. `id`, `phase` and the other actions that configure a rule are ignored with a warning. v3 takes one ID, so `100-200` updates rule 100 only, with a warning; an ID or action list v3 rejects is skipped with a warning.
- `@rx` matches with PCRE's MULTILINE flag, as ModSecurity v3 compiles it: `^` and `$` match at the start and end of every line of a value, not only of the whole value. `@rx ^foo` now matches `bar\nfoo`. `\A` and `\z` still anchor to the whole value, and, as in PCRE, `^` does not match after a line feed that ends the value.
- Regular-expression key selections (`ARGS:/.../`, `TX:/.../`, `!ARGS:/.../`) match with DOTALL and MULTILINE, as v3's `Utils::Regex` does: `.` matches a newline in a key, and `^` and `$` match at each of its lines.
- `SecUnicodeMapFile <file> <code page>` loads the code page's section of a unicode map such as ModSecurity's `unicode.mapping`, and `t:urlDecodeUni` writes the byte it maps a `%uXXXX` to, as in v3: with `modsecurity.conf-recommended`'s code page 20127, `%u2019` is `'`. The file is found as a `@pmFromFile` file is, through `ParserHost::data_file`, and the map applies to every rule, wherever the directive is. A directive without a numeric code page, or naming a file that is missing, unreadable or empty, is a load error, as in v3; such a configuration loaded while the directive was skipped. A code page the file has no section for is reported, and only the full stops of RFC 3490 are mapped. The directive no longer reaches `ParserHost::unknown_directive`, and `Directive` has a `SecUnicodeMapFile` variant, which a downstream `match` on `Directive` without a wildcard arm must handle. The CRS conformance harness loads the map as the ModSecurity images the corpus runs against do (941100 tests 8 and 9, 942100 test 17).
- Without `SecUnicodeMapFile`, `t:urlDecodeUni` decodes `%uXXXX` to its low byte, as v3 does, so `%u2019` is no longer an apostrophe and CRS 942100 test 16 no longer matches. Ship ModSecurity's `unicode.mapping` and set `SecUnicodeMapFile unicode.mapping 20127`, as `modsecurity.conf-recommended` does, to keep matching it. A code point the map leaves out decodes to its low byte too, as in `t:jsDecode` and `t:cssDecode`: `%u4f60` is `` ` ``; a fullwidth form of ASCII still decodes to the ASCII character. It wrote the UTF-8 of the character, and left an escape that names no character (`%ud800`) as it was.
- `compile_operator` returns an error for a `@validateByteRange` entry ModSecurity v3 rejects (`256`, `1-`, `x`, `5-2`, an empty entry), as `ValidateByteRangeOperator::try_new` does; `new` skips it. A rule file with one still loads: the entry is reported at load, naming the rule and the entry, and skipped as before, where v3 fails the rule. An argument expanded from a macro with a rejected entry leaves the rule unmatched, as an `@rx` pattern that does not compile does. An entry v3 reads with text after its digits (`48-57abc`, ` 65 - 90`, `1-2-3`) is read as v3 reads it, as 48-57, 65-90 and 1-2; it was skipped, so a byte in such a range no longer makes the rule match.
- `@verifyCC` finds a card number as ModSecurity v3 does. It parsed but never matched, so `!@verifyCC` matched every value. Its argument is a regular expression, searched from every offset of the value, and the first match whose digits pass the Luhn check is the match (`TX:0` with `capture`). The pattern is compiled as `@rx` compiles it; one the engine cannot compile (a look-behind) is reported at load and the rule never matches.
- `@verifySSN` finds a US social security number as ModSecurity v3 does. It parsed but never matched, so `!@verifySSN` matched every value. Its argument is a regular expression, searched in each suffix of the value in turn, and every group of every match is a candidate, the last first. The first candidate with nine digits that are not one digit or one ascending run, with an area other than 000, 666 and 740 to 999, a group other than 00 and a serial other than 0000, is the match (`TX:0` with `capture`). The pattern is compiled as for `@verifyCC`. Searching every suffix to its end takes time quadratic in the length of the value, as in v3; each offset is searched once at most instead, with the same result, unless the pattern has a Unicode word boundary.
- `@verifyCPF` finds a Brazilian CPF number as ModSecurity v3 does. It parsed but never matched, so `!@verifyCPF` matched every value. Candidates are found as for `@verifySSN`, and the first whose first eleven digits end in the two check digits of the nine before, and are none of v3's placeholder numbers (`111.111.111-11`, `012.345.678-90`, ...), is the match (`TX:0` with `capture`).

### Added

- `MULTIPART_FILENAME_CHARSET` and `MULTIPART_FILENAME_LANGUAGE`, keyed by part name, from the charset and language of an RFC 2231 `filename*=charset'language'value`, as in ModSecurity v3. They are set only when the filename comes from `filename*`, the language only when not empty. Rules naming them no longer fail to load.
- `SecComponentSignature` keeps its name, and `CompiledRuleset::components` lists the names in the order written, for an embedding log writer's audit log producer section, as ModSecurity v3 writes them. The directive was skipped; one without a value or with more than one is still skipped, now with a warning. Code that matches on `Directive` without a wildcard arm must handle the new `Directive::SecComponentSignature` variant.
- `Transaction::engine_mode` is public: the mode in force after `ctl:ruleEngine`, which ModSecurity v3 gives an audit log writer through `Transaction::getRuleEngineState`.
- `CompiledRule::full_match_setvars` holds the `setvar` actions a `SecRuleUpdateActionById` adds to the rule; code that builds `CompiledRule` literals must set it, usually to `Vec::new()`. The parsed action types implement `PartialEq`.

## [0.16.0] - 2026-12-05

CRS conformance: 5,060 of 5,184 runnable cases, unchanged. Read **Changed** before
upgrading: `t:md5` and `t:sha1` now give raw digests, and target updates by
tag and message now take effect.

### Changed

- `t:md5` and `t:sha1` give the raw digest, as in ModSecurity v3, rather than its lowercase hex; CRS's `t:sha1,t:hexEncode` now yields the hex of the digest instead of the hex of the hex. A rule that compares the output of `t:md5` or `t:sha1` with a hex string needs `t:hexEncode` after it. `t:sha256`, which v3 does not have, still gives hex.
- `SecRuleUpdateTargetByTag` appends or excludes targets of every rule carrying the tag, compared exactly, as in ModSecurity v3. It was skipped as an unknown directive, and no longer reaches `ParserHost::unknown_directive`. A replaced target, which v3 does not accept here, is reported and the directive skipped. These directives usually carry exclusions such as `!ARGS:password`, so a ruleset that already used them inspects less after upgrading.
- `SecRuleUpdateTargetByMsg` does the same for every rule with the message, compared exactly.

### Added

- `Transaction::process_uri_bytes` accepts the request line as bytes, as v3's `processURI`, retaining invalid UTF-8 for byte-aware operators.

### Fixed

- `RuleMessage::log_line` writes a byte that is not UTF-8 as one `\xHH`, as v3's `toHexIfNeeded` does, and counts it as one byte for the 200-byte cut of `data`. It wrote the three bytes of the engine's stand-in character (`\xef\x9f\xbf` for `\xff`), and the cut could split them.
- `t:sqlHexDecode` decodes `0X` as well as `0x` and copies an odd trailing hex digit and a `0x` before fewer than two digits, as v3 does: `0x00exec` is a NUL and `exec`. It dropped the odd digit and the `0x`, so `0x00exec` became a NUL and `xec`.
- A `ctl:ruleRemoveTargetById` or `ctl:ruleRemoveTargetByTag` whose target is no known variable, a regular expression (`ARGS:/^tok/`) or a list (`ARGS:a|ARGS:b`) is reported when the rules load, as it removes nothing. An unknown variable was reported only when the `ctl:` first fired, the others not at all.

## [0.15.0] - 2026-12-05

CRS conformance: 5,060 of 5,184 runnable cases, unchanged. Read **Changed** before
upgrading: body directives that were ignored now take effect, and several
reported names and statuses follow ModSecurity v3.

### Changed

- Previously ignored `SecRequestBodyAccess Off` and `SecResponseBodyAccess Off`
  now disable body inspection, and `SecResponseBodyMimeType` restricts response
  inspection to listed types. Existing configurations may inspect less after
  upgrading. This behavior change is intended for 0.15.0, not a patch release.
- Configured body limits and actions now take effect, with INBOUND_DATA_ERROR
  and OUTBOUND_DATA_ERROR exposed. Always set Reject or ProcessPartial with a
  limit: without an action, overflowing chunks are discarded without blocking.
- A count target is reported under its ModSecurity v3 name, the target without its `&` (`ARGS`, `TX:score`, `TX:regex(^score)`), rather than the engine's variant name (`&Args`, `&Tx`) in `MATCHED_VAR_NAME` and match data. `VariableName::seclang_name` and `VariableSpec::counted_name` expose these names.
- `status` sets the response status of a rule that redirects or drops, as in ModSecurity v3: `redirect` keeps a status from 301 to 307 and answers 302 otherwise, and `drop` keeps any status but 200. Both ignored it; `drop` without a status still answers 444.
- The logging phase runs after an intervention, as in ModSecurity v3, so rules that report in phase 5 see a blocked request; the answer the transaction has stands. `allow:phase` and `allow:request` were read as `allow`: `allow:phase` now ends its phase, `allow:request` skips the request phases and ends the phase from phase 3 on, and a plain `allow` leaves the logging phase to run. An `allow` does nothing under `DetectionOnly`. An `allow` scope other than `phase` or `request` is a load error, as in v3.
- With CRS, the logging-phase rules (RESPONSE-980) now run after a block, so `matched_rules()` and the anomaly score read after `process_logging()` include them.

### Added

- Let embedding applications resolve included and operator-data files and handle or reject unknown directives through ParserHost.
- Accept request and response header bytes through the transaction API, retaining invalid UTF-8 for byte-aware operators.
- Expose transaction-local audit mode and audit-part changes to embedding applications that write audit logs.
- `MULTIPART_NAME`, `MULTIPART_FILENAME` and `MULTIPART_DUPLICATE_PART_HEADER`, as in ModSecurity v3. Rules naming them no longer fail to load.

### Fixed

- `zentinel-modsec test` runs phase 2 for a request without `--body`, so a phase 2 rule over the method, query string or headers is no longer reported as allowed.
- Load a `@pmFromFile` or `@pmf` phrase file that holds no phrase; its rule matches nothing, as in ModSecurity v3, and a warning at load names the file.
- `@containsWord` matches only where no ASCII letter adjoins the word, as in ModSecurity v3; it was `@contains`, so `report` matched `reports`.
- `t:urlDecodeUni` copies only the `%u` of an invalid or truncated `%uXXXX` escape and goes on decoding at the character after it, as v3 does. It copied up to four characters after the `%u` as they were, so a `+` or a valid escape among them stayed encoded.
- `t:base64DecodeExt` decodes as v3's forgiving decoder: it skips every byte that is no digit of the standard or URL-safe alphabet and needs no padding. It left a value with a stray character or missing padding encoded.
- `t:urlEncode` writes a space as `+`, keeps `*` and uses lower-case hex digits, as v3 does: `A z+*` is `A+z%2b*`, not `A%20z%2B%2A`.
- `t:jsDecode`, `t:cssDecode` and `t:sqlHexDecode` write an escape below 256 (`\xff`, `\u00e9`, a CSS `\ff`, `0xff`) as that byte, as v3 does, not as the two-byte UTF-8 of the Latin-1 character.
- `t:base64Encode`, `t:hexEncode`, `t:urlEncode`, `t:md5`, `t:sha1` and `t:sha256` read a byte that is not UTF-8 as itself, not as its three-byte stand-in: `%ff` decoded and base64-encoded is `/w==`.
- `t:jsDecode` decodes octal escapes, `\a`, `\b`, `\f` and `\v`, drops a backslash before any other character and folds `\uff01`..`\uff5e` to ASCII, as v3 does. It left these escapes with their backslash.
- `t:cssDecode` drops a backslash before a character that is no hex digit, a backslash before a line feed or at the end of the value, takes any whitespace after the digits as part of the escape and folds `\ff01`..`\ff5e` to ASCII, as v3 does.
- `t:jsDecode` and `t:cssDecode` keep only the low byte of an escaped code point above 255 that is no fullwidth form of ASCII, as v3 does: `\u4f60` is `` ` ``. They wrote the UTF-8 of the character.
- `setsid`, `setuid`, `deprecatevar`, `exec`, `append` and `prepend` parse to their own `DataAction`, and `proxy`, `pause` and `xmlns` are left out of the rule's actions. They were parsed as `noauditlog`, which replaced an `auditlog` of the same rule. None of them is executed, as before, and each is now warned about at load.
- A chain is one rule for `skip` and for `ctl:ruleRemoveById`/`ctl:ruleRemoveByTag`, as in ModSecurity v3. `skip` passed over the starter alone and ran its links as rules of their own, and a link carrying a removed tag was dropped from a running chain, which then took the next rule for its link.
- `RESPONSE_HEADERS_NAMES` resolves to the response header names; it was parsed but matched nothing.
- `TIME`, `TIME_EPOCH`, `TIME_DAY`, `TIME_HOUR`, `TIME_MIN`, `TIME_SEC`, `TIME_WDAY`, `TIME_MON`, `TIME_YEAR` and `DURATION` have the values ModSecurity v3 gives them, in the local time zone; they were parsed but matched nothing. `DURATION` counts elapsed rather than CPU time. Adds a dependency on `chrono` (`clock` feature only).
- A malformed XML attribute (`<a x=1>`, no value, a repeated name, an unclosed quote) sets `REQBODY_ERROR`, as libxml2 rejects the document; it was dropped and the rest of the body read as sound.

### Performance

- A `capture` rule clears only the `TX:0`..`TX:9` slots the transaction holds instead of looking up all ten.
- The variable resolver takes a rule's target filter by value, so target names and values are not copied again on each call.

## [0.14.2] - 2026-12-03

CRS conformance: 5,060 of 5,184 runnable cases, unchanged.

### Added

- `Operator::minimum_match_widths`, with a default, so existing implementations compile unchanged.
- An opt-in profile-guided release build trained with full CRS request workloads.

### Performance

- A rule with a single TX macro as its `@within` operand can borrow the list
  entries from the transaction while evaluating its targets.
- Use the request path length and alphabet to skip regex checks that cannot match `REQUEST_FILENAME`.
- Rules in the same phase reuse the buffer holding their matching values
  while preserving the order of match actions.
- When only some targets of a rule can be present, rule evaluation also
  skips the individual targets whose request collection or named header is
  absent.
- Skip evaluating a rule when the request width bounds exclude every target.
- Reuse numeric comparison results for unchanged shared TX defaults and materialize their audit records on first read.
- Skip impossible phrase searches on short ASCII targets and recognize dotted argument names when ruling out phrase and regex matches.

## [0.14.1] - 2026-12-01

### Fixed

- **A self-closing XML element is closed.** `<item/>` was read as an opening
  tag alone, so it stayed open: every element after it was named as its
  child (`xml.order.item.note` for a sibling `note`), and the document ended
  with an element open, which set `REQBODY_ERROR` as for a truncated body.
  A rule on `REQBODY_ERROR`, as CRS 200002 is, therefore denied any XML
  request with a self-closing element.
- **`@pmf` and `@ipMatchF` load their operand as a file.** They are the
  ModSecurity aliases of `@pmFromFile` and `@ipMatchFromFile`, but were
  handled as `@pm` and `@ipMatch`, so the file name itself was used as the
  phrase or address list.

### Performance

- Match reporting allocates the complete collection member name once,
  including its collection prefix.
- Scan literal runs of URL-encoded text directly in `@validateUrlEncoding` and validate adjacent percent escapes together.
- Borrow a single TX, header or matched-variable macro until its consumer needs owned text.
- Keep the first value of each collection key in the map entry and allocate a list only when a duplicate arrives.
- Prepare sparse TX regex selections over shared defaults when the ruleset loads. Each request checks transaction-local keys and reads current values in insertion order.
- Avoid collecting capture groups for a regex match discarded by a negated rule, and find the matched span directly for patterns without groups.

## [0.14.0] - 2026-11-28

CRS conformance: 5,060 of 5,184 runnable cases, up from 4,979. Request data
is now handled as libmodsecurity v3 handles it in five places (#151), based
on fixes by PQCrypta in their vendored copy. The API changes below make this
a minor release.

### Fixed

- **Bytes that are not UTF-8 are kept, so `@validateUtf8Encoding` sees
  them.** Decoders (form arguments, `t:base64Decode`, `t:hexDecode`,
  `t:escapeSeqDecode`, request and response bodies) replaced such bytes with
  U+FFFD, so an overlong `%c0%af` or a truncated sequence reached
  `@validateUtf8Encoding` as valid text and CRS 920250 never matched. Each
  byte of an invalid sequence is now kept as one private-use stand-in
  character (U+F780..U+F7FF, U+F700 plus the byte), and the operators that
  judge bytes (`@validateUtf8Encoding`, `@validateByteRange`, `t:length`)
  read it back as that byte. `@validateUtf8Encoding` applies libmodsecurity
  v3's checks to those bytes, and no longer reports a NUL, which is valid
  UTF-8.
- **`t:urlDecode` and `t:urlDecodeUni` decode as ModSecurity does.** When
  the decoded bytes were not UTF-8, `t:urlDecode` returned its input
  unchanged, so one `%ff` left the whole value encoded for every rule that
  decodes it; it now decodes, keeping such bytes as above. Both turn `+` into
  a space, as v3's `urldecode_nonstrict_inplace` and `UrlDecodeUni` do (CRS
  932200 reads a command's arguments after `t:urlDecodeUni`), and
  `t:urlDecodeUni` decodes `%XX` to a byte rather than to the Latin-1
  character of that number.
- **`REQUEST_FILENAME`, `REQUEST_BASENAME` and `REQUEST_URI` are
  URI-decoded**, as libmodsecurity v3's `Transaction::processURI` sets them
  (`utils::uri_decode`: `%XX` decoded, `+` and invalid escapes kept). They
  held the raw path, and CRS rules that read the path apply no URL decoding
  of their own (932130: `t:cmdLine` alone), so `/%24%28id%29` was not seen
  as `/$(id)`. The path ends at the first `?` of the raw URI, a fragment is
  dropped from all but `REQUEST_URI_RAW` and `REQUEST_LINE`, and the
  `REQUEST_URI` of an absolute-form URI starts at its path, as there.
  `REQUEST_URI_RAW` and `QUERY_STRING` stay raw.
- **`@rx` matches bytes, with DOTALL, as ModSecurity compiles it** (PCRE
  without UTF). Patterns ran in Unicode mode over text, so `\xe2\x80\x99`
  and `\x{e2}\x80[\x98\x99]` in CRS patterns (942430 and its siblings)
  meant U+00E2 and two control characters instead of the bytes of `’`, and
  `.` did not match a newline. Patterns now run over the value's bytes (a
  byte kept because it was not UTF-8 as itself); `\w`, `\d`, `\s`, `\b`
  and `(?i)` are ASCII; `\x{HH}` is a byte; `.` matches any byte. A pattern
  only Unicode mode can express (`\p{Greek}`, a class of non-ASCII
  characters) is compiled in Unicode mode, still over bytes and with DOTALL.
  Compiled programs are cached per rule as before.
- **`MULTIPART_STRICT_ERROR` and the `MULTIPART_*` flags are set.** They
  were classified as unimplemented, so the recommended rule 200003
  (`MULTIPART_STRICT_ERROR "!@eq 0"`) could never fire. The multipart
  processor now follows libmodsecurity v3's
  (`request_body_processor/multipart.cc`): the boundary is checked in the
  Content-Type, the body is read line by line as bytes, and part headers
  and `Content-Disposition` are parsed as strictly. It sets
  `MULTIPART_BOUNDARY_QUOTED`, `MULTIPART_BOUNDARY_WHITESPACE`,
  `MULTIPART_MISSING_SEMICOLON`, `MULTIPART_DATA_BEFORE`,
  `MULTIPART_DATA_AFTER`, `MULTIPART_HEADER_FOLDING`,
  `MULTIPART_INVALID_HEADER_FOLDING`, `MULTIPART_LF_LINE`,
  `MULTIPART_CRLF_LF_LINES`, `MULTIPART_INVALID_QUOTING`,
  `MULTIPART_INVALID_PART` and `MULTIPART_UNMATCHED_BOUNDARY`, and
  `MULTIPART_STRICT_ERROR` as v3's OR of them (with a duplicate part header
  and a parse error). `MULTIPART_FILE_LIMIT_EXCEEDED` is always 0: v3 sets
  it only while writing uploads to disk, which this engine does not do. A
  malformed body now sets `REQBODY_ERROR` and `REQBODY_ERROR_MSG`
  (`Multipart parsing error: ...`, as v3 words it) instead of being parsed
  leniently, so CRS 200002 sees it; the arguments read before the error are
  kept. A body processor failure is logged at debug level, not as a warning.

### API changes

- `VariableName::MultipartCrlfLfLines` is new (`MULTIPART_CRLF_LF_LINES`),
  and `MULTIPART_STRICT_ERROR` now parses as
  `VariableName::MultipartStrictError`; `MultipartStrictCheck` is kept and
  resolves the same way.
- `RequestData` gains `multipart: Option<MultipartFlags>`, and
  `variables::MultipartFlags` is exported.
## [0.13.3] - 2026-11-26

CRS conformance: 4,979 of 5,184 runnable cases, unchanged. Performance only: matched rules and matched data are identical to 0.13.2 on the CRS regression corpus.

### Performance

- The matched-data records that the phase 1 rules prepared at load are shared
  with each transaction until the caller reads them, instead of being copied
  into every transaction; the transaction copies only the last record when it
  still needs its variable and value. (#132)
- A `multiMatch` rule tests the original value and then each changed
  transformation stage as it is produced, and stops at the first qualifying
  match, instead of building every changed stage first. (#133)
- A rule whose request targets all need a collection or header that is absent
  from the request is handled as a miss without resolving its targets. Count
  targets, rules without targets, and targets outside the plan are evaluated as
  before. (#134)

## [0.13.2] - 2026-11-26

CRS conformance: 4,979 of 5,184 runnable cases, unchanged. Performance only: matched rules and matched data are identical to 0.13.1 on the CRS regression corpus.

### Performance

- Rules with `multiMatch` test successive transformation stages as needed
  and stop at the first qualifying stage.
- A target of an `@rx` rule is skipped when no value of the request
  collections it reads can match: the arguments, their names, the cookies
  and their names are measured once per rule run (longest text, and whether
  all are letters and digits or those and `-./:_`), and a target whose
  collections are all too short for the rule's shortest match is not
  resolved at all. The bounds are those of #128, so the same rules qualify;
  a counting target and any other variable are resolved as before. (#130)
- Skip evaluation when every target of a rule requires a request collection
  or a named header that is absent.
- Transactions build matched rule ID strings and rule messages when a caller
  first reads the corresponding list. Message macros still expand when the
  rule matches, and a blocking intervention immediately reports its rule IDs
  and log. (#131)
- Transactions share completed phase 1 match-data records with the ruleset
  until the caller first reads `matched_data()`.

## [0.13.1] - 2026-11-25

CRS conformance: 4,979 of 5,184 runnable cases, unchanged. Performance only: matched rules and matched data are identical to 0.13.0 on the CRS regression corpus.

### Performance

- A transaction that takes over the state prepared at load shares its `TX`
  variables with the ruleset instead of copying them, and keeps only what it
  sets or deletes itself. Every prepared variable was a copy of its key and
  value per transaction before. Reads, order and the `TX` API are unchanged.
  (#126)
- Every rule gets a plan when the ruleset loads, kept beside the compiled
  rules by phase and position. For a `TX:key` or `REQUEST_HEADERS:key` target
  it holds the key as the collection stores it and, for `TX`, where the
  variables a transaction shares hold it. A key is no longer lowercased for
  every evaluation, and a shared `TX` variable is read by position rather
  than by hashing its name. Any other target, and a rule that leaves a target
  out, is resolved as before. (#127)
- A value that is too short for a rule's regex is ruled out before the
  rule's transformations run, not after: a value made only of letters and
  digits, or only of those and `-./:_`, that is shorter than the shortest
  such match. This applies where every transformation of the rule keeps such
  a value in its alphabet and no longer (case folding, the URL, HTML, JS and
  CSS decoders, whitespace and null removal, and for letters and digits also
  comment removal, `cmdLine` and path normalization); a rule with any other
  transformation, a negated operator or a macro in its operand tests every
  value as before. (#128)

## [0.13.0] - 2026-11-23

CRS conformance: 4,979 of 5,184 runnable cases, unchanged.

### Behavior changes

- **`status` sets the response status of a rule that denies.** It was parsed
  and ignored, so `deny,status:429` answered 403. As in ModSecurity v3
  (`actions/data/status.cc`, `actions/disruptive/deny.cc`), `deny` now answers
  the status the rule names and 403 only when it names none. `block`, which
  denies here, takes the rule's status too and keeps the default status
  without one. A rule set that names a status other than 403 now answers
  that status. (#124)

### Performance

- `@rx` rules a value out before running the regex when the pattern's syntax
  shows it cannot match: the value is shorter than the shortest match, it is
  made only of letters, digits and `-./:_` while every match that short needs
  another byte, or it lacks a byte every match contains. Each check is a
  necessary condition read off the parsed pattern, so no result changes. A
  pattern that passes validation but cannot be built is now reported at the
  first value that reaches the regex. (#119)
- A `ctl:ruleRemoveTargetById` or `ctl:ruleRemoveTargetByTag` exclusion no
  longer makes a rule render the name of every value it inspects. The names
  are compared only for a target whose variable an exclusion names. CRS
  941010 excludes `REQUEST_FILENAME` from the rules tagged
  `xss-perf-disable` on almost every request, so those rules paid for a name
  per argument, cookie and header value without anything to compare. (#120)
- The rules phase 1 starts with are run once, when the ruleset loads, for as
  long as they read only `TX`: CRS opens with `SecAction`s and
  `SecRule &TX:x "@eq 0"` defaults, 25 rules before the first that reads
  the request. A transaction takes over what they leave behind (the `TX`
  variables, matched rules, matched data and messages) and goes on with the
  rule after them. The rules are run by the interpreter that runs them for a
  request, so no result changes. A transaction whose `TX` the caller took
  with `tx_mut()` before phase 1, or that records `setvar` effects, runs
  them itself as before. (#121)

## [0.12.0] - 2026-11-22

CRS conformance: 4,975 to 4,979 of 5,184 runnable cases.

### Behavior changes

- **An intervention's `msg` and `logdata` have their macros expanded** at
  the match, as ModSecurity logs them: `Inbound Anomaly Score Exceeded (Total
  Score: %{TX.BLOCKING_INBOUND_ANOMALY_SCORE})` reads with its score.
  `nolog` is recorded (`RuleMetadata::nolog`). (#108)

- **`t:normalizePath`, `t:normalizePathWin` and `t:escapeSeqDecode` are
  libmodsecurity v3's** (`normalise_path.cc`, `escape_seq_decode.cc`), ported
  step for step on bytes:
  - A relative path keeps the back-references it cannot resolve:
    `../.history` stays as it is, where it lost its `../`.
  - A path ending on a back-reference is normalized as v3 leaves it:
    `/a/b/..` is `/a`, and `/foo/..` and `a/..` are empty.
  - Only `normalizePathWin` treats a backslash as a separator;
    `normalizePath` leaves `a\b\c` as it is.
  - `escapeSeqDecode` decodes `\a \b \f \n \r \t \v \\ \? \' \"`, `\xHH` and
    up to three octal digits; any other escaped byte becomes that byte, its
    backslash dropped; a lone trailing backslash stays. `\u` is not an
    escape there, as in v3. (#106)

- **A `%{...}` macro expands any variable the engine resolves**, as
  libmodsecurity does: a member of any collection (`%{ARGS._method}`, which
  CRS 920650 compares with the request's method) and a bare variable name
  (`%{REQUEST_METHOD}`, `%{REMOTE_PORT}`), in operator arguments and in
  `msg`/`logdata`. Only TX, request headers and `MATCHED_VAR*` expanded; any
  other collection was empty, and a bare name read TX. A bare name that is no
  variable still reads TX outside numeric operators, and still leaves a
  numeric operator unable to match, with its load-time warning. (#109)

### Added

- A key selection whose regular expression does not compile is reported at
  load, naming the rule and the expression: a rule's target (`ARGS:/bad(/`,
  which then inspects nothing) or exclusion (`!ARGS:/bad(/`, which then leaves
  nothing out), a `SecRuleUpdateTargetById` target, or a
  `ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag` target (once per
  distinct directive). It still matches no key, as in ModSecurity v3.
  `KeyRegex::error` gives the reason. (#115)

- `Transaction::messages()`: a `RuleMessage` for each matched rule that logs
  (every rule but a `nolog` one, as v3's `m_saveMessage`), with its id, `rev`,
  `msg`, `logdata`, severity, `ver`, maturity, accuracy and tags, its macros
  expanded at the match. `RuleMessage::log_line()` renders it as v3's
  `RuleMessage::_details` does (`rule_message.cc`): `msg` as written, `data`
  cut at 200 bytes (`limitTo`) and, with `rev`, `ver` and the tags, escaped
  by `toHexIfNeeded` with `"` and `\` as `\xHH`; then the line through
  `toHexIfNeeded` as `RuleMessage::log` does. The file, line, hostname, URI,
  unique id and reference fields are the embedding application's. (#108)

- `Transaction::request_body_error()`: `REQBODY_ERROR_MSG`. (#108)

- `Transaction::set_response_status(status, protocol)`: `RESPONSE_STATUS` and
  `RESPONSE_PROTOCOL`, for an application that runs the response phases.
  (#108)

### Performance

- Evaluating a rule no longer copies the values of its targets into one list
  before testing them. Each target's values are tested from the list the
  resolver returned, which removes an allocation, its regrowth and a copy of
  every value for each rule evaluated. (#111)
- Evaluating a rule no longer builds a list of each target's values. The
  resolver hands every value to the rule as it finds it
  (`VariableResolver::visit`), so a rule allocates nothing for the values it
  only looks at, and an operand with macros is expanded only once a rule has
  a value to test. (#116)
- A match is recorded with fewer copies. The variable and value a rule
  matched on are moved into `MATCHED_VARS` and from there into the rule's
  `matched_data()` entry when the next match replaces them, where each was
  copied twice before; a rule matching on one value no longer allocates a
  list for it; and a rule's message is built once, not copied from a copy of
  its metadata. (#117)

### API changes

- `CompiledRule` gains a public `metadata` field (what a match reports,
  prepared at load), which breaks code that builds one with a struct literal.
  (#108)

- `RuleMetadata` gains a public `nolog` field. (#108)

## [0.11.0] - 2026-11-22

CRS conformance: 4,969 to 4,975 of 5,184 runnable cases.

### Behavior changes

- **`multiMatch` runs the operator at every stage of the transformation
  pipeline**, as ModSecurity does: on the value before any transformation and
  after each transformation that changed it. It was parsed and ignored, so the
  operator saw only the last stage. CRS 930110 finds `..\` before `t:cmdLine`
  removes the backslash, and 934100 finds `new Function (` before
  `t:base64Decode` turns it into bytes. The flag is
  collected at load (`CompiledRule::multi_match`, a new public field).

- **`@detectXSS` gives libinjection's verdict.** It used to be a set of
  regular expressions and keyword lists. Those flagged text that libinjection
  clears, such as `online=1`, `javascript:alert(1)` without a tag, or
  `document.cookie`, and missed what libinjection flags, such as
  `<div style=...>`, `<!DOCTYPE`, `xmlns:` attributes or `<x:script>`. It is
  now a port of libinjection v4.0.2's XSS detector and the HTML5 tokenizer it
  runs on, so the verdict matches C libinjection. Some inputs that matched
  before no longer do, and some that did not now do. A match reports the whole
  input (`TX:0` with `capture`), as ModSecurity v3 does, rather than a label.
  CRS 941100 tests 2 and 3 now pass. (#105)

### Performance

- `@detectXSS` takes about a third of the time per call on a mixed corpus of
  CRS payloads, libinjection test data and ordinary values (about 230 ns
  against 660 ns). Input with neither `<` nor `=` cannot be XSS for
  libinjection and returns at once. (#105)

- A transformation no longer runs on a value it cannot change. `lowercase`
  built a lowercased copy and `urlDecodeUni`, `jsDecode`, `cssDecode`,
  `cmdLine` and others rebuilt the value character by character, then found
  the result equal and dropped it. Each now first scans for the bytes it
  reacts to (`%`, `\`, `&`, an uppercase letter, ...) and the pipeline skips
  it when there are none. (#110)

### API changes

- `Transformation` gains `leaves_unchanged`, the scan described above. It has
  a default that returns `false`, so an existing implementation compiles and
  runs as before. (#110)

### Fixed

- **An operator argument with a macro that does not compile after expansion
  no longer ends the phase.** `@rx %{request_headers.x}` with a value that is
  not a valid pattern returned an error, and the rules after it in the phase
  did not run. As in ModSecurity v3 (`operators/rx.cc`), it is now neither a
  match nor a mismatch: the rule does not fire, negated or not, and evaluation
  continues.
- **`!@rx %{...}` keeps its negation.** The argument was also compiled once as
  written at load; `%{...}` is often not a valid pattern, so the rule was
  treated like an invalid fixed pattern, which drops the negation and logs an
  error. The expanded pattern then ran without it. Arguments with a macro are
  no longer judged at load.

## [0.10.0] - 2026-11-21

### Behavior changes

- **Regex key selections fold ASCII only and match keys as bytes**, as
  ModSecurity v3 compiles them (PCRE caseless, without UTF): `!ARGS:/^session/`
  still leaves `SESSION`, and no longer leaves `ſession` (U+017F). `\w`, `\d`
  and `.` are ASCII and single bytes there too.

### Performance

- A regex selection or exclusion (`ARGS:/^user/`, `!REQUEST_COOKIES:/__utm/`)
  is compiled once, as the rule is read, and one compiled program serves every
  rule and thread naming it. `cached_regex` handed out a clone per use, and a
  cloned `Regex` starts with an empty cache pool, so each match allocated the
  matcher's scratch space again: once per cookie for each CRS rule excluding
  `/__utm/`, and once per argument for each regex exclusion.

- What a match does (`setvar`, `ctl:`, flow and disruptive action) is
  worked out per rule at load and read in place, and a `setvar` no longer
  copies its collection, name and operation before it is applied. (#103)

### API changes

- `Selection::Regex` holds a `KeyRegex` (compiled), not the pattern text;
  `KeyRegex::as_str` gives the text.
- `VariableSpec::exclusions` is a `Vec<TargetExclusion>` (parsed), not
  `Vec<String>`; `TargetExclusion::text` gives the text.
- `Collection::get_regex`, `HashMapCollection::iter_regex` and
  `TxCollection::iter_regex` take a `&KeyRegex`.
- `CompiledRule` gains a public `on_match` field (the prepared result of its
  actions), which breaks code that builds one with a struct literal. (#103)

## [0.9.0] - 2026-11-21

No change to what rules match. `CompiledRule` gains two public fields
(`tags`, `skip_after_index`), which breaks code that builds one with a struct
literal; hence the minor version.

### Performance

- Rule targets and `%{...}` macros read collections in place:
  `HashMapCollection` and `TxCollection` gain `iter`, `values` and
  `iter_regex`, which hand out what `all`, `get` and `get_regex` used to
  collect into a list first. (#98)
- A rule's tags and the position its `skipAfter` resumes at are prepared
  at load, so `ctl:ruleRemoveTargetByTag` no longer scans the actions of
  every later rule and a jump no longer looks its marker up by name. (#100)

## [0.8.1] - 2026-11-21

A security fix: with the OWASP CRS at blocking paranoia level 3, attacks were
not blocked. Upgrade if you run level 3; levels 1, 2 and 4 are not affected.

### Fixed

- **`skipAfter` to a marker directly after the rule skips nothing.** It used
  to skip the rest of the phase, as for a marker that is not ahead. CRS rule
  files end with their paranoia-level gates directly before the file's end
  marker, and at paranoia level 3 those gates fire in the files without
  level-4 rules, so from `REQUEST-911` on nothing was evaluated, including
  the blocking evaluation: a level-3 deployment did not block. Levels 1, 2
  and 4 were not affected. (#97)

## [0.8.0] - 2026-11-21

CRS conformance: 4,949 to 4,969 of 5,184 runnable cases.

### Behavior changes

- **Regex key selections compare keys case-insensitively**, as in ModSecurity
  v3: `ARGS:/^user/`, `TX:/.../` and `!ARGS:/.../` now match keys in any
  case. CRS 922110 now sees the multipart Content-Type keys 922150 sets. Unlike
  v3, which folds ASCII only, non-ASCII letters fold too. (#83, by PQCrypta)

- **`@detectSQLi` gives libinjection's verdict.** It used to be a set of
  regular expressions and a small fingerprint list, which matched ordinary
  crawler User-Agents (AhrefsBot, PetalBot, `meta-externalagent`, ...) under
  CRS 942100 and missed some injections. It is now a port of libinjection
  v4.0.2's SQLi detector: the same tokenizer, folding, fingerprint list and
  false-positive filter, so the verdict and the reported fingerprint (`TX:0`)
  match C libinjection. Some inputs that matched before no longer do, and some
  that did not now do. (#84)
- **Rules after a form feed, vertical tab or Unicode space are loaded.** Any
  whitespace character other than space, tab or carriage return between
  directives used to end the configuration silently, dropping every directive
  after it. Those characters now separate tokens, and U+0085, U+2028 and
  U+2029 end a line or a comment. v3 accepts none of them, so the load logs
  one warning per distinct character with its position. Content that used to
  be dropped is now parsed, so an error in it surfaces at load. (#79)
- **An unquoted argument keeps a leading backslash.** `SecRule REQUEST_URI
  \.php$` compiled `.php$` and now compiles `\.php$`; `Include
  \\server\share\rules.conf` and `SecMarker \name` keep theirs too. A stray
  backslash outside a word is still ignored, now with a warning. (#79)
- **A numeric operator with a bare macro name never matches.** `@gt
  %{REMOTE_PORT}` was expanded as `tx.REMOTE_PORT` and compared against 0. v3
  reads a bare name as the variable, which the engine cannot resolve in an
  operand, so `@eq`, `@gt`, `@lt`, `@ge` and `@le` with a bare name other than
  `MATCHED_VAR` or `MATCHED_VAR_NAME` are handled like a macro on an
  unresolvable collection: no match, and one load warning per macro. Other
  operators and `setvar` still read a bare name from TX. (#87)

### Performance

- `@rx` answers a value that does not match without allocating capture
  slots. (#91)
- A rule's message, tags and other metadata are collected when it
  intervenes, not copied on every match. (#92)
- `%{...}` macros in operands and `setvar` are expanded without running a
  regex, and whether an operand holds one is decided at load. (#93)
- Rule targets are resolved without copying each variable's name and
  value; a name is rendered only for a value that matches. (#94)

## [0.7.0] - 2026-11-21

CRS conformance: 4,900 to 4,949 of 5,184 runnable cases.

### Behavior changes

Changes that alter what loads or what rules match. Read these before
upgrading.

- **A missing literal `Include` is a load error.** It used to be skipped
  silently. A glob with no matches is still allowed. A relative path is now
  tried as given (relative to the working directory) first and beside the
  declaring file second, as in ModSecurity v3; 0.6.0 tried the other order, so
  a config where both files exist can now load the other one. The limit of 100
  `Include` directives is replaced by a nesting limit of 100 levels, and a file
  that includes itself is reported as a cycle. A glob match that cannot be
  inspected, such as a dangling symlink, is skipped with a warning.
  Configuration includes load atomically: a failed load leaves the previous
  configuration in place. (#76)
- **`SecRuleRemoveByTag` and `SecRuleRemoveByMsg` are supported.** They were
  previously logged and skipped, so the rules they name ran. Like
  `SecRuleRemoveById`, they apply to the whole ruleset wherever they are
  declared, and remove a chain with its starter. Tags and messages are
  compared exactly against the rule text. (#77)
- **The engine no longer writes TX score variables.** At the end of every
  phase it used to overwrite `tx.anomaly_score` and seven per-category scores
  (`tx.sql_injection_score`, `tx.xss_score`, ...) from an internal tracker, so
  a score a rule set in one phase read 0 in the next, and those variables
  existed even when no rule had set them. TX is now left to the rules, and
  `Transaction::anomaly_score()` reads `TX:anomaly_score`. The public
  `AnomalyScore` type remains but the engine no longer uses it. (#81)
- **Literal TX assignments keep their spelling.** `setvar:tx.code=007` stored
  `7`; it now stores `007`, so a later string comparison sees what the rule
  wrote. (#78)
- **`setvar` into a collection other than TX is skipped, with a warning.**
  Writes to `ip.`, `session.`, `user.`, `global.` or `resource.` used to land in
  TX under the same member name, so `setvar:ip.score=1` overwrote `TX:score`.
  They are now removed when the rules load, with one warning per collection,
  and the rest of the rule still runs. (#78)
- **CRS rules gated on `ctl:ruleRemoveByTag` take effect.** CRS sampling mode
  (901410, 901450) and the 905110 exception for Apache's internal dummy
  connection now work. Embedders must pass the real client address
  (`Transaction::set_client_addr`); a loopback `REMOTE_ADDR` with a matching
  request skips the CRS. 905100 stays inert (see
  [`docs/v3-compatibility.md`](docs/v3-compatibility.md)). (#67)
- **`setvar` arithmetic saturates** at `i64::MIN` and `i64::MAX`. An operand
  outside the range, including one expanded from request data
  (`=+%{tx.1}`), used to panic in builds with overflow checks; it can no
  longer crash a transaction or wrap a score below a blocking threshold. (#82)
- **Numeric operators compare empty and non-numeric operands as 0.** `@eq`,
  `@gt`, `@lt`, `@ge` and `@le` read both sides as v3 does (`atoll`/`stoi`):
  leading whitespace skipped, an optional sign, digits up to the first other
  byte, 0 if there are none. Previously such an operand was a no-match, and a
  negated rule (`!@eq 0`) then matched: the recommended configuration's
  request body checks (200002, 200003) denied requests whose value was empty.
  An argument using a macro on a collection the engine cannot resolve
  (`%{env.MAX_LEN}`) is the exception: the rule never matches, and the load
  logs one warning per macro with the number of rules affected. (#80)
- **`t:urlDecodeUni` folds full-width ASCII escapes** (`%uFF01`..`%uFF5E`) to
  the ASCII characters they stand for, so `%uFF1C` decodes to `<`. Literal
  full-width characters in the input are left as they are. (#71)

### Added

- `ctl:ruleRemoveByTag` and `ctl:ruleRemoveTargetByTag`. Tags match exactly
  and case-sensitively; removals accumulate and affect rules evaluated
  afterwards. (#67)
- `UNIQUE_ID`: each transaction gets a distinct, unpredictable identifier.
  `Transaction::set_unique_id` replaces it with the application's own request
  ID, which must not be client-controlled. (#67)
- `FILES_SIZES` and `FILES_COMBINED_SIZE`, measured in bytes by the multipart
  processor, which now splits the body as bytes. CRS 920410's upload limit is
  enforced. (#67)
- `ctl:forceRequestBodyVariable` is accepted. It has nothing to do:
  `REQUEST_BODY` always holds the raw body. (#67)
- A benchmark of request latency against the full OWASP CRS 4.25.0, with
  setup in `benches/README.md`. (#69)

### Fixed

- `t:normalizePathWin` emits forward slashes, and converts backslashes before
  resolving path components. (#70)
- `t:utf8toUnicode` encodes non-ASCII code points in the IIS `%u` form. (#72)
- Rule IDs in balanced quotes (`id:'942100'`) parse, with the same range checks
  as unquoted IDs. (#73)
- `@ipMatch` matches IPv4-mapped IPv6 addresses against the masked network
  number, for inline and file-based lists. (#74)
- A single-quoted `SecRuleRemoveByTag` or `SecRuleRemoveByMsg` value is
  unquoted, and a trailing `\` followed by a blank line no longer pulls the
  next directive into the value. (#77)
- When an unknown directive is skipped, the line after it is no longer
  swallowed if the directive ends in a comment. (#76)

### Performance

- Phase rules are borrowed from the compiled ruleset instead of copied for
  every request. (#75)
- Multipart bodies are split with `memchr::memmem`. (#67)

## Earlier releases

0.1.2 through 0.6.0 are tagged in Git (`v0.1.2` ... `v0.6.0`); see the tags
and the commit history for what each contains.

[Unreleased]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.3...v0.14.0
[0.13.3]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/zentinelproxy/zentinel-modsec/compare/v0.6.0...v0.7.0
