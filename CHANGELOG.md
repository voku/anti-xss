# Changelog

### master (unreleased)

- fix: an event name in the text (e.g. "onend" or "onload" as a word) is not removed and reported as XSS anymore just because there is a ">" somewhere behind it in the string (e.g. of a later tag): '<p>onend</p> onend <p>onend</p>' was changed to '<p>onend</p>  <p>onend</p>' and "the onload event handler: <code>img</code>" to "the  event handler: <code>img</code>"; the ">"-rule now only applies to a name in a tag (the next "<" or ">" behind it is a ">"), a name with an "=", "&equals;" or "(...)" behind it or at the end of the string is still removed, as is an event name as a quoted attribute value (e.g. 'alt="onerror"', because e.g. WML '<onevent type="ontimer">' and XLink 'xlink:actuate="onLoad"' use such values); thanks to the test cases of the "a-sadr/anti-xss" fork
- tests: regenerate the differential corpus (27 of 2000 results changed, all an event name in the text in front of a "<", "found" changed from true to false for 11 of them, all reviewed; checked in Chromium also inside a tag and an attribute of a template: no event handler) and update the "xss_v3" fixture, add the fork's cases to "BenignContentRegressionTest" and "testEventNamesInATagOrAtTheEndAreStillRemoved()"
- dependencies (#232): requires "voku/portable-utf8" 7.0 and "voku/portable-ascii" 3.0, which fix the gaps that anti-xss had to work around; until they are tagged, "composer.json" pins both to commits of their master branches ("dev-master#<commit> as 7.0.0" / "as 3.0.0"), so this must be changed to "^7.0" / "^3.0" before a release; until then, a project that installs "voku/anti-xss" "dev-master" must require both packages with the same constraints in its own (root) "composer.json", because Composer reads commit references and inline aliases only there
- refactor (#232): the local copies and workarounds are removed, the vendor methods are called instead: "_remove_bom()" ("UTF8::remove_bom()" removes a run of BOMs now), "_remove_invisible_characters()" ("UTF8::remove_invisible_characters()" removes nested url-encoded control characters in linear time and keeps a form feed as whitespace), "_rawurldecode()" ("UTF8::rawurldecode()" decodes "%uXXXX" without PCRE), the replacement of form feed / vertical tab before "UTF8::replace_diamond_question_mark()" (which no longer deletes control characters without ext-mbstring) and the "htmlspecialchars(..., ENT_SUBSTITUTE)" round trip for invalid UTF-8 ("UTF8::replace_invalid_utf8()"); a PCRE failure in a vendor method is still neutralized and reported (fail closed), the vendor methods now return their input unchanged then (not "")
- performance (memory, #233): less memory for large inputs (at 128 kB, the max. of "FuzzTest::testRandomInputsNeedLinearMemory()": PHP 8 37.5 => 21.3 bytes per input byte, PHP 7.1 53.5 => 29.4; at 2 MB the worst inputs: 31.2 => 20.0), the output is unchanged: "UTF8::replace_diamond_question_mark()" is not called for valid UTF-8 without U+FFFD (it copied the string at every pass and nesting level), a quoted attribute value is not held twice while it's cleaned (only the value, not also the whole attribute), the "visited" bitmap of the tag scan has one byte per '>', '"' or "'" (not per byte of the string), the cache of nested "xss_clean()"-calls keeps at most as many bytes as the input has (min. 64 kB, max. 8 MB as before), and quoted evil attributes are found one by one with PHP >= 7.4 ("preg_match_all()" kept ~650 bytes of arrays per match, e.g. 84 MB for '<b ' . str_repeat("'<p>\ronclick=", 107000); PHP < 7.4: 137 => 98 MB)
- fix: an evil attribute added via "addEvilAttributes()" as a regex with a group (e.g. "data(x|y)evil") is removed with its quoted value (only the name was removed, the value was left in the tag)
- tests: lower the limits of "FuzzTest::testRandomInputsNeedLinearMemory()" (PHP 8: 48 => 28, PHP 7: 60 => 36), add "SecurityRegressionTest::testEvilAttributeRegexWithAGroupRemovesTheWholeQuotedAttribute()" and a memory budget for quoted evil attributes
- breaking (security): a quoted "href" / "src" (also e.g. "xlink:href") with XSS in it is emptied now (or set to the replacement, see "setReplacement()"), like the link / image callback already did in other cases; before, the filters only removed the dangerous part and kept the rest, which is still a URL, e.g. 'href="javascript&colon;x=1//evil.example"' was changed to 'href="//evil.example"' (a link to another host), 'href="javascript:alert(1)"' to 'href="(1)"' and the encoded payload of a "data:" URL was kept as a relative URL; other attributes (e.g. "title", "data-src") keep what is left, as before (the browser test "ghsa-v42h-26cv-jpgq" only passed before, because a ">" in the value ended the tag)
- tests: update the expectations and fixtures for the emptied URLs (the differential corpus is unchanged), add "SecurityRegressionTest::testUrlAttributesWithXssAreEmptied()"
- fix: a ">" in a quoted attribute value does not end "<a>", "<img>", "<audio>", "<video>" and "<source>" anymore: e.g. '<img src="a.png" alt="a > b">' was changed to '<img src="a.png" > b">' and reported as XSS (and '<a href="#" title="<img src=x onerror=alert(1)>">' to '<a href="#">">'); the attributes are read with the states of the HTML tokenizer now (a quote only starts a value behind the "=", so e.g. '<a title=x>y' still ends at the first ">"), the removal of "javascript:" and other filters in these tags work as before; the harmless-input property test now also uses a raw ">" in the values of "<a>" and "<img>"
- tests: regenerate the differential corpus (38 of 2000 results changed for the ">" fix, "found" is unchanged, all reviewed) and update the fixtures
- fix: a "<" + whitespace is text (like in the HTML tokenizer), so it is not encoded and reported as XSS anymore (e.g. "a < (b)" or "if a &lt; b && c"), and in "<p>1 < 2</p><b>x</b>" the "<" of every following tag is not encoded anymore; so the side effects of a changed string are gone, too (e.g. a removed zero width joiner in "क्‍ष" or an emoji sequence next to it)
- fix: a tag name that only starts with the name of an evil tag is another element and is not encoded and reported as XSS anymore (e.g. '<header class="x">' for "head", '<metadata-list>' for "meta", '<styled-box>' for "style" or '<stylesheet xmlns="...">'); "<script/src=...>", "<script\v...>" and "<xml:namespace ...>" are still encoded
- fix: "isXssFound()" is false (not null) after "xss_clean()" of an empty array
- tests: add a property test for false positives ("FuzzTest::testRandomHarmlessInputsAreUnchangedAndNotReported()"): random harmless html (also html5 / custom elements, entities, quoted "<" / ">" in values), text (also multilingual text, emoji with zero width joiners, combining chars, "1 < 2") and nested arrays must be returned unchanged with "isXssFound() === false", also on a reused instance; in an array with one inserted payload only that item may change
- tests: regenerate the differential corpus (46 of 2000 results changed for the two fixes above, "found" changed from true to false for 4 harmless texts, all reviewed) and update the fixtures (only tags that are kept now, each also returned unchanged on its own)
- tests: add "FuzzTest" (found the four issues above): seeded random html / token inputs (with obfuscated attribute values, entities and random edits) must give output without an evil tag, event handler, evil attribute, "javascript:" URL, executable "data:" link or markup that is still open at the end, also if PCRE fails (small "pcre.backtrack_limit", no JIT); random repeated inputs must need linear time (also compared with harmless html of the same size) and memory; "ANTI_XSS_FUZZ_SEED" (a number or "random") and "ANTI_XSS_FUZZ_RUNS" (a multiplier) run other or more inputs
- performance: the regex for "style"-attributes in "_remove_evil_attributes()" needed quadratic time with the PCRE of PHP < 7.3 (e.g. 512 kB: 29.7 s, now 0.16 s)
- security: fix an XSS-filter bypass via an unquoted attribute value that contains something like a quoted attribute (e.g. an entity-encoded "data:text/html;base64" link in an unquoted "href" with "#x='y'" behind it): the entities of the tag were then not decoded at all, so the URL was returned unchanged with "isXssFound() === false"; the entities in the unquoted values are decoded now, also next to quoted attributes (the quoted ones are still cleaned on their own, and entities in attribute names are kept)
- security: fix a denial of service via many distinct quoted attribute values (each is cleaned with a nested call) with a long run of "<" / "%3C" and an evil attribute name without a quoted value (~0.25 s per value, e.g. 9.6 s for 40 values in 400 kB): the old regex "(.*)(<[^>]+(?<!\p{L}))(?:evil)...(.*)" in "_remove_evil_attributes()" backtracked over the whole string and removed only the last match per call; the evil attributes with a quoted value are removed in one linear pass now (with the same rules: behind a "<" in the same tag)
- security: bogus comments ("<!", "<?" and "</" + no ASCII letter), comments and CDATA sections that are still open at the end of the returned string are encoded and reported, too (e.g. "a<![x&gt;" or "a</ x%3E"): the page continues behind the string, so the browser would end them only at the next ">" of the page and swallow the markup in between; closed ones (e.g. "<![endif]>", "<?x?>", "<!-->") are kept
- security: fix a denial of service via one tag with many different attributes (e.g. '<a aaa=""aab=""aac=""...>': 26 kB needed 20 seconds, if a nested "window.loc.innerHTMLation" prefix keeps the main loop running): the quoted attributes of a tag were collected with one "preg_match()" + "str_replace()" + "substr_count()" over the rest of the tag per attribute (quadratic runtime, repeated in every pass of the main loop for "<a>" / "<img>"); "_filter_attributes()" and "_decode_entity()" now find them in one pass (same regexes, the search still ends if no quoted value can follow)
- security: the attribute values are checked as they are in the tag: e.g. "<area title="x" href='&#106;avascript:alert(1)//title="x"y'>" kept the encoded "javascript:", because the value was checked without the already removed 'title="x"' and its cleaned text was then not found in the tag
- fix: an attribute is not removed from the rest of the tag anymore, so harmless html like '<img src="a.png" data-src="a.png">', '<a href="x" data-href="x">' or '<img src="a.png" alt=\'the src="a.png" attribute\'>' is kept and not reported as XSS (before: '<img src="a.png">', '<a href="x">', '<img src="a.png" alt=\'the  attribute\'>'), and the rest is not glued together to a new attribute (e.g. '<a a="b" hra="b"ef="x">' was changed to '<a a="b" href="x">')
- security: fix an XSS-filter bypass via the "srcdoc"-attribute in text next to html-tags (e.g. '<b>" srcdoc="&lt;img src=x onerror&#61;...&gt;', printed into an attribute of an "<iframe>" by the application): the fix from 4.1.47 only removed the encoded spellings of "script"-tags, but a browser decodes every escaped tag, event handler or char in "srcdoc" again; "srcdoc" is an evil attribute now, and it is also removed wherever an attribute name can start without a html-tag around it (at the start, after whitespace, "/" or a quote)
- breaking (security): the "srcdoc"-attribute is removed instead of cleaning its value, also on allowed iframes ("removeEvilHtmlTags(['iframe'])"); "removeEvilAttributes(['srcdoc'])" allows it again
- tests: regenerate the differential corpus (83 of 2000 results changed, all reviewed)
- security: fix an XSS-filter bypass via a PCRE failure in "_decode_entity()": a quoted attribute value of ~1 MB (or a bare word of ~500 kB) exhausted "pcre.backtrack_limit", which was taken for "no more attributes", so that e.g. an entity-encoded "javascript:" in an attribute behind it was returned unchanged with "isXssFound() === false"; the tag is decoded as a whole and reported now (fail closed)
- security: fix XSS-filter bypasses where the browser does not see what the filters saw: every char of a never-allowed URL scheme can be a numeric character reference and tabs / newlines (also encoded, e.g. "&#13;") can be between them ("j&#97;vascript:", "java&#13;script:"); numeric references without ";" are terminated before invalid UTF-8 bytes are removed ("&#58\xE9..." on a windows-1252 page); evil tags with a non-ASCII XML namespace prefix are checked as "<x:script>" (XHTML pages); event handlers are also removed from tags with non-ASCII names (XHTML pages); evil attributes that are plain names (e.g. "style", "formaction") are also removed behind a ">" in a quoted value ('<p title=">" style="...">'); the attribute filters also run on the original string, if only the decoded copy was clean (e.g. '<p a=&quot; ongesturestart=... b=&quot;>')
- security: html-tags that are still open at the end of the returned string are encoded and reported, read with the tag states of the HTML tokenizer (e.g. "<a &gt;", "<a %3E", "<b title='>", an unclosed "<!["), and also a "<" as the last char (e.g. "500<" + "script src=//example.com/x.js>" from two fields that are printed next to each other)
- security: without "ext-mbstring", raw form feeds / vertical tabs were deleted before the filters ran (via "UTF8::clean()"), so that e.g. "<img\fsrc=x\fonerror=...>" was returned unchanged; they are handled as whitespace now, and a PCRE failure in that vendor call fails closed, too
- security: fix denial of service issues, where crafted input was removed only one layer / one item per pass, so that all filters ran again and again over the whole string (up to minutes of CPU for < 100 kB): bare entity names ("&amp &aMp;aMp;..."), many evil attributes in one tag ("form=x form=x ..."), adjacent or alternating event names ("oncutoncut..."), nested script tags (they re-cleaned every link), leading Windows-1252 BOMs ("ï»¿ï»¿..."), and nested attribute values that were cleaned again in every pass (the results of the nested calls are cached per "xss_clean()"-call now)
- security: the main filter loop is limited to 10 passes per "xss_clean()"-call (before: 100 per loop, and the limits of the nested loops multiplied); of input that needs more passes (e.g. "windowwindow.location.location" nested > 10 times), only plain text is kept and it is reported as XSS, instead of a "non-converging sanitization loop" exception
- security: fix regex denial of service issues: the XML namespace prefix in the script-tag regexes ("<____...", "¼a¼a...", regression from 4.1.47), the never-allowed "data:" and 'src="...js"' rules, "_sanitize_naughty_javascript()" on > 500 kB of "eval(", and without PCRE JIT: long attribute names, unclosed "<!--" and repeated "href=" / "src="
- security: fix memory amplifications (regressions from 4.1.47): a tag with many "<" needed ~66x its size (18-byte placeholders for "&lt;" / "&gt;", now 3 bytes) and a tag with many "&name" ~40x ("preg_match_all()" in "_entity_decode()")
- fix: a "data:" URL with a tab-split "base64" in front of a space is removed (e.g. "data:text/html;ba\tse64 ,..."), an encoded script tag with a numeric character reference in its name is detected, and the regex fallback of the event handler removal does not keep other handlers inside of what looks like the value of an allowed event handler
- breaking (security): a string that ends with "<" or inside of a html-tag is changed and reported now (e.g. "a <" => "a &lt;"), named entities are only decoded with their ";" (the bare name elsewhere in the string no longer decodes e.g. "&COLON;"), and for '<b form form=1 =2>' the tokenizer rules decide what the value of an evil attribute is
- tests: regression tests for all of the above, and the differential corpus was regenerated (72 of 2000 results changed for the "<" at the end, 1 for the open tags, all reviewed)

### 4.1.50 (2026-11-19)

- security: "xss_clean()" fails closed, if PCRE fails (e.g. "pcre.backtrack_limit" exhausted, also with "pcre.jit" disabled): before, e.g. "pcre.jit=0" + "pcre.backtrack_limit=1" returned '<script>alert(1)</script>' unchanged with "isXssFound() === false", because a failed "preg_replace()" erased the string before the backup (also inside "portable-utf8", e.g. "UTF8::rawurldecode()" / "UTF8::remove_invisible_characters()"), and other steps kept the unfiltered string ("$tmp ?? $str"); every PCRE call on the cleaning path was checked: a failed guard now runs its step, a failed removal uses a non-regex fallback ("_failClosedRemoveAttributesByName()" or the one terminal fallback "_failClosedNeutralize()": decode character references, remove ":", "+" and control chars, HTML-encode everything incl. every remaining "&", so that the result has no tag and no URL scheme, also in a quoted attribute), the "portable-utf8" calls are checked via "preg_last_error()", and "%uXXXX" is decoded without PCRE (a failure in "portable-utf8" there was hidden by a later successful PCRE call)
- tests: add "PcreFailureTest" (every "pcre.jit" 0 / 1 + "pcre.backtrack_limit" 1 - 1000 setting in a separate PHP process, also for the code coverage; the existing test only used a tight limit with the JIT enabled, which hides most failures) and direct tests of the fail-closed fallbacks
- security: remove every event handler attribute ("on" + ASCII letters as attribute name, e.g. "ongesturestart", "onwebkitmouseforcedown" or a future event), not only the names on "_never_allowed_on_events_afterwards"; the attributes are found with the rules of the HTML tokenizer (from every possible start tag), so text and attribute values like 'title="onreading mode"', 'data-onclick' or "on:click" are kept (WebKit gesture / force-touch events were not on the list and stayed executable in Safari)
- security: with the old list, 264 - 281 (depending on the payload) of 514 event names known to the specs and browser engines survived "xss_clean()"; now none does (checked in PHP and in Chromium, also for random unknown names)
- fix: an event name directly after a "-" is not removed from text and attribute names anymore (e.g. 'data-onclick="..."' was changed to 'data-="..."', 'aria-onfocus-hint' to 'aria--hint')
- breaking (security): unknown "on..." attributes with a value are removed now, e.g. '<x onxxx=1>' (they were kept as unknown names before); "removeNeverAllowedOnEventsAfterwards()" still allows the removed names
- tests: add "EventHandlerAttributeTest" (contract, syntax variations, seeded random event names, parser contexts, public API, runtime budget / fail-closed fallback), benign content cases and a Chromium browser test ("tests/browser/event-handler-attributes.php", also in CI)
- tests: add "tests/fixtures/browser-event-handlers.txt" (514 names, generated from pinned upstream revisions by "build/event-handlers/extract.py") as a test resource; the runtime list is unchanged; names that start with "on" but are not "on" + ASCII letters are listed there as "excluded" (currently none), so that a new one shows up in the check
- tests: regenerate the differential corpus (18 of 2000 results changed, all reviewed)

### 4.1.49 (2026-11-18)

- fix regression from 4.1.47: harmless HTML from Microsoft Word / Excel (e.g. "<o:Title>", "<x:Selected/>", "<x:Header>", "<x:FormulaHidden/>") was encoded and reported as XSS; a tag with an XML namespace prefix is now only treated as an evil tag, if its local name is exactly the (lowercase) evil tag name (e.g. "<x:script>")
- fix regression from 4.1.47: ANSI color codes (e.g. "ESC [ 32 m") were removed and reported as XSS; only the ISO-2022-JP escape sequences ("ESC (" and "ESC $") are treated as XSS now
- tests: add a regression test for harmless real-world content (unchanged + not reported as XSS, like in 4.1.46)
- tests: the browser tests initialize their "payload executed" flags before any payload is rendered
- tests: add a deterministic differential corpus (2,000 seeded inputs, compared with the results of 4.1.48 / 4.1.47)
- ci: raise the Infection gate for changed lines from 65% to 70% MSI (measured: 73.7% for 4.1.47, 97% for 4.1.48)

### 4.1.48 (2026-11-18)

- security: fix a memory-amplification (denial of service) regression from 4.1.47: the event-handler removal needed ~150x and the html-tag scan ~35x the memory of the input (e.g. 1.5 MB of " onclick" needed > 200 MB); both now need ~4x (like 4.1.46)
- add memory-budget regression tests (in a separate PHP process with a fixed "memory_limit")
- add a Chromium browser test for the XSS-filter bypasses fixed in 4.1.47 (GHSA-v42h-26cv-jpgq), incl. a raw negative control

### 4.1.47 (2026-11-17)

- security: fix an XSS-filter bypass via a numeric character reference without ";" (e.g. "&#x3a" / "&#58") followed by a char that is removed before decoding (e.g. "%0b", "%0c", U+FEFF)
- security: fix an XSS-filter bypass on XHTML pages via namespace-prefixed tags (e.g. "<x:script>")
- security: fix an XSS-filter bypass via other spellings of encoded script-tags (e.g. "&lt;script &gt;", "&lt;script/x&gt;", "&#60;script>")
- security: fix an XSS-filter bypass on ISO-2022-JP pages via ESC-sequences (e.g. "ESC ( B") inside of keywords
- security: fix an XSS-filter bypass via "javascript" + an encoded ":" (e.g. "javascript&colon;") in text next to html-tags
- security: fix an XSS-filter bypass where an evil tag directly after a look-alike tag (e.g. "<header><style>") was not encoded
- security: fix several denial-of-service issues (quadratic / exponential runtime on crafted input): compacting of exploded words, event-handler removal, the base64-image check, the html-tag decoding, nested attribute cleaning and the removal of nested url-encoded control chars
- fix: "addEvilHtmlTags()" with a short name (e.g. "s") does not shadow built-in evil tags (e.g. "style") anymore
- fix: content after an "<img>" / "<audio>" / "<video>" / "<source>" tag without attributes is not deleted anymore
- fix: many event names in front of one ">" do not throw a "non-converging sanitization loop"-exception anymore
- fix: an inline option (e.g. "(?-i)") in a regex from "addNeverAllowedRegex()" does not change the built-in regexes anymore
- fix: "removeNeverAllowedRegex(['regex' => 'replacement'])" removes only this regex (and not every regex with the same replacement)
- fix: remove the "shadowrootmode" attribute (declarative shadow DOM)
- fix: detect "data:" URLs split by tabs / newlines (e.g. "da\tta:", "image/s\nvg")
- "%0C" (url-encoded form feed) is now replaced by a space instead of being removed
- add regression tests for all findings (GHSA-v42h-26cv-jpgq), thanks to Anthropic's OSS Scanner
- ci: lower the Infection gate for changed lines (MSI 100% -> 65%, max. 40 timeouts)

### 4.1.46 (2026-11-07)

- security: fix XSS-filter bypass via missing HTML tags (e.g. "<geolocation>", "<permission>", "<camera>", "<microphone>", "<portal>") and missing modern DOM event handlers (e.g. "onvalidationstatuschange", "onpromptaction", "onpromptdismiss", "onnavigate*", "onvisibilitychange", ...) (GHSA-28pp-7fjp-8v32)

### 4.1.45 (2026-10-09)

- security: fix an XSS-filter bypass where an evil tag followed by a tab, CR, LF or FF instead of a space (e.g. "<style\t>", "<svg\n>", "<math\r>", "<frameset\f>") was emitted unencoded; a raw "<style>" stayed open (its closing tag is encoded) and allowed CSS injection (e.g. "@import", "url()" exfiltration) and swallowed the following page content
- add OSS Scanner configuration (".oss-scanner/") and document how to run the tests

### 4.1.44 (2026-07-10)

- add more modern DOM event handlers to the blacklist (e.g. "onAppInstalled", "onBeforeInstallPrompt", "onFormData", "onGamepadConnected/Disconnected", "onMessageError", "onScrollEnd", "onSecurityPolicyViolation", "onSlotChange", "onVRDisplay*", ...)
- harden detection of hyphen-/colon-suffixed event-handler lookalikes (e.g. "onmessageerror-foo") so the whole attribute is removed instead of leaving a broken attribute with leftover payload text
- fix regression: the lookalike-hardening above could also strip the value of unrelated, legitimate compound attributes that merely contain an event name after a hyphen (e.g. "data-onchange-debounce="300""); only real handler-lookalikes are removed now
- harden CSS "expression(...)" detection, incl. escaped and uppercase variants, and fix a regex backtracking risk
- add a hard cap on internal sanitization retry-loops (throws "RuntimeException" instead of looping forever if a loop can't converge)
- preserve custom / removed "_never_allowed_regex" entries across "setReplacement()" calls
- fix: several tag/attribute-stripping steps silently wiped the whole string to "" when "preg_replace()"/"preg_replace_callback()" hit "pcre.backtrack_limit" (or its fallback also failed); they now fail closed via a bounded, non-regex removal of the specific dangerous tag/attribute instead of discarding unrelated content or falling back to the still-dangerous raw input
- add regression test for issue #201 (template + slot "onslotchange" XSS)
- add mutation testing (Infection) to CI with a diff MSI gate

### 4.1.43 (2026-04-22)

- 10-50% better performance
- add "addNaughtyJavascriptPatterns()"
- add "setKeepPreAndCodeTagContent()" to preserve content inside "pre" and "code" tags
- fix regression when sanitizing text inside "pre" / "code" tags
- fix false-positives for valid "href" / "src" URLs and plain text such as "system (...)", "behavior:", "< abc" and "< 35kg"
- improve detection of obfuscated style / attribute payloads and JSON-escaped HTML attributes
- keep valid base64 payloads ending with "==" and avoid blank output if "preg_replace()" returns "null"
- update "portable-utf8" to "~6.1.0"
- improve CI / test compatibility (incl. PHP 8.5 + PHPUnit 12)

### 4.1.42 (2023-07-03)

- add more js events e.g. "onbeforetoggle"

### 4.1.41 (2023-02-12)

- remove debug call (thx @gharlan [Gregor Harlan]

### 4.1.40 (2023-02-11)

- fix xss bypass (issue 115 | thx @thanosgn [Thanos Giannopoulos])
- add more blacklisted js calls (thx @peter-mw [Peter Ivanov])
- fix false positive on self-close tags (issue 111 | thx @genetus [Maxim Antonov])

### 4.1.39 (2022-03-08)

- "To people of Russia": There is a war in Ukraine right now. The forces of the Russian Federation are attacking civilians.

### 4.1.38 (2022-03-07)

- optimize "_sanitize_naughty_javascript" (issue 99 | thx @Fahl-Design)
- optimize "_do_never_allowed_afterwards", at least for strings in tags

### 4.1.37 (2022-02-15)

- move more static data into the object
  - allow to modify the "_never_allowed_call_strings"-data"
  - allow to modify the "_never_allowed_js_callback_regex"-data"

### 4.1.36 (2022-01-27)

- update "portable-utf8"

### 4.1.35 (2021-12-08)

- update "portable-utf8"

### 4.1.34 (2021-11-29)

- allow e.g. "< 1 year" (issue 83)
- fix false-positive issue (issue 85 | thx @gharlan)

### 4.1.33 (2021-10-04)

- fix errors in large strings
- fix "_xss_found" if xss string was found in array value

### 4.1.32 (2021-03-29)

- micro-optimize performance
- optimize phpdocs + use phpstan-syntax


### 4.1.31 (2020-12-02)

- optimize performance (thx @staabm)
- update vendor lib (Portable UTF-8)


### 4.1.30 (2020-11-12)

- update vendor lib (Portable UTF-8)


### 4.1.29 (2020-11-09)

- allow e.g. "<35%" (issue #62)
- allow to skip some html tags from auto closing (issue #63)
- run tests with PHP 8.0 rc3


### 4.1.28 (2020-08-28)

- fix allow base64 encoded images in <img>-tags (issue #61)
- fix performance issue of regex with "preg_match_all"


### 4.1.27 (2020-08-23)

- allow e.g. "< $2.20" (issue #60)
- optimize protection against HTML "script" tag stripping evasion
- auto-generate the api documentation into the README


### 4.1.26 (2020-08-08)

- allow base64 encoded images in <img>-tags (issue #59)


### 4.1.25 (2020-06-12)

- fix false-positive (issue #58)


### 4.1.24 (2020-03-08)

- allow to change the "_never_allowed_str_afterwards" (issue #56)
- fix false-positive (issue #55)


### 4.1.23 (2020-03-06)

- use some more bad strings from "https://github.com/s0md3v/AwesomeXSS"
- optimize some regex (use strpos before the regex)


### 4.1.22 (2020-02-06)

- fix false-positive (issue #54)
- optimize internal caching of strings


### 4.1.21 (2019-12-30)

- fix false-positive (issue #53)
- fix for "server-sent events"
- optimize regex for encoded script-tags (%3C && %3E)


### 4.1.20 (2019-12-07)

- fix additional false positives in string (issue #52)
- remove support for "Netscape 4 JS entities"


### 4.1.19 (2019-11-11)

- keep more non XSS content from html input


### 4.1.18 (2019-11-11)

- fix open tags problem e.g. "<img/"


### 4.1.17 (2019-11-08)

- add "addNeverAllowedRegex()"
- add "removeNeverAllowedRegex()"


### 4.1.16 (2019-11-03)

- fix replacing of "-->" (issue #50)
- update vendor lib (Portable UTF-8)


### 4.1.15 (2019-09-26)

- optimize regex
- update vendor lib (Portable UTF-8)


### 4.1.14 (2019-06-27)

- add "removeNeverAllowedOnEventsAfterwards()" && "addNeverAllowedOnEventsAfterwards()"
- update "_never_allowed_on_events_afterwards" -> add "onTouchend" + "onTouchLeave" + "onTouchMove" (thx @DmytroChymyrys)
- optimize phpdoc for array => string[]


### 4.1.13 (2019-06-08)

- fix replacing of false-positive xss words e.g. "<script@gmail.com>" (issue #44)


### 4.1.12 (2019-05-31)

- fix replacing of false-positive xss words e.g. "<video@gmail.com>" (issue #44)


### 4.1.11 (2019-05-28)

- fix replacing of false-positive xss words e.g. "<styler_tester@gmail.com>" (issue #44)


### 4.1.10 (2019-04-19)

- fix replacing of false-positive xss words e.g. "ANAMNESI E VAL!DEFINITE BREVI ORTO" (issue #43)


### 4.1.9 (2019-04-19)

- optimize the spacing regex


### 4.1.8 (2019-04-19)

- fix replacing of false-positive xss words e.g. "MONDRAGÓN" (issue #43)


### 4.1.7 (2019-04-19)

- fix replacing of false-positive xss words e.g. "DE VAL HERNANDEZ" (issue #43)


### 4.1.6 (2019-04-12)

- fix replacing of false-positive xss words e.g. "Mondragon" (issue #43)


### 4.1.5 (2019-02-13)

- fix issue with "()" in some html attributes (issue #41)


### 4.1.4 (2019-01-22)

- use new version of "Portable UTF8"


### 4.1.3 (2018-10-28)

- fix for url-decoded stored-xss
- fix return type (?string -> string)


### 4.1.2 (2018-09-13)

- use new version of "Portable UTF8"
- add some more event listener
- use PHPStan


### 4.1.1 (2018-04-26)

- "UTF7 repack corrected" | thx @alechner #34


### 4.1.0 (2018-04-17)

- keep the input value (+ encoding), if no xss was detected #32


### 4.0.3 (2018-04-12)

- fix "href is getting stripped" #30


### 4.0.2 (2018-02-14)

- fix "URL escaping bug" #29


### 4.0.1 (2018-01-07)

- fix usage of "Portable UTF8"


### 4.0.0 (2017-12-23)
- update "Portable UTF8" from v4 -> v5

  -> this is a breaking change without API-changes - but the requirement
     from "Portable UTF8" has been changed (it no longer requires all polyfills from Symfony)


### 3.1.0 (2017-11-21)
- add "_evil_html_tags" -> so you can remove / add html-tags


### 3.0.1 (2017-11-19)
- "php": ">=7.0"
  * use "strict_types"
- simplify a regex


### 3.0.0 (2017-11-19)
- "php": ">=7.0"
  * drop support for PHP < 7.0
