# voku/anti-xss threat model

## What it is
PHP library (src/voku/helper/AntiXSS.php) that sanitizes untrusted strings/arrays
via `xss_clean()` and reports detection via `isXssFound()`.

## Adversarial input
Everything passed to `xss_clean()` (strings and array values/keys) is attacker
controlled, including its encoding (UTF-8, entities, null bytes, broken markup).
Configuration methods (`add*`/`remove*`, `setReplacement`, ...) are called by the
trusted application developer and are NOT attacker controlled.

## In scope
- Sanitizer bypass: output of `xss_clean()` that executes script in a modern browser,
  using default settings, when inserted in
  - an HTML body, or
  - a quoted attribute, if the quotes of the output are escaped there (see "Supported
    output contexts" in the README).
- Output that a browser parses as a `javascript:` URL, or as a URL with another never
  allowed scheme like `vbscript:` (plain or encoded, with any text
  behind it) when the whole output is the value of e.g. `href`, also with a custom
  `setReplacement()` and also if the application decodes the output again. Only this is
  supported:
  1. the application decodes the output, in any order, more than once and also if a
     function decodes only some of the chars (e.g. `htmlspecialchars_decode()`):
     - html: named and numeric character references
     - URL encoding: `%3A`, `+` for a space, and the old, nonstandard `%u003A`
     - NUL bytes (removed by `innerHTML`)
  2. after that, code that compresses the html removes control chars and spaces in front of
     the URL or in it (e.g. `javascript :`), or the browser ignores them
- The limits of this check (256 bytes, 256 encoded chars): a string that needs more must be
  reported, never returned as harmless. Also in scope: input that makes this check slow.
- `isXssFound()` returning false for input that `xss_clean()` had to alter
  to remove an XSS payload, or for input that starts with `javascript:` or another never
  allowed URL scheme (plain or encoded): some callers only check `isXssFound()` and then
  use the original input. A harmless title that starts with e.g. "JavaScript:" or "Mocha:"
  is also reported, this is intended.
- ReDoS / pathological CPU or memory use on crafted input (denial of service).
- PHP errors/fatals triggered by crafted input.

## Out of scope
- Contexts the library does not claim to protect (inside <script>/<style>, JS
  string or CSS contexts, inline event contexts, unquoted attributes); callers must
  escape there.
- Other URL schemes (e.g. `data:text/html,...`) when the whole output of `xss_clean()` is
  used as a URL: plain text is kept. The library does not validate URLs, callers must do that
  with the rules of their application.
- Array keys: `xss_clean()` cleans only the values, callers must escape a key if they output it.
- `javascript:` URLs that need another change of the output than the decoding above: e.g.
  strings of JavaScript / JSON (`\u003A`, `\x3A`), functions that remove other chars (also
  a no-break space), or that calculate a wrong char, e.g. PHP's `chr()` for `&#314;` (it
  returns ":"). Also if spaces, tabs or newlines are removed before the decoding
  (`java%7<tab>3cript%3A`): e.g. the output is read from an `<input>` or from a part of
  another URL, and then decoded.
- Harmless strings that are reported because of the limits above, e.g. `%20%20%20...`.
- Bypasses needing non-default config or developer-supplied weakening.
- Issues in dev dependencies, tests, or tooling.

## Severity
- High: default-config bypass that yields script execution in HTML body/attribute.
- Medium: bypass needing an uncommon but plausible config, or a browser-quirk-only vector.
- Medium/High: ReDoS with input under 100 KB causing multi-second hangs.
- Low: hardening, inconsistent `isXssFound()`, non-exploitable warnings.

## Reports
Please include a minimal PHP reproducer (input string -> output) and the browser
context in which it executes. Minimal patches plus a regression test in
tests/XssTest.php are preferred. Deduplicate by root-cause regex/code path.

## Running the tests
Use `vendor/bin/phpunit -c phpunit9.xml` (233 tests). Plain `vendor/bin/phpunit` uses
`phpunit.xml`, which executes no tests with the PHPUnit 12 that the Dockerfile installs.
Add a regression test to `tests/XssTest.php` for every fix.
