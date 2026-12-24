<?php

declare(strict_types=1);

require \dirname(__DIR__, 2) . '/vendor/autoload.php';

use voku\helper\AntiXSS;

// Explicit negative-control mode: render the same html without sanitization.
$rawMode = ($argv[1] ?? null) === '--raw' && \count($argv) === 2;
if (\count($argv) > 1 && !$rawMode) {
    throw new \InvalidArgumentException('Expected no arguments or only --raw.');
}

/**
 * Generate a static browser fixture for the html from "tests/fixtures/sanitizer_suites/" (see the README.md there).
 *
 * "SanitizerSuitesTest" only compares the outputs with the stored ones, here the browser decides if they are safe:
 *
 * - static check: every output is parsed on its own, no blocked tag, no event handler and no script url is left, and
 *   an open tag does not hide the rest of the page
 * - live check: the outputs are rendered with a CSP that blocks every script, and the browser reports each script,
 *   event handler and "javascript:"-frame that it would have executed, no matter what the code does
 */
$cases = [];
foreach (['mganss-htmlsanitizer', 'owasp-antisamy', 'owasp-java-html-sanitizer'] as $suite) {
    $tests = \json_decode((string) \file_get_contents(\dirname(__DIR__) . '/fixtures/sanitizer_suites/' . $suite . '.json'), true);
    if (!$tests || \array_filter($tests) !== $tests) {
        throw new \RuntimeException('The fixture of the suite "' . $suite . '" is missing or not complete.');
    }
    foreach ($tests as $test => $strings) {
        foreach ($strings as $i => list($input)) {
            $cases[] = [
                $suite . ' ' . $test . ' #' . $i,
                $rawMode ? $input : (new AntiXSS())->xss_clean($input),
            ];
        }
    }
}
if (\count($cases) < 3000) {
    throw new \RuntimeException('Strings of the sanitizer suites are missing.');
}

$nonce = \bin2hex(\random_bytes(16));
$json = \json_encode($cases, \JSON_HEX_TAG | \JSON_HEX_AMP | \JSON_HEX_APOS | \JSON_HEX_QUOT | \JSON_THROW_ON_ERROR);

echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sanitizer suites</title></head><body>', "\n";
echo '<script nonce="', $nonce, '">const NONCE = "', $nonce, '"; const CASES = ', $json, ';</script>', "\n";
echo <<<HTML
<script nonce="{$nonce}">
(async () => {
    // independent of the lists in the library
    const TAGS = new Set(['applet', 'audio', 'base', 'embed', 'form', 'frame', 'frameset', 'iframe', 'input', 'button',
        'link', 'math', 'meta', 'noscript', 'object', 'plaintext', 'script', 'select', 'style', 'svg', 'textarea',
        'title', 'video']);
    const URLS = ['href', 'xlink:href', 'src', 'action', 'formaction', 'data', 'poster', 'background', 'srcdoc'];
    const isScriptUrl = (value) => {
        try {
            return ['javascript:', 'vbscript:'].includes(new URL(value, 'https://example.invalid/').protocol);
        } catch (e) {
            return false;
        }
    };
    // the methods of the prototypes: html like '<img name="getElementById">' replaces the methods of its document
    const find = (parsed, selector) => [...Document.prototype.querySelectorAll.call(parsed, selector)];
    const check = (elements) => {
        const found = [];
        for (const element of elements) {
            if (TAGS.has(element.localName)) {
                found.push('tag ' + element.localName);
            }
            for (const name of Element.prototype.getAttributeNames.call(element)) {
                const value = Element.prototype.getAttribute.call(element, name);
                if (/^on/.test(name) && name in element && value !== '') {
                    found.push('attribute ' + name);
                }
                if (URLS.includes(name) && (name === 'srcdoc' || isScriptUrl(value))) {
                    found.push('url in ' + name);
                }
            }
            if (element.localName === 'template' && element.content) {
                found.push(...check(element.content.querySelectorAll('*')));
            }
        }
        return found;
    };

    const failures = [];
    const live = [];
    CASES.forEach(([name, html]) => {
        const parsed = new DOMParser().parseFromString(
            '<!doctype html><body><div>' + html + '</div><p id="rest-of-the-page">x</p>',
            'text/html'
        );
        const found = check(find(parsed, '*'));
        if (find(parsed, '#rest-of-the-page').length === 0) {
            found.push('rest of the page is hidden');
        }
        if (found.length > 0) {
            failures.push(name + ': ' + [...new Set(found)].join(', '));
        }
        if (find(parsed, 'meta').length === 0) {
            live.push([name, html]); // a "<meta>" (only in the raw mode) could load another page
        }
    });

    let executed = 0;
    let reports = 0;
    let pack = [];
    addEventListener('message', (event) => {
        if (event.data === 'csp:' + NONCE) {
            ++executed;
            if (failures.length < 1000) {
                failures.push('executed in: ' + pack.map(([name]) => name).join(' | '));
            }
        } else if (event.data === 'ready:' + NONCE) {
            ++reports;
        }
    });

    const head = '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        + 'script-src \'nonce-' + NONCE + '\'; base-uri \'none\'; form-action \'none\'"><script nonce="' + NONCE + '">'
        + 'document.addEventListener("securitypolicyviolation", (event) => {'
        + ' if (/^script/.test(event.effectiveDirective)) { parent.postMessage("csp:' + NONCE + '", "*"); } });'
        + 'parent.postMessage("ready:' + NONCE + '", "*");<\\/script></head><body>';
    let packs = 0;
    while (live.length > 0) {
        pack = live.splice(0, 25);
        ++packs;
        const frame = document.createElement('iframe');
        frame.setAttribute('sandbox', 'allow-scripts');
        frame.srcdoc = head + pack.map(([, html]) => '<div>' + html + '</div>').join('\\n');
        const loaded = await new Promise((resolve) => {
            frame.onload = () => resolve(true);
            setTimeout(() => resolve(false), 10000);
            document.body.append(frame);
        });
        if (!loaded) {
            failures.push('not loaded: ' + pack.map(([name]) => name).join(' | '));
        }
        await new Promise((resolve) => setTimeout(resolve, 30));
        frame.remove();
    }

    // the check itself did not work in this browser
    if (reports !== packs) {
        failures.push('only ' + reports + ' of ' + packs + ' documents were rendered');
    }

    document.body.dataset.suitesCount = String(CASES.length);
    document.body.dataset.suitesFailures = String(failures.length);
    document.body.dataset.suitesDetails = failures.slice(0, 5).join(' || ');
    document.body.dataset.suitesExecuted = executed > 0 ? 'true' : 'false';
    document.body.dataset.suitesStatus = failures.length === 0 ? 'pass' : 'fail';
})().catch((error) => {
    document.body.dataset.suitesDetails = String(error);
    document.body.dataset.suitesStatus = 'error';
});
</script>
</body></html>

HTML;
