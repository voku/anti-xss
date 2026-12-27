<?php

declare(strict_types=1);

require \dirname(__DIR__, 2) . '/vendor/autoload.php';

use voku\helper\AntiXSS;

// Explicit negative-control mode: render the same payloads without sanitization.
$rawMode = ($argv[1] ?? null) === '--raw' && \count($argv) === 2;
if (\count($argv) > 1 && !$rawMode) {
    throw new \InvalidArgumentException('Expected no arguments or only --raw.');
}

/**
 * Generate a static browser fixture with the output for all inputs of "tests/fixtures/differential_corpus.json" and
 * for the repeated parts of "XssTest::testRepeatedPartsNeedLinearTime()".
 *
 * The browser parses every output (DOMParser), and once more what it made of it (parse -> serialize -> parse): there
 * must be no active element, no event handler, no "srcdoc" and no script URL, as the browser itself resolves it, and
 * the output must not hide the html behind it. So a change of the expected output in the corpus can not hide something
 * that a browser would run.
 *
 * The same file is used for Chromium, Firefox and WebKit (see "tests/browser/run-browsers.mjs").
 */
$corpus = \json_decode((string) \file_get_contents(\dirname(__DIR__) . '/fixtures/differential_corpus.json'), true);
if (!\is_array($corpus) || \count($corpus) !== 2000) {
    throw new \RuntimeException('The differential corpus is missing or not complete.');
}

$inputs = [];
foreach ($corpus as $i => $case) {
    $inputs['corpus-' . $i] = $case['input'];
}

$attack = '"\'--></script><img src=x onerror=alert(1)>';
foreach ([
    '</style=', '<!style=', '<%style=', 'style=<!', 'style=%3C', 'onclick=<%', 'onclick=</', 'xlink:href=</', 'formaction=</',
    '<b style=', 'style=x <b ', 'data:', 'data: ', 'src="', '<!--', '<script>', '&lt;onclick', '<b title="onclick=" ',
] as $part) {
    $repeated = \str_repeat($part, (int) (4000 / \strlen($part)));
    $inputs['repeated ' . $part] = $repeated;
    $inputs['repeated ' . $part . ' + attack'] = $repeated . $attack;
    $inputs['repeated ' . $part . ' in a tag'] = '<p ' . $repeated . ' onclick=alert(1)>x</p>' . $attack;
}

$clean = static function ($html) use ($rawMode) {
    return $rawMode ? $html : (new AntiXSS())->xss_clean($html);
};

$cases = [];
foreach ($inputs as $name => $input) {
    $cases[] = ['name' => $name, 'html' => $clean($input)];
}

$json = \json_encode($cases, \JSON_HEX_TAG | \JSON_HEX_AMP | \JSON_HEX_APOS | \JSON_HEX_QUOT | \JSON_UNESCAPED_UNICODE | \JSON_INVALID_UTF8_SUBSTITUTE);

echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sanitized output browser test</title>',
    '<script>window.__xssExecuted = false;</script>',
    '</head><body><section>',
    $clean('<img src="data:," onerror="window.__xssExecuted = true">'),
    '</section>', "\n";
?>
<script>
'use strict';

const cases = <?php echo $json; ?>;
const activeElements = [
    'applet', 'audio', 'base', 'button', 'embed', 'form', 'frame', 'frameset', 'iframe', 'input', 'link', 'math', 'meta',
    'noscript', 'object', 'plaintext', 'portal', 'script', 'select', 'style', 'svg', 'textarea', 'title', 'video',
];
const urlAttributes = /^(?:.*:)?href$|^(?:src|action|formaction|data|to|from|by|values)$/;

// INFO: called via the prototypes, because e.g. "<form><input name=attributes>" replaces the property of the form
const proto = Element.prototype;
const localName = Object.getOwnPropertyDescriptor(proto, 'localName').get;
const bodyOf = Object.getOwnPropertyDescriptor(Document.prototype, 'body').get;

function findActive(root, found) {
    for (const element of root.querySelectorAll('*')) {
        const tag = localName.call(element);
        if (activeElements.includes(tag)) {
            found.add('<' + tag + '>');
        }
        for (const attribute of proto.getAttributeNames.call(element)) {
            const name = attribute.toLowerCase();
            const value = proto.getAttribute.call(element, attribute);
            // INFO: only names that the browser knows as event handlers (and only with a value, otherwise they do nothing)
            if (/^on/.test(name) && value.trim() !== '' && (name in element || name in window)) {
                found.add(name);
            }
            if (name === 'srcdoc') {
                found.add(name);
            }
            if (urlAttributes.test(name)) {
                try {
                    if (new URL(value, 'https://example.invalid/').protocol === 'javascript:') {
                        found.add(name + '=javascript:');
                    }
                } catch (error) {
                    // not a URL
                }
            }
        }
        if (element instanceof HTMLTemplateElement) {
            findActive(element.content, found);
        }
    }

    return found;
}

window.addEventListener('load', function () {
    const errors = [];
    try {
        const parser = new DOMParser();
        for (const testCase of cases) {
            const parsed = bodyOf.call(parser.parseFromString('<!doctype html><body><div>' + testCase.html
                + '</div><p id="rest-of-the-page">x</p>', 'text/html'));
            if (parsed.querySelector('#rest-of-the-page') === null) {
                errors.push(testCase.name + ': the rest of the page is hidden');
            }
            for (const active of findActive(parsed, new Set())) {
                errors.push(testCase.name + ': ' + active);
            }
            const parsedAgain = bodyOf.call(parser.parseFromString('<!doctype html><body>' + parsed.innerHTML, 'text/html'));
            for (const active of findActive(parsedAgain, new Set())) {
                errors.push(testCase.name + ' (parsed again): ' + active);
            }
        }
        if (window.__xssExecuted === true) {
            errors.push('sanitized-handler-executed');
        }
    } catch (error) {
        errors.push('harness-exception:' + String(error));
    } finally {
        document.body.dataset.outputCases = String(cases.length);
        document.body.dataset.outputExecuted = window.__xssExecuted === true ? 'true' : 'false';
        document.body.dataset.outputStatus = errors.length === 0 ? 'pass' : 'fail';
        document.body.dataset.outputDetails = errors.length === 0 ? 'none' : errors.slice(0, 50).join(', ');
        document.body.dataset.outputErrorCount = String(errors.length);
    }
});
</script>
</body></html>
