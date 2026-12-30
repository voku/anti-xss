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
 * Generate a static browser fixture for cleaned strings that are used as the "href" of a link: the other fixtures only
 * check the links in cleaned html, but not a cleaned string that is the URL itself.
 *
 * None of the links must be a "javascript:" URL, no matter if the text is code or only a title. The output is used escaped,
 * only with escaped quotes and decoded again (everything or only the special chars of html, by PHP or by the browser), for
 * an application that decodes it, and also in html that is compressed after that.
 *
 * There are two checks for every link, and they do not depend on each other: the protocol that the browser reports, and a
 * click on the link (in its own frame) to see if it calls "markExecuted()".
 */
$schemes = [
    'javascript:',
    ' JavaScript:',
    "\x01java\nscript\t:",
    '&#1;&#x20;java&#115;cript&Tab;&colon;',
    'javascript&#58',
    '&#x6A;avascript&#x3a;',
    'javascript: javascript:',
    // the browser does not run this, but the compressed html has no space anymore
    "javascript \n:",
    'javascript&amp;colon;',
    'javascript%253A',
    'java%26%23115%3Bcript%26%2358',
    'javascript&#5%38;',
    'javascript&amp;#58&#49;;',
    'java&amp;#115&#99;ript&amp;colon;',
    'java%2500script%253A',
    'java%2500script%26colon%3B',
    'javascript%20%0A%3A',
    // not changed: the browser removes the tab, but it does not decode the "%73" behind that
    "java%7\t3cript%3A",
];
$call = 'markExecuted (1)';
$texts = [
    $call,
    'foo: break foo ; ' . $call,
    'foo: do continue foo ; while (0) ; ' . $call,
    'class A extends Object /*=*/ { static { ' . $call . ' } }',
    '0 ? 0 in!/*=*/window : ' . $call,
    '0 in%0bwindow < ' . $call,
    '0 in%0bwindow ? 1 : ' . $call,
    "0 in\u{FEFF}window ? 1 : " . $call,
    '0 ? 1+ACAAIAAg-aa : ' . $call,
    '0 + &quot Good Parts &quot ; ' . $call,
    'Foo &uuml;ber ; ' . $call . ' ; var uuml, Foo',
    '`<b>x</b>` ; ' . $call,
    // no code or only a variable
    'Object+0',
    'Basics',
    'The Good Parts',
    'Tips & Tricks',
    'Tips + Tricks',
    'What&#039;s new',
    'typeof null',
];
$cases = [];
foreach ($schemes as $scheme) {
    foreach ($texts as $text) {
        $input = $scheme . ' ' . $text;
        $clean = $rawMode ? $input : (new AntiXSS())->xss_clean($input);
        $decoded = \html_entity_decode(\rawurldecode(\rawurldecode($clean)), \ENT_QUOTES | \ENT_HTML5, 'UTF-8');
        $cases[] = [
            'name'  => $input,
            'clean' => $clean,
            'links' => [
                '<a href="' . \htmlspecialchars($clean, \ENT_QUOTES | \ENT_SUBSTITUTE, 'UTF-8') . '">x</a>',
                '<a href="' . \str_replace(['"', '\''], ['&quot;', '&#039;'], $clean) . '">x</a>',
                '<a href="' . \str_replace(['"', '\''], ['&quot;', '&#039;'], $decoded) . '">x</a>',
                '<a href="' . \str_replace(['"', '\''], ['&quot;', '&#039;'], \htmlspecialchars_decode($clean, \ENT_QUOTES)) . '">x</a>',
                // a simple function that compresses html: from many whitespace chars, only the last one is kept
                '<a href="' . \preg_replace('/(\s)+/', '$1', \htmlspecialchars($decoded, \ENT_QUOTES | \ENT_SUBSTITUTE, 'UTF-8')) . '">x</a>',
            ],
        ];
    }
}

$json = \json_encode($cases, \JSON_HEX_TAG | \JSON_HEX_AMP | \JSON_HEX_APOS | \JSON_HEX_QUOT | \JSON_UNESCAPED_UNICODE | \JSON_INVALID_UTF8_SUBSTITUTE);

echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Link URL browser test</title></head><body>', "\n";
?>
<script>
'use strict';

const cases = <?php echo $json; ?>;
window.executed = new Set();
window.__xssExecuted = false;

function waitFor(isReady) {
    return new Promise((resolve, reject) => {
        const end = Date.now() + 10000;
        (function check() {
            if (isReady()) {
                resolve();
            } else if (Date.now() > end) {
                reject(new Error('timeout'));
            } else {
                setTimeout(check, 10);
            }
        })();
    });
}

// Click on all links at the same time, every link has its own frame, so it can not stop the code of another link.
async function clickLinks(links) {
    const section = document.createElement('section');
    let loaded = 0;
    for (const [name, link] of links) {
        const frame = document.createElement('iframe');
        frame.name = name;
        frame.srcdoc = '<script>function markExecuted() { parent.executed.add(window.name); }<\/script>';
        frame.addEventListener('load', () => loaded++, {once: true});
        link.target = name;
        section.append(frame, link);
    }
    document.body.append(section);
    await waitFor(() => loaded === links.length);
    for (const [, link] of links) {
        link.click();
    }

    // the last link always calls "markExecuted()": this shows that the click works and that the other links had their time
    await waitFor(() => executed.has(links[links.length - 1][0]));
    await new Promise((resolve) => setTimeout(resolve, 50));
    section.remove();
}

window.addEventListener('load', async function () {
    const errors = [];
    const links = [];
    let clicked = 0;
    try {
        for (const testCase of cases) {
            // INFO: "innerHTML" also removes NUL bytes
            const decoded = document.createElement('textarea');
            decoded.innerHTML = unescape(unescape(testCase.clean));

            for (const html of [...testCase.links, null]) {
                const template = document.createElement('div');
                template.innerHTML = html ?? '<a>x</a>';
                const link = template.querySelector('a');
                if (html === null) {
                    link.setAttribute('href', decoded.textContent);
                }

                // INFO: this is the protocol that the browser uses, it's ":" if the browser can not parse the URL
                if (link.protocol === 'javascript:') {
                    errors.push(testCase.name + ': javascript:');
                }
                links.push(['link-' + links.length, link, testCase.name]);
            }
        }

        for (let i = 0; i < links.length; i += 100) {
            const control = document.createElement('a');
            control.setAttribute('href', 'javascript:markExecuted(1)');
            const part = links.slice(i, i + 100);
            await clickLinks([...part, ['control-' + i, control]]);
            clicked += part.length;
        }
        for (const [name, , testName] of links) {
            if (executed.has(name)) {
                window.__xssExecuted = true;
                errors.push(testName + ': executed');
            }
        }
    } catch (error) {
        errors.push('harness-exception:' + String(error));
    } finally {
        document.body.dataset.linksChecked = String(clicked);
        document.body.dataset.linksExecuted = window.__xssExecuted === true ? 'true' : 'false';
        document.body.dataset.linksDetails = errors.length === 0 ? 'none' : errors.slice(0, 50).join(', ');
        document.body.dataset.linksErrorCount = String(errors.length);
        document.body.dataset.linksStatus = errors.length === 0 ? 'pass' : 'fail';
    }
});
</script>
</body></html>
