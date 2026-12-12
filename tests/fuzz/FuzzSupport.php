<?php

declare(strict_types=1);

namespace voku\tests\fuzz;

use voku\helper\AntiXSS;

/**
 * Seeded input generator and output checks for the fuzz tests (see "tests/FuzzTest.php").
 *
 * INFO: PHP 7.1 compatible, it is also used by the worker ("tests/fuzz/worker.php"), that runs without PHPUnit
 *
 * @internal
 */
final class FuzzSupport
{
    /**
     * Building blocks of the inputs: markup, attributes, schemes, encodings, whitespace and control chars, and
     * non-ASCII bytes (also invalid UTF-8), as in the XSS and DoS reports for this library.
     *
     * @var string[]
     */
    const TOKENS = [
        // markup
        '<a ', '<img ', '<b', '<p>', '<svg', '<script>', '</script>', '<x:script ', "<\u{e9}:script ", '<sc', 'ript>',
        '<style>', '<iframe ', '<math>', '<textarea>', '<!--', '-->', '<![', '<![CDATA[', ']]>', '<?', '<', '>', '/>',
        '/', '</',
        // attributes
        'href=', 'src=', 'srcdoc=', 'style=', 'formaction=', 'onclick=', 'onerror', 'onfoo=', 'ONLOAD=', 'oncut ', '=',
        '"', "'", '`', 'title=',
        // schemes and payloads
        'javascript:', 'java', 'script', "jav\tascript:", 'jav&#x09;ascript:', 'java&#10;script:', '&#106;avascript:',
        'data:text/html;base64,', 'PHNjcmlwdD4=', 'alert(1)', 'expression(', 'url(', 'vbscript:', 'document.cookie',
        // encodings
        '&lt;', '&gt;', '&quot;', '&#58', '&#x3a;', '&colon;', '&aa', '&aa;', '&amp;', 'amp;', '&#60;', '&#x3C',
        '%3C', '%253C', '%u003C', '%25u003C', '%25', '+ADw-', '\\x3c', '\\u003c', '&#0000060', '&lpar;',
        // whitespace and control chars
        ' ', "\t", "\n", "\r", "\f", "\v", "\0", "\x1B(B", '%0c', '%00',
        // non-ASCII (also invalid UTF-8)
        "\xEF\xBB\xBF", "\xC2\xA0", "\u{bc}", "\u{be}", "\u{e9}", "\u{200b}", "\xFF", "\xEF\xBF\xBD", "\xC0\xBC",
        // text
        'x', '1', ' a ', '(', ')', ';', ',',
    ];

    /**
     * @param int $min
     * @param int $max
     *
     * @return string
     */
    public static function randomTokens($min, $max)
    {
        $str = '';
        $count = \mt_rand($min, $max);
        for ($i = 0; $i < $count; ++$i) {
            $str .= self::TOKENS[\mt_rand(0, \count(self::TOKENS) - 1)];
        }

        return $str;
    }

    /**
     * @var string[]
     */
    const TAG_NAMES = [
        'a', 'img', 'b', 'p', 'div', 'x', 'svg', 'script', 'iframe', 'object', 'embed', 'style', 'math', 'form', 'video',
        'source', 'meta', 'link', 'base', 'textarea', 'xml', 'body', 'input', 'button', 'details', 'animate', 'set',
    ];

    /**
     * @var string[]
     */
    const ATTRIBUTE_NAMES = [
        'href', 'src', 'title', 'alt', 'class', 'srcdoc', 'style', 'formaction', 'action', 'form', 'xlink:href',
        'data', 'poster', 'background', 'onclick', 'onerror', 'onload', 'ONFOCUS', 'onpointerrawupdate', 'onx', 'on',
        'values', 'to', 'from', 'attributeName', 'shadowrootmode', 'xmlns', 'value', 'name', 'id', 'dynsrc', 'lowsrc',
    ];

    /**
     * @var string[]
     */
    const VALUES = [
        'javascript:alert(1)', 'vbscript:msgbox(1)', 'livescript:x', 'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
        'data:text/html,<script>alert(1)</script>', 'data:image/svg+xml;base64,PHN2Zz4=', 'data:image/png;base64,iVBOR',
        '<script>alert(1)</script>', '&lt;script&gt;alert(1)&lt;/script&gt;', '&lt;img src=x onerror=alert(1)&gt;',
        'expression(alert(1))', 'url(javascript:alert(1))', 'x', '#', 'http://example.com/?a=1&b=2', 'a>b', '">',
        "'>", '`', '', ' ', '/', '"onclick=alert(1) x="',
    ];

    /**
     * A random html snippet: tags with attributes, made from the lists above, with obfuscated values, and then a
     * few random edits with the tokens.
     *
     * @return string
     */
    public static function randomHtml()
    {
        $html = '';
        $parts = \mt_rand(1, 4);
        for ($i = 0; $i < $parts; ++$i) {
            $html .= \mt_rand(0, 3) === 0 ? self::randomTokens(1, 3) : self::randomTag();
        }

        $edits = \mt_rand(0, 3);
        for ($i = 0; $i < $edits; ++$i) {
            $position = \mt_rand(0, \strlen($html));
            switch (\mt_rand(0, 2)) {
                case 0:
                    $html = \substr($html, 0, $position) . self::randomTokens(1, 2) . \substr($html, $position);

                    break;
                case 1:
                    $html = \substr($html, 0, $position) . \substr($html, $position + \mt_rand(1, 3));

                    break;
                default:
                    $length = \mt_rand(1, 8);
                    $html = \substr($html, 0, $position) . \substr($html, $position, $length) . \substr($html, $position);
            }
        }

        return $html;
    }

    /**
     * @return string
     */
    private static function randomTag()
    {
        $name = self::TAG_NAMES[\mt_rand(0, \count(self::TAG_NAMES) - 1)];
        if (\mt_rand(0, 5) === 0) {
            $name = ['x:', "\u{e9}:", 'svg:', '_:', 'a.b:'][\mt_rand(0, 4)] . $name;
        }

        $tag = '<' . self::randomCase($name);
        $attributes = \mt_rand(0, 3);
        for ($i = 0; $i < $attributes; ++$i) {
            $tag .= [' ', ' ', "\t", "\n", "\f", '/', '"', "'", ''][\mt_rand(0, 8)];
            $tag .= self::randomCase(self::ATTRIBUTE_NAMES[\mt_rand(0, \count(self::ATTRIBUTE_NAMES) - 1)]);
            if (\mt_rand(0, 4) === 0) {
                continue;
            }

            $value = self::obfuscate(self::VALUES[\mt_rand(0, \count(self::VALUES) - 1)]);
            $quote = ['"', "'", '', '`'][\mt_rand(0, 3)];
            $tag .= [' = ', '=', "=\n"][\mt_rand(0, 2)] . $quote . $value . $quote;
        }

        return $tag . ['>', '>', '>', '/>', ' >', ''][\mt_rand(0, 5)] . (\mt_rand(0, 2) === 0 ? 'x</' . $name . '>' : '');
    }

    /**
     * @param string $str
     *
     * @return string
     */
    private static function randomCase($str)
    {
        return \mt_rand(0, 2) === 0 ? \strtoupper($str) : (\mt_rand(0, 1) === 0 ? $str : \ucfirst($str));
    }

    /**
     * Encodes some chars of the string like an attacker would do it: as html entities (named, decimal, hex, with
     * and without ";", with leading zeros), with tabs and newlines in the scheme, and with leading whitespace.
     *
     * @param string $str
     *
     * @return string
     */
    private static function obfuscate($str)
    {
        if (\mt_rand(0, 2) === 0) {
            return $str;
        }

        $result = \mt_rand(0, 4) === 0 ? ["\x01", ' ', '&#32;', '&Tab;', "\x00"][\mt_rand(0, 4)] : '';
        $length = \strlen($str);
        for ($i = 0; $i < $length; ++$i) {
            $char = $str[$i];
            switch (\mt_rand(0, 12)) {
                case 0:
                    $result .= '&#' . \ord($char) . ';';

                    break;
                case 1:
                    $result .= '&#x' . \dechex(\ord($char)) . (\mt_rand(0, 1) === 0 ? ';' : '');

                    break;
                case 2:
                    $result .= '&#000' . \ord($char);

                    break;
                case 3:
                    $named = [':' => '&colon;', '(' => '&lpar;', ')' => '&rpar;', '<' => '&lt;', '>' => '&gt;', '/' => '&sol;', '.' => '&period;'];
                    $result .= isset($named[$char]) ? $named[$char] : $char;

                    break;
                case 4:
                    $result .= $char . ["\t", "\n", "\r", '&#x09;', '&#10;', '&Tab;', '&NewLine;', '%09', "\xC2\xAD"][\mt_rand(0, 8)];

                    break;
                case 5:
                    $result .= \strtoupper($char);

                    break;
                default:
                    $result .= $char;
            }
        }

        return $result;
    }

    /**
     * A random input with a repeated and / or nested part: "$a . $p x n . $c . $s x n . $b".
     *
     * @return string[] <p>[a, p, c, s, b]</p>
     */
    public static function randomScalingShape()
    {
        do {
            $shape = [
                self::randomTokens(0, 3),
                self::randomTokens(1, 4),
                self::randomTokens(0, 3),
                \mt_rand(0, 1) === 1 ? self::randomTokens(1, 4) : '',
                self::randomTokens(0, 3),
            ];
        } while (\strlen($shape[1] . $shape[3]) < 2);

        return $shape;
    }

    /**
     * @param string[] $shape
     * @param int      $bytes <p>the approximate size of the repeated parts</p>
     *
     * @return string
     */
    public static function buildScalingInput(array $shape, $bytes)
    {
        $n = \max(1, (int) \round($bytes / \strlen($shape[1] . $shape[3])));

        return $shape[0] . \str_repeat($shape[1], $n) . $shape[2] . \str_repeat($shape[3], $n) . $shape[4];
    }

    /**
     * The time for the bigger input ("factor" times the size) can be this many times the time for the smaller one.
     * Linear is the factor (4), quadratic its square (16).
     */
    const MAX_GROWTH = 8;

    /**
     * The time for the bigger input can be this many times the time for a benign html document of the same size.
     */
    const MAX_TIME_COMPARED_TO_BENIGN_HTML = 12;

    /**
     * Faster calls are not checked (the measurement is too noisy).
     */
    const MIN_TIME_TO_CHECK = 0.05;

    /**
     * Cleans random inputs (both generators) and checks the outputs with "problems()".
     *
     * @param int $seed
     * @param int $iterations
     *
     * @return array[] <p>the first (at most 5) failures: ['iteration' => int, 'input' => string, 'output' => string,
     *                 'problems' => string[]]</p>
     */
    public static function checkRandomInputs($seed, $iterations)
    {
        \mt_srand($seed);

        $failures = [];
        for ($iteration = 0; $iteration < $iterations && \count($failures) < 5; ++$iteration) {
            $input = $iteration % 2 === 0 ? self::randomHtml() : self::randomTokens(1, 12);
            try {
                $output = (new AntiXSS())->xss_clean($input);
                $problems = self::problems($output);
            } catch (\Throwable $e) {
                $output = '';
                $problems = [\get_class($e) . ': ' . $e->getMessage()];
            }

            if ($problems !== []) {
                $failures[] = ['iteration' => $iteration, 'input' => $input, 'output' => $output, 'problems' => $problems];
            }
        }

        return $failures;
    }

    /**
     * Measures random inputs with a repeated and / or nested part in two sizes, and a benign html document.
     *
     * @param int $seed
     * @param int $shapes
     * @param int $bytes  <p>the size of the smaller input</p>
     * @param int $factor <p>the bigger input is "factor" times as big</p>
     *
     * @return array <p>['benign' => float, 'results' => [['shape' => string[], 'small' => float, 'big' => float,
     *               'error' => string|null], ...]]</p>
     */
    public static function measureScaling($seed, $shapes, $bytes, $factor)
    {
        \mt_srand($seed);

        $benign = \substr(\str_repeat("<p class=\"x\">Hello <b>world</b> &amp; <a href=\"https://example.com/?a=1&amp;b=2\">link</a></p>\n", (int) \ceil($bytes * $factor / 90)), 0, $bytes * $factor);
        $benignTime = self::measure($benign, 3);

        $results = [];
        for ($i = 0; $i < $shapes; ++$i) {
            $shape = self::randomScalingShape();
            $small = self::buildScalingInput($shape, $bytes);
            $big = self::buildScalingInput($shape, $bytes * $factor);
            $error = null;
            try {
                $timeSmall = self::measure($small, 1);
                $timeBig = self::measure($big, 1);

                // a suspicious result is measured again (min. of 3 runs), e.g. a run can be slower if the machine is busy
                if (
                    $timeBig >= self::MIN_TIME_TO_CHECK
                    &&
                    ($timeBig > self::MAX_GROWTH * $timeSmall || $timeBig > self::MAX_TIME_COMPARED_TO_BENIGN_HTML * $benignTime)
                ) {
                    $benignTime = \min($benignTime, self::measure($benign, 3));
                    $timeSmall = \min($timeSmall, self::measure($small, 3));
                    $timeBig = \min($timeBig, self::measure($big, 3));
                }
            } catch (\Throwable $e) {
                $timeSmall = $timeBig = 0.0;
                $error = \get_class($e) . ': ' . $e->getMessage();
            }

            $results[] = ['shape' => $shape, 'small' => $timeSmall, 'big' => $timeBig, 'error' => $error];
        }

        return ['benign' => $benignTime, 'results' => $results];
    }

    /**
     * @param string $input
     * @param int    $runs
     *
     * @return float <p>the shortest time of the runs (in seconds)</p>
     */
    private static function measure($input, $runs)
    {
        $best = \INF;
        for ($run = 0; $run < $runs; ++$run) {
            $start = \microtime(true);
            (new AntiXSS())->xss_clean($input);
            $best = \min($best, \microtime(true) - $start);
        }

        return $best;
    }

    /**
     * The problems in the output of "xss_clean()" (an empty array if there are none). The output is split into
     * tags like a browser does it (the tag states of the HTML tokenizer, but also for a tag name that starts with a
     * non-ASCII char like an XML parser, and without the states for raw text: so this is stricter than a browser):
     *
     * - a start tag of an evil html tag (e.g. "<script", "<x:script", "<svg")
     * - an event handler attribute (e.g. "onclick") or another evil attribute (e.g. "style", "srcdoc") with a value
     * - an attribute value with a "javascript:" url (in every attribute, not only in the url attributes of a
     *   browser, e.g. also in "title"), or a link ("href" of "a" / "area") to a base64 "data:" url of active
     *   content (e.g. "text/html"; the other tags with a url that is loaded, e.g. "iframe", are evil tags), also with
     *   whitespace and control chars in it, or encoded as html entities
     * - markup that is still open at the end of the output (e.g. "<a title=", "<![x"): it would swallow what the
     *   page prints behind it (the rules of the HTML tokenizer: "<" + ASCII letter, "</", "<!" or "<?")
     *
     * @param string $output
     *
     * @return string[]
     */
    public static function problems($output)
    {
        static $evilTags = null;
        static $evilAttributes = null;
        if ($evilTags === null) {
            $antiXss = new AntiXSS();
            $evilTagsProperty = new \ReflectionProperty(AntiXSS::class, '_evil_html_tags');
            $evilAttributesProperty = new \ReflectionProperty(AntiXSS::class, '_evil_attributes_regex');
            // INFO: needed before PHP 8.1, deprecated since PHP 8.5 (the worker throws on every notice)
            if (\PHP_VERSION_ID < 80100) {
                $evilTagsProperty->setAccessible(true);
                $evilAttributesProperty->setAccessible(true);
            }
            $evilTags = \array_flip(\array_map('strtolower', $evilTagsProperty->getValue($antiXss)));
            $evilAttributes = \array_flip(\array_map('strtolower', $evilAttributesProperty->getValue($antiXss)));
        }

        $problems = [];
        $tokens = self::tokenize($output);
        foreach ($tokens['tags'] as $tag) {
            // INFO: a name with a prefix (e.g. "<x:script>") is only an element of an XML parser, if the prefix is a
            //       valid name (e.g. not "<:script>" or "<a(:script>"), and XML names are case-sensitive (so e.g.
            //       "<x:SCRIPT>" is no XHTML "script"-element)
            $nameParts = \explode(':', $tag['name']);
            if (
                (\count($nameParts) === 1 && isset($evilTags[\strtolower($tag['name'])]))
                ||
                (
                    \count($nameParts) === 2
                    &&
                    \preg_match('/^[a-zA-Z_\x80-\xFF][a-zA-Z0-9_.\x80-\xFF-]*+$/', $nameParts[0]) === 1
                    &&
                    isset($evilTags[$nameParts[1]])
                )
            ) {
                $problems[] = 'evil tag "' . $tag['name'] . '"';
            }

            foreach ($tag['attributes'] as $attribute) {
                if ($attribute[1] !== null && \preg_match('/^on[a-z]+$/i', $attribute[0]) === 1) {
                    $problems[] = 'event handler attribute "' . $attribute[0] . '" in tag "' . $tag['name'] . '"';
                } elseif ($attribute[1] !== null && isset($evilAttributes[\strtolower($attribute[0])])) {
                    $problems[] = 'evil attribute "' . $attribute[0] . '" in tag "' . $tag['name'] . '"';
                }

                if ($attribute[1] !== null) {
                    $url = self::urlOf($attribute[1]);
                    if (\stripos($url, 'javascript:') === 0) {
                        $problems[] = 'javascript url in attribute "' . $attribute[0] . '" of tag "' . $tag['name'] . '"';
                    } elseif (
                        \preg_match('/^(?:[^:]*+:)?(?:a|area)$/i', $tag['name']) === 1
                        &&
                        \preg_match('/^(?:xlink:)?href$/i', $attribute[0]) === 1
                        &&
                        \preg_match('/^data:\s*+(?:text\/(?:html|xml|javascript)|application\/(?:xhtml\+xml|xml|javascript)|image\/svg\+xml)\s*+(?=[;,])[^,]*;base64,./i', $url) === 1
                    ) {
                        $problems[] = 'data url in attribute "' . $attribute[0] . '" of tag "' . $tag['name'] . '"';
                    }
                }
            }
        }

        if ($tokens['open_at_end'] !== null) {
            $problems[] = 'markup is still open at the end: "' . $tokens['open_at_end'] . '"';
        }

        return $problems;
    }

    /**
     * @param string $html
     *
     * @return array <p>['tags' => [['name' => string, 'attributes' => [[name, value|null], ...]], ...],
     *               'open_at_end' => string|null]</p>
     */
    public static function tokenize($html)
    {
        $tags = [];
        $length = \strlen($html);
        $whitespace = " \t\n\f\r";
        $offset = 0;
        while (($start = \strpos($html, '<', $offset)) !== false) {
            $offset = $start + 1;
            if ($offset >= $length) {
                continue;
            }

            if (\strpos('/!?', $html[$offset]) !== false) {
                // end tag, comment, doctype, processing instruction: no attributes are used
                if (\substr($html, $offset, 2) === '/>') {
                    $offset += 2;

                    continue;
                }

                if (\substr($html, $offset, 3) === '!--') {
                    $end = \preg_match('/^<!--(?:-?>|.*?--!?>)/s', \substr($html, $start), $matches) === 1 ? $start + \strlen($matches[0]) : false;
                } else {
                    $end = \strpos($html, '>', $offset);
                    $end = $end === false ? false : $end + 1;
                }

                if ($end === false) {
                    return ['tags' => $tags, 'open_at_end' => \substr($html, $start, 50)];
                }

                $offset = $end;

                continue;
            }

            // INFO: a tag name starts with an ASCII letter (HTML), or with "_", ":" or a non-ASCII char (XML)
            if (\preg_match('/[a-zA-Z_:\x80-\xFF]/A', $html, $matches, 0, $offset) !== 1) {
                continue;
            }

            $nameLength = \strcspn($html, $whitespace . '/>', $offset);
            $tag = ['name' => \substr($html, $offset, $nameLength), 'attributes' => []];
            $offset += $nameLength;
            while ($offset < $length && $html[$offset] !== '>') {
                $offset += \strspn($html, $whitespace . '/', $offset);
                if ($offset >= $length || $html[$offset] === '>') {
                    break;
                }

                // the first char of an attribute name can be "="
                $nameLength = 1 + \strcspn($html, $whitespace . '/>=', $offset + 1);
                $attributeName = \substr($html, $offset, $nameLength);
                $offset += $nameLength;
                $offset += \strspn($html, $whitespace, $offset);
                $value = null;
                if ($offset < $length && $html[$offset] === '=') {
                    ++$offset;
                    $offset += \strspn($html, $whitespace, $offset);
                    if ($offset < $length && ($html[$offset] === '"' || $html[$offset] === "'")) {
                        $end = \strpos($html, $html[$offset], $offset + 1);
                        if ($end === false) {
                            $tag['attributes'][] = [$attributeName, (string) \substr($html, $offset + 1)];
                            $tags[] = $tag;

                            return ['tags' => $tags, 'open_at_end' => self::isHtmlTagName($tag['name']) ? \substr($html, $start, 50) : null];
                        }

                        $value = (string) \substr($html, $offset + 1, $end - $offset - 1);
                        $offset = $end + 1;
                    } else {
                        $valueLength = \strcspn($html, $whitespace . '>', $offset);
                        $value = (string) \substr($html, $offset, $valueLength);
                        $offset += $valueLength;
                    }
                }

                $tag['attributes'][] = [$attributeName, $value];
            }

            $tags[] = $tag;
            if ($offset >= $length && self::isHtmlTagName($tag['name'])) {
                return ['tags' => $tags, 'open_at_end' => \substr($html, $start, 50)];
            }
        }

        return ['tags' => $tags, 'open_at_end' => null];
    }

    /**
     * @param string $name
     *
     * @return bool <p>true, if the HTML tokenizer starts a tag with this name ("<" + ASCII letter)</p>
     */
    private static function isHtmlTagName($name)
    {
        return \preg_match('/^[a-zA-Z]/', $name) === 1;
    }

    /**
     * The url as a browser sees it in an attribute value: html entities are decoded (also numeric ones without
     * ";"), tabs and newlines are removed, and leading C0 control chars and spaces are trimmed.
     *
     * @param string $value
     *
     * @return string
     */
    public static function urlOf($value)
    {
        $value = (string) \preg_replace_callback(
            '/&#(?:[xX]([0-9a-fA-F]++)|([0-9]++));?/',
            static function ($matches) {
                return '&#' . ($matches[1] !== '' ? \hexdec($matches[1]) : (int) $matches[2]) . ';';
            },
            $value
        );
        $value = \html_entity_decode($value, \ENT_QUOTES | \ENT_HTML5, 'UTF-8');

        return \ltrim(\str_replace(["\t", "\n", "\r"], '', $value), "\x00..\x20");
    }
}
