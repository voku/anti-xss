<?php

declare(strict_types=1);

use voku\helper\AntiXSS;
use voku\helper\UTF8;

/**
 * "xss_clean()" must fail closed, if PCRE fails (e.g. "pcre.backtrack_limit" exhausted, also with "pcre.jit"
 * disabled): it must never return the original, unchecked input or skip a sanitizing step.
 *
 * Before 4.1.50, e.g. "pcre.jit=0" + "pcre.backtrack_limit=1" returned '<script>alert(1)</script>' unchanged
 * (and "isXssFound() === false"): a failed "preg_replace()" erased the string before the backup in "_do()", so
 * that the result looked unchanged; other steps kept the unfiltered string ("$tmp ?? $str").
 *
 * Every PCRE setting runs in its own process ("@runInSeparateProcess"), because PHP caches compiled patterns (a
 * pattern that was compiled with the JIT in this process would not fail here).
 *
 * @internal
 */
final class PcreFailureTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @var string <p>The "preg_*()"-call that fails ("line:number in the line"), see "classWithFailingRegex()".</p>
     */
    private static $failingCall = '';

    /**
     * @var int <p>0: the call fails every time, 1: only the first time it is used, 2: only the second time</p>
     */
    private static $failingTime = 0;

    /**
     * @var array<string, int> <p>How often every "preg_*()"-call was used.</p>
     */
    private static $regexCalls = [];

    /**
     * @var bool
     */
    private static $lastCallFailed = false;

    /**
     * @return string[]
     */
    private static function payloads(): array
    {
        return [
            '<script>alert(1)</script>',
            '<SCRIPT SRC=//evil.example/x.js></SCRIPT>',
            '<img src=x onerror=alert(1)>',
            '<div onclick="alert(1)">x</div>',
            '<div onfoo="alert(1)">x</div>',
            '<div ongesturestart="alert(1)">x</div>',
            '<svg onload=alert(1)>',
            '<details open ontoggle=alert(1)>',
            '<a href="javascript:alert(1)">x</a>',
            '<a href="java&#x09;script:alert(1)">x</a>',
            "<a href=\"java\0script:alert(1)\">x</a>",
            '<a href="javascript&colon;alert(1)">x</a>',
            '<a href="%6A%61%76%61%73%63%72%69%70%74:alert(1)">x</a>',
            '<iframe src="javascript:alert(1)"></iframe>',
            '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
            '<form action="javascript:alert(1)"><button>x</button></form>',
            '<object data="javascript:alert(1)"></object>',
            '<embed src="javascript:alert(1)">',
            '<base href="javascript:alert(1)//">',
            '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">',
            '<div style="width: expression(alert(1))">x</div>',
            '<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>',
            '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>',
            'javascript: Username',
            'JavaScript: The Good Parts',
            'java&#115;cript&Tab;&colon; Username',
            'javascript&amp;colon; Username',
            'java%2573cript%26%2358 Username',
            '+ADw-script+AD4-alert(1)+ADw-/script+AD4-',
            '&#60;script&#62;alert(1)&#60;/script&#62;',
            '<template shadowrootmode=open><img src=x onerror=alert(1)></template>',
            '<textarea><p title="</textarea><img src=x onerror=alert(1)>"></textarea>',
            \str_repeat('a', 3000) . '<script>alert(1)</script>',
        ];
    }

    /**
     * @param string $output
     *
     * @return string[]
     */
    private static function dangers($output): array
    {
        $dangers = [];

        foreach (['<script', 'javascript:', 'vbscript:', '<iframe', '<object', '<embed', '<base', '<meta', '<frame', '<style', '<link', 'data:text/html'] as $needle) {
            if (\stripos($output, $needle) !== false) {
                $dangers[] = $needle;
            }
        }

        // URL schemes in tags, as the browser sees them: character references decoded (e.g. "java&#x09;script:"),
        // and tabs, newlines and other control chars / spaces removed (the URL parser ignores them)
        //
        // INFO: only real tags ("<" + letter) are checked, so escaped text ("&lt;a href=...") is not a danger
        if (\preg_match_all('#<[a-zA-Z][^>]*+>?#', $output, $tags) > 0) {
            foreach ($tags[0] as $tag) {
                $normalized = \strtolower((string) \preg_replace('#[\x00-\x20]++#', '', \html_entity_decode($tag, \ENT_QUOTES | \ENT_HTML5, 'UTF-8')));
                foreach (['javascript:', 'vbscript:', 'data:text/html'] as $needle) {
                    if (\strpos($normalized, $needle) !== false) {
                        $dangers[] = 'decoded ' . $needle;
                    }
                }
            }
        }

        // the string itself as a link, also if the application decodes it first (e.g. "javascript%3A", "vbscript&amp;colon;")
        //
        // INFO: the tags above are not enough for that, because such a string has no tag
        if (self::isScriptUrl($output)) {
            $dangers[] = 'script url (the string as a link)';
        }

        // attribute and CSS keywords are only dangerous inside of a tag
        if (\strpos($output, '<') !== false) {
            foreach (['srcdoc', 'expression(', 'formaction', 'shadowrootmode', 'xlink:href'] as $needle) {
                if (\stripos($output, $needle) !== false) {
                    $dangers[] = $needle;
                }
            }
        }

        // event handler attributes, for every possible start tag
        $method = new \ReflectionMethod(AntiXSS::class, '_remove_event_handler_attributes');
        $method->setAccessible(true);
        if ($method->invoke(new AntiXSS(), $output) !== $output) {
            $dangers[] = 'event handler attribute';
        }

        return $dangers;
    }

    /**
     * Is the string a URL with a never allowed scheme (e.g. "javascript:") for the browser, also after the application
     * decoded it? All encoded chars are decoded again and again (the numbers first and also without ";", like the browser
     * does it), then the control chars and spaces are removed.
     *
     * INFO: this is independent of the library on purpose (no regex or method of it is used)
     *
     * @param string $string
     *
     * @return bool
     */
    private static function isScriptUrl($string): bool
    {
        $string = (string) \substr($string, 0, 512);
        for ($i = 0; $i < 16; ++$i) {
            $decoded = (string) \preg_replace_callback('/&#(?:x([0-9a-f]++)|([0-9]++));?+/i', static function (array $match): string {
                $number = ($match[1] ?? '') !== '' ? \hexdec($match[1]) : (int) $match[2];

                return $number < 128 ? \chr((int) $number) : '~';
            }, $string);
            $decoded = \html_entity_decode($decoded, \ENT_QUOTES | \ENT_HTML5, 'UTF-8');
            $decoded = \str_ireplace('&amp', '&', $decoded);
            $decoded = (string) \preg_replace_callback('/%u00([0-7][0-9a-f])/i', static function (array $match): string {
                return \chr((int) \hexdec($match[1]));
            }, $decoded);
            $decoded = \str_replace("\x00", '', \rawurldecode($decoded));
            if ($decoded === $string) {
                break;
            }
            $string = $decoded;
        }

        $string = \str_replace(\array_merge(['+'], \array_map('chr', \range(0, 32))), '', $string);
        foreach (['javascript', 'jar', 'applescript', 'vbscript', 'vbs', 'wscript', 'jscript', 'behavior', 'mocha', 'livescript', 'view-source'] as $scheme) {
            if (\stripos($string, $scheme . ':') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * The oracle itself: obfuscated URL schemes in tags are found, escaped text and normal links are not.
     *
     * @return void
     */
    public function testDangersOracleFindsObfuscatedUrls()
    {
        foreach (['<a href="java&#x09;script:alert(1)">x</a>', '<a href="java&Tab;script&colon;alert(1)">x</a>', "<a href=\"java\tscript:alert(1)\">x</a>", '<a href=" &#106;avascript:alert(1)">x</a>'] as $dangerous) {
            static::assertNotSame([], self::dangers($dangerous), $dangerous);
        }

        // the string itself as a link, also encoded more than once
        foreach (['javascript%3A harmless', 'javascript&amp;colon; harmless', 'java%2573cript%26%2358 Username', 'javascript : x', "java\tscript&#58 x", 'javascript&#58&#49;', '%256Aavascript%u003A x', 'JScript%3A name', 'view-source &amp;colon; x'] as $dangerous) {
            static::assertSame(['script url (the string as a link)'], self::dangers($dangerous), $dangerous);
        }
        static::assertContains('script url (the string as a link)', self::dangers('vbscript: msgbox 1'));

        foreach (['&lt;a href=&quot;java&amp;#x09;script:alert(1)&quot;&gt;', '<a href="https://example.com/?a=1&amp;b=2">x</a>', '<p>javascript is fun</p>', '- javascript%3A harmless', 'javascript - harmless', 'JavaScript%3B The Good Parts', 'vbscript - msgbox 1', 'vbscripts: x'] as $harmless) {
            static::assertSame([], self::dangers($harmless), $harmless);
        }
    }

    public function testPayloadsAreNotDangerousWithDefaultSettings()
    {
        foreach (self::payloads() as $payload) {
            $antiXss = new AntiXSS();
            $output = $antiXss->xss_clean($payload);

            static::assertSame([], self::dangers($output), $payload . ' => ' . $output);
            static::assertTrue($antiXss->isXssFound(), $payload);
        }
    }

    /**
     * @return array<string, array{0: string, 1: int}>
     */
    public static function providePcreSettings(): array
    {
        $settings = [];
        foreach (['0', '1'] as $jit) {
            foreach ([1, 2, 3, 6, 16, 100, 1000] as $backtrackLimit) {
                $settings['pcre.jit=' . $jit . ', pcre.backtrack_limit=' . $backtrackLimit] = [$jit, $backtrackLimit];
            }
        }

        return $settings;
    }

    /**
     * INFO: in a separate process, so that no pattern was compiled (e.g. with the JIT) before the settings are used;
     *       PHPUnit also collects the code coverage of separate processes
     *
     * @dataProvider providePcreSettings
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @param string $jit
     * @param int    $backtrackLimit
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('providePcreSettings')]
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testXssCleanFailsClosedIfPcreFails($jit, $backtrackLimit)
    {
        $payloads = self::payloads();

        $originalJit = \ini_get('pcre.jit');
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
        \ini_set('pcre.jit', $jit);
        \ini_set('pcre.backtrack_limit', (string) $backtrackLimit);

        $results = [];
        try {
            foreach ($payloads as $payload) {
                $antiXss = new AntiXSS();
                $results[] = [$antiXss->xss_clean($payload), $antiXss->isXssFound()];
            }
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }

        $failures = [];
        foreach ($results as $i => $result) {
            $dangers = self::dangers($result[0]);
            if ($dangers !== []) {
                $failures[] = $payloads[$i] . ' => ' . $result[0] . ' (' . \implode(', ', $dangers) . ')';
            }

            // every payload must be reported as XSS (with the default settings, it's reported, too); so the
            // original input is never returned unchecked
            if ($result[1] !== true) {
                $failures[] = $payloads[$i] . ' => ' . $result[0] . ' (not reported as XSS)';
            }
        }

        static::assertSame([], $failures);
    }

    /**
     * The same check in this process: the patterns here are already compiled (with the JIT, if enabled), but a tiny
     * "pcre.backtrack_limit" also lets the JIT fail. So this does not depend on the separate processes above (e.g.
     * for the code coverage).
     *
     * @return void
     */
    public function testXssCleanFailsClosedIfPcreFailsInThisProcess()
    {
        $payloads = self::payloads();

        $failures = [];
        foreach ([1, 2, 3, 6, 16] as $backtrackLimit) {
            $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
            \ini_set('pcre.backtrack_limit', (string) $backtrackLimit);

            $results = [];
            try {
                foreach ($payloads as $payload) {
                    $antiXss = new AntiXSS();
                    $results[] = [$antiXss->xss_clean($payload), $antiXss->isXssFound()];
                }
            } finally {
                \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
            }

            foreach ($results as $i => $result) {
                $dangers = self::dangers($result[0]);
                if ($dangers !== [] || $result[1] !== true) {
                    $failures[] = 'pcre.backtrack_limit=' . $backtrackLimit . ': ' . $payloads[$i] . ' => ' . $result[0]
                        . ' (' . ($dangers !== [] ? \implode(', ', $dangers) : 'not reported as XSS') . ')';
                }
            }
        }

        static::assertSame([], $failures);
    }

    /**
     * @param string $name
     *
     * @return \ReflectionMethod
     */
    private static function method($name): \ReflectionMethod
    {
        $method = new \ReflectionMethod(AntiXSS::class, $name);
        $method->setAccessible(true);

        return $method;
    }

    /**
     * Call a private method with a tiny "pcre.backtrack_limit" (also the JIT respects it).
     *
     * @param AntiXSS $antiXss
     * @param string  $name
     * @param mixed[] $args
     *
     * @return mixed
     */
    private static function invokeWithFailingPcre(AntiXSS $antiXss, $name, array $args)
    {
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
        \ini_set('pcre.backtrack_limit', '1');
        try {
            return self::method($name)->invokeArgs($antiXss, $args);
        } finally {
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }
    }

    /**
     * The fail-closed branch of every step, called directly (the end-to-end tests above can not reach all of them,
     * because an earlier step already fails closed).
     *
     * @return void
     */
    public function testFailClosedBranchesOfTheSteps()
    {
        // "_remove_disallowed_javascript()": the regex-based removal and its simpler fallback regex fail -> tag removal
        foreach (['<audio src="javascript:alert(1)"></audio>', '<video src="javascript:alert(1)"></video>', '<a href="javascript:alert(1)">x</a>'] as $payload) {
            $output = (string) self::invokeWithFailingPcre(new AntiXSS(), '_remove_disallowed_javascript', [$payload]);
            static::assertFalse(\stripos($output, 'javascript:') !== false, $payload . ' => ' . $output);
        }

        // "_do_never_allowed_afterwards()": no event handler is left
        $output = (string) self::invokeWithFailingPcre(new AntiXSS(), '_do_never_allowed_afterwards', ['<div onclick=alert(1)>x</div>']);
        static::assertSame([], self::dangers($output), $output);

        // "_remove_never_allowed_on_events_afterwards()": the event names can not be marked -> neutralized
        //
        // INFO: a new pattern (unique, empty group), compiled without the JIT, so that the tiny limit lets it fail
        $antiXss = new AntiXSS();
        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');
        try {
            $output = (string) self::invokeWithFailingPcre($antiXss, '_remove_never_allowed_on_events_afterwards', [
                '<div onclick=alert(1)>x</div>',
                '(?<before>[^\p{L}@.!?>-]|^)(?<name>onclick)(?:x' . \mt_rand() . '){0}',
            ]);
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
        }
        static::assertSame('&lt;div onclick=alert(1)&gt;x&lt;/div&gt;', $output);
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * "_events_tail_summary_compose()" treats the name as followed by "=" (remove it), and "_entity_decode()"
     * neutralizes the string, if PCRE fails.
     *
     * INFO: their patterns are fixed and already compiled with the JIT in this process, so this needs a fresh process
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testEventsTailSummaryFailsClosed()
    {
        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');

        $antiXss = new AntiXSS();
        $empty = self::method('_events_tail_summary_empty')->invoke($antiXss);
        $antiXssDecode = new AntiXSS();
        try {
            $tail = self::invokeWithFailingPcre($antiXss, '_events_tail_summary_compose', ['abc', $empty]);
            $decoded = (string) self::invokeWithFailingPcre($antiXssDecode, '_entity_decode', ['&lt;script&gt;alert(1)&lt;/script&gt; <b>']);
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
        }

        static::assertTrue($tail['a']);
        static::assertFalse(\strpos($decoded, '<') !== false, $decoded);
        static::assertTrue($antiXssDecode->isXssFound());
    }

    /**
     * "%uXXXX" is decoded, or the PCRE failure is reported ("UTF8::rawurldecode()" of portable-utf8 < 7.0 skipped
     * it, if its "preg_match()" failed, and a later successful PCRE call hid the failure, so that "%u003C" stayed
     * encoded without a report).
     *
     * @return void
     */
    public function testRawurldecodeDoesNotSkipUnicodeEscapesIfPcreFails()
    {
        $antiXss = new AntiXSS();
        $output = (string) self::invokeWithFailingPcre($antiXss, '_failClosedVendorCall', [[UTF8::class, 'rawurldecode'], '%u003Cscript%u003E']);
        // never erased: a failure returns the input (neutralized), not ""
        static::assertNotSame('', $output);
        static::assertTrue(\strpos($output, '%u') === false || $antiXss->isXssFound() === true, $output);

        // without a PCRE failure, it is decoded
        $antiXss = new AntiXSS();
        static::assertSame('<script>', self::method('_failClosedVendorCall')->invoke($antiXss, [UTF8::class, 'rawurldecode'], '%u003Cscript%u003E'));
        static::assertNull($antiXss->isXssFound());
    }

    /**
     * The last check of "xss_clean()" (the returned string must not start with e.g. "javascript:"): here only its regex fails,
     * because without encoded chars in the string, no other step uses the regex for the encoded "javascript".
     *
     * @return void
     */
    public function testCheckOfTheReturnedStringFailsClosed()
    {
        $property = new \ReflectionProperty(AntiXSS::class, '_cache_never_allowed_call_strings_encoded_regex');
        $property->setAccessible(true);
        $propertyOfAllSchemes = new \ReflectionProperty(AntiXSS::class, '_cache_never_allowed_url_schemes_regexes');
        $propertyOfAllSchemes->setAccessible(true);

        foreach ([
            'JavaScript: The Good Parts'        => '- JavaScript The Good Parts',
            'foo & bar foo bar foo bar foo bar' => '- foo &amp; bar foo bar foo bar foo bar',
        ] as $input => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame(\str_replace(':', ' -', $input), $antiXss->xss_clean($input));

            // too much backtracking (the regexes for all schemes are built again with it)
            $property->setValue($antiXss, ['javascript' => '(?:\D+|<\d+>)*[!?]']);
            $propertyOfAllSchemes->setValue($antiXss, []);
            static::assertSame($expected, $antiXss->xss_clean($input));
            static::assertTrue($antiXss->isXssFound());
        }
    }

    /**
     * The check of an encoded "javascript:": if PCRE fails, the result is not clear, so the string must be reported.
     *
     * @return void
     */
    public function testCheckOfEncodedJavaScriptUrlFailsClosed()
    {
        $method = self::method('_isEncodedNeverAllowedUrl');
        $antiXss = new AntiXSS();

        // INFO: without encoded chars, only the "preg_replace()" for the spaces can fail and not the regex for the encoded chars
        foreach (['javascript :' => true, 'Foo Bar' => false] as $input => $expected) {
            static::assertSame($expected, $method->invoke($antiXss, $input), 'testing: ' . $input);

            $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
            \ini_set('pcre.backtrack_limit', '0');
            try {
                $isFailing = \preg_replace('#[\x00-\x20+]++#', '', $input) === null;
                $result = $method->invoke($antiXss, $input);
            } finally {
                \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
            }

            static::assertTrue($isFailing, 'PCRE must fail in this test: ' . $input);
            static::assertTrue($result, 'testing: ' . $input);
        }
    }

    /**
     * The regex for encoded chars in "_never_allowed_call_strings" is cached: a call with a failing PCRE must not leave a
     * weaker regex for the next calls of the same instance.
     *
     * @return void
     */
    public function testCachedRegexIsNotWeakerAfterPcreFailed()
    {
        $antiXss = new AntiXSS();
        $input = '<p>java&#10;script:)</p>';

        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
        \ini_set('pcre.backtrack_limit', '1');
        try {
            $antiXss->xss_clean($input);
        } finally {
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }

        static::assertSame('<p>)</p>', $antiXss->xss_clean($input));
        static::assertTrue($antiXss->isXssFound());

        // chars with more than one byte are not split
        $antiXss = (new AntiXSS())->addNeverAllowedCallStrings(['fööjs']);
        static::assertSame('<p>)</p>', $antiXss->xss_clean('<p>&#102;öö&#10;js:)</p>'));
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * The attributes of a tag must also be filtered, if a value has more chars than "pcre.backtrack_limit" (1 million by
     * default).
     *
     * @return void
     */
    public function testAttributesAreFilteredWithVeryLongValue()
    {
        foreach (['Foo', \str_repeat('Foo ', 300000)] as $text) {
            foreach (
                [
                    '<a title=">' . $text . '" id=location>x</a>'                   => '<a title=">' . $text . '">x</a>',
                    '<a name=body title=\'>' . $text . '\'>x</a>'                   => '<a  title=\'>' . $text . '\'>x</a>',
                    '<img alt=">' . $text . '" src="/a.png" id=foo>'                => '<img alt=">' . $text . '" src="/a.png">',
                    '<a href="/y" title=\"' . $text . '\" id=location>x</a>'        => '<a href="/y" title=\"' . $text . '\">x</a>',
                ] as $input => $expected
            ) {
                $antiXss = new AntiXSS();
                $output = $antiXss->xss_clean($input);

                // INFO: no "assertSame()" for the output, because a diff of ~1 MB is not readable
                static::assertTrue($output === $expected, \substr($input, 0, 40) . ' => ' . \substr($output, 0, 40) . ' ... ' . \substr($output, -40));
                static::assertTrue($antiXss->isXssFound());
            }
        }
    }

    /**
     * Every single regex call of the class can fail (e.g. only one regex needs more steps than "pcre.backtrack_limit" for
     * an input): this must never be taken for "nothing found".
     *
     * INFO: this checks a copy of the class, in which one "preg_*()"-call returns null / false: every time, only the
     *       first time or only the second time it is used for an input (the other calls work, e.g. in the next pass of
     *       a loop). With a low "pcre.backtrack_limit" an earlier regex fails first and hides the other ones.
     *
     * @return void
     */
    public function testEveryRegexCanFail()
    {
        $class = self::classWithFailingRegex();
        $payloads = \array_merge(
            self::payloads(),
            [
                '<p>java&#10;script:)</p>',
                '<a title=">" id=location>x</a>',
                '<a href="da&Tab;ta:application/xhtml+xml,x">x</a>',
                '<a href="x" title="a&quot; onclick=&quot;alert(1)">x</a>',
                '<a title="a formaction=" onclick="alert(1)" class="b" formaction="x">x</a>',
                '<div data-x="1" on&#99;lick="alert(1)">x</div>',
                '<a href=java&#115;cript:alert(1)>x</a>',
                "<a href='j\na\nv\na\ns\nc\nr\ni\np\nt\n:alert(1)'>x</a>",
                'vbscript: msgbox 1',
                'JScript%3A name',
                'java&#10;script&colon; Foo Bar',
            ]
        );

        $failures = [];
        $failedCalls = [];
        foreach ($payloads as $payload) {
            self::$failingCall = '';
            self::$regexCalls = [];
            $antiXss = new $class();
            $dangers = self::dangers($antiXss->xss_clean($payload));
            static::assertTrue($antiXss->isXssFound(), $payload);

            foreach (self::$regexCalls as $call => $count) {
                // INFO: for a call that is used once, "only the first time" is the same as "every time"
                foreach ($count > 1 ? [0, 1, 2] : [0] as $time) {
                    self::$failingCall = (string) $call;
                    self::$failingTime = $time;
                    self::$regexCalls = [];
                    $antiXss = new $class();
                    $output = $antiXss->xss_clean($payload);
                    $failedCalls[$call] = true;

                    $problems = \array_diff(self::dangers($output), $dangers);
                    if ($antiXss->isXssFound() !== true) {
                        $problems[] = 'not reported as XSS';
                    }
                    if ($problems !== []) {
                        $failures[] = 'line ' . $call . ' (time ' . $time . '): ' . $payload . ' => ' . $output . ' (' . \implode(', ', $problems) . ')';
                    }
                }
            }
        }
        self::$failingCall = '';

        static::assertSame([], $failures);
        static::assertGreaterThan(60, \count($failedCalls));
    }

    /**
     * @param string $call
     *
     * @return bool
     */
    public static function isFailingCall($call): bool
    {
        $time = self::$regexCalls[$call] = (self::$regexCalls[$call] ?? 0) + 1;

        return self::$lastCallFailed = $call === self::$failingCall && (self::$failingTime === 0 || self::$failingTime === $time);
    }

    /**
     * @return int
     */
    public static function lastError(): int
    {
        return self::$lastCallFailed ? \PREG_BACKTRACK_LIMIT_ERROR : \preg_last_error();
    }

    /**
     * A copy of the class "AntiXSS", in which every "\preg_*(...)" is "(isFailingCall('line:number') ? null : \preg_*(...))".
     *
     * @return string
     */
    private static function classWithFailingRegex(): string
    {
        $class = 'AntiXSSWithFailingRegex';
        if (\class_exists('voku\helper\\' . $class, false)) {
            return 'voku\helper\\' . $class;
        }

        $file = (string) (new \ReflectionClass(AntiXSS::class))->getFileName();
        $code = '';
        $line = 1;
        $openBrackets = [];
        $callsInLine = [];
        foreach (\token_get_all((string) \file_get_contents($file)) as $token) {
            $text = \is_array($token) ? $token[1] : $token;
            $isName = \is_array($token) && $token[0] !== \T_COMMENT && $token[0] !== \T_DOC_COMMENT
                && $token[0] !== \T_CONSTANT_ENCAPSED_STRING && $token[0] !== \T_ENCAPSED_AND_WHITESPACE;

            if ($isName && \preg_match('/^\\\\?preg_(replace|replace_callback|match|match_all|split)$/', $text, $matches) === 1) {
                $callsInLine[$line] = ($callsInLine[$line] ?? 0) + 1;
                $code = \rtrim($code, '\\') . '(\\' . self::class . '::isFailingCall(\'' . $line . ':' . $callsInLine[$line] . '\') ? '
                    . (\strpos($matches[1], 'replace') === 0 ? 'null' : 'false') . ' : \\' . \ltrim($text, '\\');
                $openBrackets[] = 0;
            } elseif ($isName && \ltrim($text, '\\') === 'preg_last_error') {
                $code = \rtrim($code, '\\') . '\\' . self::class . '::lastError';
            } elseif ($isName && $text === '__DIR__') {
                $code .= \var_export(\dirname($file), true);
            } elseif ($isName && $text === 'AntiXSS') {
                $code .= $class;
            } else {
                $code .= $text;
                if ($openBrackets !== [] && ($text === '(' || $text === ')')) {
                    $last = \count($openBrackets) - 1;
                    $openBrackets[$last] += $text === '(' ? 1 : -1;
                    if ($openBrackets[$last] === 0) {
                        $code .= ')';
                        \array_pop($openBrackets);
                    }
                }
            }

            $line += \substr_count($text, "\n");
        }

        eval((string) \substr($code, \strlen('<?php')));

        return 'voku\helper\\' . $class;
    }

    public function testNeutralizeFallback()
    {
        $antiXss = new AntiXSS();
        $neutralize = self::method('_failClosedNeutralize');

        $cases = [
            '<a href="javascript:alert(1)">x</a>' => '&lt;a href=&quot;javascriptalert(1)&quot;&gt;x&lt;/a&gt;',
            "a+b & c\x00d\x1Fe\x7Ff"              => 'ab &amp; cdef',
            "keep\t\n\r whitespace"               => "keep\t\n\r whitespace",
            '+ADw-script+AD4-'                    => 'ADw-scriptAD4-',
            // encoded ":" (also without ";", which browsers decode, too) -> no URL scheme in an attribute
            'javascript&#58;alert(1)'             => 'javascriptalert(1)',
            'javascript&#x3a;alert(1)'            => 'javascriptalert(1)',
            'javascript&colon;alert(1)'           => 'javascriptalert(1)',
            'javascript&#58alert(1)'              => 'javascript&amp;#58alert(1)',
            '&amp;#58;'                           => '&amp;#58;',
            "it's"                                => 'it&#039;s',
        ];
        foreach ($cases as $input => $expected) {
            $output = $neutralize->invoke($antiXss, $input);

            static::assertSame($expected, $output, $input);
            // idempotent, so that the cleaning loops converge
            static::assertSame($output, $neutralize->invoke($antiXss, $output), $input);
        }

        static::assertTrue($antiXss->isXssFound());
    }

    public function testOnNullFallback()
    {
        $antiXss = new AntiXSS();
        $onNull = self::method('_failClosedOnNull');

        static::assertSame('result', $onNull->invoke($antiXss, 'result', '<b>'));
        static::assertNull($antiXss->isXssFound());

        static::assertSame('&lt;b&gt;', $onNull->invoke($antiXss, null, '<b>'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testVendorCallFallback()
    {
        $vendorCall = self::method('_failClosedVendorCall');

        // the vendor result is used, if PCRE did not fail
        $antiXss = new AntiXSS();
        static::assertSame('A', $vendorCall->invoke($antiXss, 'strtoupper', 'a'));
        static::assertNull($antiXss->isXssFound());

        // "" is a result like any other (the vendor methods return their input, if PCRE fails)
        static::assertSame('', $vendorCall->invoke($antiXss, static function () {
            return '';
        }, '<b>'));
        static::assertNull($antiXss->isXssFound());

        // a PCRE error in the vendor code, also if its result looks fine (here: invalid UTF-8 with "/u")
        $antiXss = new AntiXSS();
        $output = $vendorCall->invoke($antiXss, static function ($str) {
            \preg_match('/x/u', "\xC3\x28");

            return $str;
        }, '<b>');
        static::assertSame('&lt;b&gt;', $output);
        static::assertTrue($antiXss->isXssFound());

        // an old PCRE error (from before the vendor call) is not reported as a failure of the vendor call
        \preg_match('/x/u', "\xC3\x28");
        $antiXss = new AntiXSS();
        static::assertSame('B', $vendorCall->invoke($antiXss, 'strtoupper', 'b'));
        static::assertNull($antiXss->isXssFound());
    }

    /**
     * The default settings in a fresh process (the same code path as with a failing PCRE, but without failures).
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testHarmlessContentIsUnchangedIfPcreWorks()
    {
        foreach (['<p class="x">Hello <b>world</b></p>', 'plain text: online, on time', '<a href="https://example.com/?a=1">x</a>'] as $harmless) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound());
        }
    }
}
