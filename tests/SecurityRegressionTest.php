<?php

declare(strict_types=1);

use voku\helper\AntiXSS;

/**
 * Regression tests for the findings of an automated security scan (2026-11).
 *
 * The DoS tests use inputs that took several seconds (or threw an exception) before the fix and only a few
 * milliseconds afterwards, so the time limits are very generous on purpose (CI runs with Xdebug).
 *
 * @internal
 */
final class SecurityRegressionTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @param string        $input
     * @param callable|null $config
     *
     * @return array{0: string, 1: bool|null, 2: float}
     */
    private static function clean($input, $config = null): array
    {
        $antiXss = new AntiXSS();
        if ($config !== null) {
            $config($antiXss);
        }

        $start = \microtime(true);
        $output = $antiXss->xss_clean($input);
        $duration = \microtime(true) - $start;

        return [$output, $antiXss->isXssFound(), $duration];
    }

    /**
     * INFO: "assertStringNotContainsString()" needs PHPUnit >= 7.5, but we also test with PHPUnit 7.0
     *
     * @param string $needle
     * @param string $haystack
     * @param string $message
     *
     * @return void
     */
    private static function assertNotContainsCaseSensitive($needle, $haystack, $message = '')
    {
        static::assertFalse(\strpos($haystack, $needle) !== false, $message . ' | "' . $needle . '" found in: ' . $haystack);
    }

    /**
     * @param string $needle
     * @param string $haystack
     * @param string $message
     *
     * @return void
     */
    private static function assertNotContainsIgnoringCase($needle, $haystack, $message = '')
    {
        static::assertFalse(\stripos($haystack, $needle) !== false, $message . ' | "' . $needle . '" found in: ' . $haystack);
    }

    /**
     * Every event handler name that a spec or a browser engine knows (see the header of the fixture file for the
     * sources) must be removed, on HTML and SVG tags, quoted and unquoted, also with a paren-free payload.
     */
    public function testAllKnownBrowserEventHandlersAreRemoved()
    {
        $names = [];
        foreach (\file(__DIR__ . '/fixtures/browser-event-handlers.txt', \FILE_IGNORE_NEW_LINES | \FILE_SKIP_EMPTY_LINES) as $line) {
            if ($line[0] !== '#') {
                $names[] = \explode(' ', $line, 2)[0];
            }
        }
        static::assertGreaterThan(500, \count($names));

        $templates = [
            '<div %s="location=name">x</div>',
            '<a href="#" %s=location=name>x</a>',
            '<svg><rect %s="alert(1)"/></svg>',
        ];

        $survived = [];
        foreach ($names as $name) {
            foreach ($templates as $template) {
                $antiXss = new AntiXSS();
                $cleaned = $antiXss->xss_clean(\sprintf($template, $name));
                if (\preg_match('/' . \preg_quote($name, '/') . '\s*=/i', $cleaned) || !$antiXss->isXssFound()) {
                    $survived[] = \sprintf($template, $name) . ' -> ' . $cleaned;
                }
            }
        }

        static::assertSame([], $survived);
    }

    public function testSemicolonLessNumericCharacterReferenceBeforeRemovedCharsIsDetected()
    {
        // ANT-2026-I95BDWMG
        $inputs = [
            '<a href="javascript&#x3a%0bfetch(1)">x</a>',
            '<a href="javascript&#x3a%0cfetch(1)">x</a>',
            "<a href=\"javascript&#x3a\u{FEFF}alert(1)\">x</a>",
            '<a href="javascript&#58%0b1;alert(1)">x</a>',
            '<a href="javascript&#x3a\\u0066etch(1)">x</a>',
        ];

        foreach ($inputs as $input) {
            [$output, $found] = self::clean($input);

            static::assertTrue($found, 'testing: ' . $input);
            self::assertNotContainsIgnoringCase('javascript', $output, 'testing: ' . $input);
        }
    }

    public function testNamespacePrefixedEvilTagsAreRemoved()
    {
        // ANT-2026-BCMA4763
        [$output, $found] = self::clean('<x:script xmlns:x="http://www.w3.org/1999/xhtml">print()</x:script>');
        static::assertTrue($found);
        self::assertNotContainsCaseSensitive('<x:script', $output);

        [$output, $found] = self::clean('<xhtml:iframe src="//evil.example"></xhtml:iframe>');
        static::assertTrue($found);
        self::assertNotContainsCaseSensitive('<xhtml:iframe', $output);

        // no false-positive for harmless prefixed tags
        [$output, $found] = self::clean('<b>Note: style matters</b> <x:p>ok</x:p>');
        static::assertFalse($found);
        static::assertSame('<b>Note: style matters</b> <x:p>ok</x:p>', $output);
    }

    public function testEncodedScriptTagSpellingsAreRemoved()
    {
        // ANT-2026-M5424N6G
        $config = static function (AntiXSS $antiXss) {
            $antiXss->removeEvilHtmlTags(['iframe']);
        };
        [$output, $found] = self::clean('<iframe srcdoc=&lt;script/x&gt;print()&lt;/script/x&gt;></iframe>', $config);
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('script', $output);

        foreach (
            [
                '<b>hi</b>&lt;script &gt;print()&lt;/script &gt;',
                "<b>hi</b>&lt;script\t&gt;print()",
                '<b>hi</b>&#60;script>print()&#60;/script>',
                '<b>hi</b>&#x3c;script/x>print()',
                '<b>hi</b>&LTscript>print()',
            ] as $input
        ) {
            [$output, $found] = self::clean($input);
            static::assertTrue($found, 'testing: ' . $input);
            self::assertNotContainsIgnoringCase('script', $output, 'testing: ' . $input);
        }

        // no false-positive for other tag names
        [$output, $found] = self::clean('I like &lt;scripts&gt; and &lt;b&gt;');
        static::assertFalse($found);
        static::assertSame('I like &lt;scripts&gt; and &lt;b&gt;', $output);
    }

    public function testEscByteForIso2022JpIsNotReturnedUnchecked()
    {
        // ANT-2026-5MDMS9XA
        [$output, $found] = self::clean("<scr\x1B(Bipt>print()</scr\x1B(Bipt>");

        static::assertTrue($found);
        self::assertNotContainsCaseSensitive("\x1B", $output);
    }

    public function testShortCustomEvilTagDoesNotShadowBuiltInEvilTags()
    {
        // ANT-2026-RKI0UXIG
        foreach (['s', 'b', 'i', 'p', 'li', 'em'] as $tag) {
            $config = static function (AntiXSS $antiXss) use ($tag) {
                $antiXss->addEvilHtmlTags([$tag]);
            };

            [$output, $found] = self::clean('<style>@import url(//evil.example/x.css);</style>', $config);
            static::assertTrue($found, 'testing: ' . $tag);
            self::assertNotContainsCaseSensitive('<style>', $output, 'testing: ' . $tag);
        }
    }

    public function testContentAfterImgWithoutAttributesIsKept()
    {
        // ANT-2026-7MX39GUZ
        [$output] = self::clean('<img><i a=b> keep this');
        static::assertSame('<img><i a=b> keep this', $output);

        $input = '<img>' . \str_repeat('a=b>', 100);
        [$output] = self::clean($input);
        static::assertSame($input, $output);

        $input = '<img/>' . \str_repeat('<td width=10>', 3000);
        [$output] = self::clean($input);
        static::assertSame($input, $output);

        [$output, $found] = self::clean('<img src=x onerror=alert(1)>');
        static::assertTrue($found);
        static::assertSame('<img >', $output);
    }

    public function testDosCompactExplodedJavascriptOnUrlEncodedSpacingRuns()
    {
        // ANT-2026-Z8F40WBR
        // a run of "%0d" (quadratic regex) + a nested "document.cookie" (one layer removed per pass of the
        // main loop, so the quadratic regex ran ~90 times): took ~16 seconds before the fix
        $nested = 'x';
        for ($i = 0; $i < 90; ++$i) {
            $nested = 'docu' . $nested . 'ment.cookie';
        }
        [$output, $found, $duration] = self::clean(
            '<b>hi</b>' . \str_repeat('%0d', 8000) . 'ocumenx t ' . \str_replace('x', '', $nested)
        );
        static::assertTrue($found);
        self::assertNotContainsCaseSensitive('document.cookie', $output);
        static::assertLessThan(5.0, $duration);
    }

    public function testDosColonJoinedEventHandlerNames()
    {
        // ANT-2026-M0ZKQH2E
        [$output, $found, $duration] = self::clean('<a ' . \str_repeat(':onclick', 4000) . ' onclick=x>');
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('onclick', $output);
        static::assertLessThan(5.0, $duration);

        // many event names in front of one ">" (did throw a "non-converging sanitization loop"-exception)
        [$output, $found, $duration] = self::clean('<a x="' . \str_repeat(' onclick', 20000) . '" onclick=1>');
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('onclick', $output);
        static::assertLessThan(5.0, $duration);

        [$output, $found] = self::clean('x onclick onerror=alert(1)');
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('onclick', $output);
        self::assertNotContainsIgnoringCase('onerror', $output);
    }

    public function testDosBase64ImageCheck()
    {
        // ANT-2026-EDIARMWR
        [, , $duration] = self::clean(\str_repeat('<img alt="' . \str_repeat('data:image/ base64 ', 70) . '">', 76));
        static::assertLessThan(5.0, $duration);

        // base64 images are still allowed
        [$output, $found] = self::clean('<img src="data:image/png;base64,iVBORw0KGgo=">');
        static::assertFalse($found);
        static::assertSame('<img src="data:image/png;base64,iVBORw0KGgo=">', $output);
    }

    public function testDosHtmlTagDecodingRegex()
    {
        // ANT-2026-WEHNW4GB (took ~9 seconds before)
        [, , $duration] = self::clean(\str_repeat('<a', 4000) . "'>" . \str_repeat("'", 26));
        static::assertLessThan(5.0, $duration);

        [, , $duration] = self::clean(\str_repeat("<a\"'", 30000) . 'x');
        static::assertLessThan(5.0, $duration);

        [, , $duration] = self::clean(\str_repeat("<a\"'", 30000) . 'x>');
        static::assertLessThan(5.0, $duration);

        // a tag with an unclosed quote after a closed one is still decoded
        [$output, $found] = self::clean('<b>x</b><a href="javascript&#58;alert(1)" title="x>');
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('javascript', $output);
    }

    public function testDosNestedAttributeCleaning()
    {
        // ANT-2026-Y8HRFVF9
        $encode = static function ($level, $char) {
            if ($level === 0) {
                return $char;
            }

            $hex = \sprintf('u%04x', \ord($char));
            if ($level === 1) {
                return '%' . $hex;
            }

            return '%25' . \str_repeat('u0025', $level - 2) . $hex;
        };
        $build = static function ($depth, $level) use (&$build, $encode) {
            if ($depth === 0) {
                return 'x';
            }

            return $encode($level, '<') . 'a href=' . $encode($level, '"')
                   . $build($depth - 1, $level + 1)
                   . $encode($level, '"') . $encode($level, '>') . 'x';
        };

        [, $found, $duration] = self::clean($build(14, 0));
        static::assertTrue($found);
        static::assertLessThan(5.0, $duration);
    }

    public function testDosNestedUrlEncodedControlCharacters()
    {
        // ANT-2026-7MAJ583A (took ~6 seconds before)
        $input = \str_repeat('%0', 32000) . \str_repeat('0', 32000);
        [$output, , $duration] = self::clean($input);
        static::assertLessThan(5.0, $duration);
        // INFO: with an encoded "javascript:" behind it, this would be a "javascript:" URL after decoding, and only the start
        //       of the string is checked, so it's reported
        static::assertSame('- ' . $input, $output);

        // "%0C" (form feed) is whitespace and must not join attributes
        [$output, $found] = self::clean('data:text/html,<img%0Csrc=x%0Conerror=print()>');
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('onerror', $output);
    }

    public function testNeverAllowedRegexInlineOptionDoesNotChangeBuiltInRules()
    {
        // ANT-2026-WGO0FFT4
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['(?-i)foo' => '']);

        static::assertSame('', $antiXss->xss_clean('DOCUMENT.LOCATION'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testNeverAllowedRegexWithStartOfPatternDirective()
    {
        // "(*UCP)" is only valid at the start of a pattern, so it must not break the combined regex
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['(*UCP)foo\w' => '']);

        static::assertSame('', $antiXss->xss_clean('DOCUMENT.LOCATION'));
        static::assertTrue($antiXss->isXssFound());
        static::assertSame('x  y', $antiXss->xss_clean('x fooß y'));
    }

    public function testRemoveNeverAllowedRegexRemovesOnlyTheGivenRegex()
    {
        // ANT-2026-FQPY2TCU
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['foo123' => '']);
        $antiXss->removeNeverAllowedRegex(['foo123' => '']);

        static::assertSame('foo123', $antiXss->xss_clean('foo123'));
        static::assertSame('<a href="#"></a>', $antiXss->xss_clean('<a href="#">document.location</a>'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testShadowRootModeIsRemoved()
    {
        // ANT-2026-4KHCT3ES
        [$output, $found] = self::clean('<template shadowrootmode="open"></template>');
        static::assertTrue($found);
        static::assertSame('<template ></template>', $output);
    }

    public function testEncodedColonAfterJavascriptBetweenTagsIsDetected()
    {
        // side note in ANT-2026-M5424N6G: "javascript&colon;print()//<b>" (e.g. printed into <a href="OUT">)
        foreach (
            [
                'javascript&colon;print()//<b>',
                '<b>x</b>javascript&#58print()//',
                '<b>x</b>javascript&#x3a;print()//',
            ] as $input
        ) {
            [$output, $found] = self::clean($input);
            static::assertTrue($found, 'testing: ' . $input);
            self::assertNotContainsIgnoringCase('javascript', $output, 'testing: ' . $input);
        }
    }

    public function testUrlAttributesWithXssAreEmptied()
    {
        // what the filters kept of such a URL was still a URL, e.g. a link to another host or a relative path
        foreach (
            [
                '<a href="javascript&colon;x=1//evil.example">x</a>'                   => '<a href="">x</a>',
                '<a href="javascript:x=1//evil.example">x</a>'                         => '<a href="">x</a>',
                '<a href="javascript&colon;window.x=1//<b>">x</a>'                     => '<a href="">x</a>',
                '<a href="javascript:alert(1)">x</a>'                                  => '<a href="">x</a>',
                "<a href='java&#x09;script:alert(1)'>x</a>"                             => "<a href=''>x</a>",
                '<a xlink:href="javascript:alert(1)">x</a>'                            => '<a href="">x</a>',
                '<img src="javascript:alert(1)">'                                      => '<img src="">',
                '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>' => '<a href="">x</a>',
                '<a href="http://example.com&quot;onclick=&quot;alert(1)">x</a>'       => '<a href="">x</a>',
            ] as $input => $expected
        ) {
            [$output, $found] = self::clean($input);
            static::assertTrue($found, 'testing: ' . $input);
            static::assertSame($expected, $output, 'testing: ' . $input);
        }

        // ... with the replacement, like in "_js_removal_callback()"
        [$output, $found] = self::clean(
            '<a href="javascript&colon;x=1//evil.example">x</a>',
            static function (AntiXSS $antiXss) {
                $antiXss->setReplacement('[removed]');
            }
        );
        static::assertTrue($found);
        static::assertSame('<a href="[removed]">x</a>', $output);

        // only "href" / "src": other attributes keep what is left, and a "?", "&" or "|" in front of the name is a
        // parameter of a URL in the text
        foreach (
            [
                '<a title="javascript:alert(1)">x</a>'        => '<a title="(1)">x</a>',
                '<div data-src="javascript:alert(1)">x</div>' => '<div data-src="(1)">x</div>',
                '<p>see ?src="javascript:alert(1)"</p>'      => '<p>see ?src="(1)"</p>',
            ] as $input => $expected
        ) {
            [$output, $found] = self::clean($input);
            static::assertTrue($found, 'testing: ' . $input);
            static::assertSame($expected, $output, 'testing: ' . $input);
        }

        // and a URL without XSS is kept
        foreach (['<a href="//example.com/x">x</a>', '<a href="https://example.com/?q=a>b">x</a>', '<img src="/a.png?x=1&amp;y=2">'] as $input) {
            [$output, $found] = self::clean($input);
            static::assertFalse($found, 'testing: ' . $input);
            static::assertSame($input, $output, 'testing: ' . $input);
        }
    }

    public function testEvilTagDirectlyAfterLookalikeTagIsEncoded()
    {
        // side note in ANT-2026-RKI0UXIG: a tag directly after "<header>" skipped the evil-tag check
        [$output, $found] = self::clean('<header><style>x</style>');
        static::assertTrue($found);
        self::assertNotContainsCaseSensitive('<style>', $output);

        [$output, $found] = self::clean('<header><svg>');
        static::assertTrue($found);
        self::assertNotContainsCaseSensitive('<svg>', $output);
    }

    public function testHtmlTagsWithNonAsciiNamesAreDecoded()
    {
        // tag names that start with a 2-, 3- or 4-byte letter are still decoded (and checked)
        foreach (["\u{E9}a", "\u{4E2D}", "\u{1D49C}"] as $tagName) {
            [$output, $found] = self::clean('<' . $tagName . ' href="javascript&#58;alert(1)">x');
            static::assertTrue($found, 'testing: ' . $tagName);
            self::assertNotContainsIgnoringCase('javascript', $output, 'testing: ' . $tagName);
        }

        // a non-letter after "<" is not a tag (same result as before the linear scan)
        [$output, $found] = self::clean("<\u{20AC} 5> x");
        static::assertTrue($found);
        static::assertSame("&lt;\u{20AC} 5&gt; x", $output);
    }

    public function testEventHandlerRemovalWithReplacementAndUnicodeSpace()
    {
        $config = static function (AntiXSS $antiXss) {
            $antiXss->setReplacement('[removed]');
        };
        [$output, $found] = self::clean('x onclick onerror=alert(1)', $config);
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('onclick', $output);
        self::assertNotContainsIgnoringCase('onerror', $output);

        // a non-breaking space in front of "=" (no ">" after it)
        [$output, $found] = self::clean("x onclick \u{A0}[a]=alert(1)");
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('onclick', $output);
    }

    public function testEventHandlerRemovalWithControlCharsInReplacement()
    {
        // "\x01" / "\x02" are used as internal markers, so they must not confuse the event removal
        $config = static function (AntiXSS $antiXss) {
            $antiXss->setReplacement("[\x01]");
        };
        [$output, $found] = self::clean('x onclick onerror=alert(1) <b onclick=1>', $config);
        static::assertTrue($found);
        static::assertSame('x [] []=alert&#40;1&#41; <b []>', $output);
    }

    public function testRemoveNeverAllowedRegexByListOfRegexesOrReplacements()
    {
        // a list of regexes (values) removes these regexes
        //
        // INFO: "<!-->" is a closed comment, an unclosed "<!--" at the end of the string is always encoded
        static::assertSame('&lt;!-->', (new AntiXSS())->xss_clean('<!-->'));
        $antiXss = new AntiXSS();
        $antiXss->removeNeverAllowedRegex(['<!--']);
        static::assertSame('<!-->', $antiXss->xss_clean('<!-->'));
        static::assertSame('&lt;!--', $antiXss->xss_clean('<!--'));

        // BC: a list of replacements removes all regexes with this replacement
        $antiXss = new AntiXSS();
        $antiXss->removeNeverAllowedRegex(['']);
        static::assertSame('document.location', $antiXss->xss_clean('document.location'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testBase64BeforeDataImageIsNotAnAllowedBase64Image()
    {
        [$output, $found] = self::clean('<img alt="base64," src="javascript:alert(1)" title="data:image/png">');
        static::assertTrue($found);
        self::assertNotContainsIgnoringCase('javascript', $output);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function memoryBudgetProvider(): array
    {
        // [input (1.5 MB), memory_limit]: 4.1.47 needed 223 MB / 57 MB for the first two inputs,
        // now all inputs need <= 35 MB
        return [
            // event names: "preg_match_all()" + arrays needed ~150x the input
            'event names'          => ['str_repeat(" onclick", 190000) . ">"', '64M'],
            // many tags: an array with all tags + an array with all relevant offsets needed ~35x the input
            'many tags'            => ['str_repeat("<b>x</b>", 190000)', '32M'],
            // quotes: bitmap for the visited scan states
            'quotes'               => ['str_repeat("<a\"\'", 375000) . ">"', '64M'],
            // nested url-encoded control chars: stack for the removal
            'url-encoded controls' => ['str_repeat("%0", 375000) . str_repeat("0", 375000)', '32M'],
            // "<" in a tag: every "&lt;" was replaced by an 18-byte placeholder before the decoding, ~66x the input
            'encoded "<" in a tag' => ['"<p " . str_repeat("<", 1500000) . ">"', '64M'],
            // quoted evil attributes in a tag: "preg_match_all()" + arrays needed ~60x the input (84 MB), PHP < 7.4
            // still needs it (no offsets in "preg_replace_callback()"), but with fewer arrays per match
            'quoted evil attributes' => ['"<b " . str_repeat("\'<p>\ronclick=", 107000) . ">"', \PHP_VERSION_ID >= 70400 ? '32M' : '128M'],
        ];
    }

    /**
     * Memory-amplification regression test, in its own PHP process (without Xdebug).
     *
     * @dataProvider memoryBudgetProvider
     *
     * @param string $inputExpression
     * @param string $memoryLimit
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('memoryBudgetProvider')]
    public function testMemoryBudget($inputExpression, $memoryLimit)
    {
        $script = '<?php require ' . \var_export(\dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
                  . '$input = ' . $inputExpression . ';'
                  . '(new \voku\helper\AntiXSS())->xss_clean($input);'
                  . 'echo "OK " . \round(\memory_get_peak_usage() / 1048576) . " MB";';

        $file = (string) \tempnam(\sys_get_temp_dir(), 'anti_xss_memory_');
        \file_put_contents($file, $script);

        $output = [];
        \exec(
            'XDEBUG_MODE=off ' . \escapeshellarg(\PHP_BINARY)
            . ' -d memory_limit=' . $memoryLimit . ' -d max_execution_time=0 ' . \escapeshellarg($file) . ' 2>&1',
            $output,
            $exitCode
        );
        \unlink($file);

        static::assertSame(0, $exitCode, $inputExpression . ': ' . \implode("\n", $output));
        static::assertStringStartsWith('OK', (string) \end($output), $inputExpression);
    }

    public function testEvilAttributeRegexWithAGroupRemovesTheWholeQuotedAttribute()
    {
        // the length of the quoted value was read from the group "1", that is a group of the added regex here: only
        // the name was removed, and the value was left as a new attribute or as text in the tag
        foreach (
            [
                '<b dataxevil="<i>" title="t">x</b>'  => '<b  title="t">x</b>',
                '<b datayevil=\'1\' id="i">x</b>'    => '<b  id="i">x</b>',
                '<b data-(x)evil="a b c">x</b>'      => '<b data-(x)evil="a b c">x</b>',
            ] as $input => $expected
        ) {
            [$output, $found] = self::clean(
                $input,
                static function (AntiXSS $antiXss) {
                    $antiXss->addEvilAttributes(['data(x|y)evil']);
                }
            );
            static::assertSame($expected, $output, $input);
            static::assertSame($expected !== $input, $found, $input);
        }
    }

    public function testDataUrlSplitByTabOrNewline()
    {
        // ANT-2026-A7VEVFY6
        foreach (
            [
                "data:image/s\tvg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+",
                "data:image/s\nvg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+",
                "da\tta:text/html;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+",
                "data:image/\tsvg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+",
                "data:image/\nsvg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+",
            ] as $input
        ) {
            [$output, $found] = self::clean($input);
            static::assertTrue($found, 'testing: ' . $input);
            self::assertNotContainsCaseSensitive('base64', $output, 'testing: ' . $input);
        }
    }

    public function testBogusCommentsThatAreStillOpenAtTheEndAreEncoded()
    {
        // "<!", "<?" and "</" + no ASCII letter are bogus comments, that end at the next ">" of the page behind the
        // string; "&gt;" (or "%3E") is no ">" for the browser, but it was one in the decoded copy (found by the
        // fuzz test "FuzzTest")
        foreach (
            [
                'a<![x&gt;'  => 'a&lt;![x&gt;',
                'a<![x%3E'   => 'a&lt;![x%3E',
                'a</ x&gt;'  => 'a&lt;/ x&gt;',
                'a</1 &gt;'  => 'a&lt;/1 &gt;',
                '<![if x]>b' => '<![if x]>b',
            ] as $input => $expected
        ) {
            [$output, $found] = self::clean($input);
            static::assertSame($expected, $output, 'testing: ' . $input);
            static::assertSame($expected !== $input, $found, 'testing: ' . $input);
        }
    }

    public function testEntitiesInAnUnquotedValueAreDecodedAlsoNextToAQuotedAttribute()
    {
        // "x='y'" in an unquoted value (here in the fragment of the url) was taken for a quoted attribute, and then
        // no entity of the rest of the tag was decoded, so the encoded "data:" was not found (found by the fuzz test
        // "FuzzTest"); a browser reads "#x='y'" as a part of the unquoted value
        foreach (
            [
                "<area href=d&#97;ta:text/html;base64,PHNjcmlwdD4=#x='y'>"  => "<area href=PHNjcmlwdD4=#x='y'>",
                "<area href=d&#97;ta:text/html;base64,PHNjcmlwdD4=#?x='y'>" => "<area href=PHNjcmlwdD4=#?x='y'>",
                "<b title=x values=&#100;ata:text/html;base64,PHN#x='y'>"   => "<b title=x values=PHN#x='y'>",
            ] as $input => $expected
        ) {
            [$output, $found] = self::clean($input);
            static::assertSame($expected, $output, 'testing: ' . $input);
            static::assertTrue($found, 'testing: ' . $input);
        }

        // the names are not decoded (also not by the browser), and the quoted values are cleaned as before
        foreach (['<div o&#x6e;x="1" title=&amp;>x</div>', '<p class="x" title=a&amp;b>x</p>'] as $input) {
            [$output, $found] = self::clean($input);
            static::assertSame($input, $output, 'testing: ' . $input);
            static::assertFalse($found, 'testing: ' . $input);
        }

        // a placeholder from the decoding: the whole tag is decoded (fail closed)
        [$output, $found] = self::clean('<img src="x" alt="y" title=&#xFDD2;>');
        static::assertTrue($found);
        static::assertSame('<img src="x" alt="y">', $output);
    }
}
