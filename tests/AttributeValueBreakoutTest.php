<?php

declare(strict_types=1);

use voku\helper\AntiXSS;

/**
 * The text of an attribute value must stay a part of this value: "xss_clean()" decodes the values, so a char that was
 * correctly escaped in the input (e.g. "&quot;" in a quoted value, "&#32;" in an unquoted value) must not end the value
 * in the output, otherwise the rest of the text becomes new attributes of the tag.
 *
 * @internal
 */
final class AttributeValueBreakoutTest extends \PHPUnit\Framework\TestCase
{
    /**
     * Something that is always removed, so that the cleaned copy is returned instead of the original.
     */
    private const FOUND = '<script>1</script>';

    /**
     * The attributes of the first tag, read like the HTML tokenizer does it (the first one of a repeated name wins).
     *
     * @return array<string, string>
     */
    private static function attributes(string $html): array
    {
        static::assertSame(1, \preg_match('/^<[a-z][^\t\n\f\r \/>]*+/i', $html, $tag), $html);

        $attributes = [];
        $offset = \strlen($tag[0]);
        while (
            \preg_match(
                '/\G[\t\n\f\r \/]*+(?<name>=?[^\t\n\f\r \/>=]*+)(?:[\t\n\f\r ]*+=[\t\n\f\r ]*+(?:"(?<double>[^"]*+)"|\'(?<single>[^\']*+)\'|(?<unquoted>[^\t\n\f\r >"\'][^\t\n\f\r >]*+))?+)?+/',
                $html,
                $matches,
                0,
                $offset
            ) === 1
            &&
            $matches['name'] !== ''
        ) {
            $offset += \strlen($matches[0]);
            $value = ($matches['double'] ?? '') . ($matches['single'] ?? '') . ($matches['unquoted'] ?? '');
            $attributes += [\strtolower($matches['name']) => \html_entity_decode($value, \ENT_QUOTES | \ENT_HTML5, 'UTF-8')];
        }

        return $attributes;
    }

    /**
     * @param string[] $expectedNames
     */
    private static function assertAttributeNames(array $expectedNames, string $input): void
    {
        foreach ([$input, $input . self::FOUND] as $html) {
            $output = (new AntiXSS())->xss_clean($html);
            static::assertSame($expectedNames, \array_keys(self::attributes($output)), $html . ' => ' . $output);

            // the output is stable
            if ($output !== $html) {
                static::assertSame($output, (new AntiXSS())->xss_clean($output), $html);
            }
        }
    }

    public function testTheAttributeReaderOfThisTest()
    {
        static::assertSame(
            ['a' => 'x" b="y', 'c' => 'd e', 'f' => '1&2', 'g' => '', '=h' => 'i'],
            self::attributes('<p a="x&quot; b=&quot;y" c = \'d e\'f=1&amp;2 g/ =h=i a="z">j="k"')
        );
    }

    public function testEncodedQuotesInAQuotedValueKeepTheValue()
    {
        foreach ([
            // the text of the value is changed: its decoded chars are escaped again
            '<p title="x&quot; onclick=&quot;evil">y</p>'          => '<p title="x&quot; =&quot;evil">y</p>',
            '<p title="x%22 onclick=%22evil">y</p>'                => '<p title="x&quot; =&quot;evil">y</p>',
            '<p title=\'x&#39; onclick=&#39;evil\'>y</p>'          => '<p title=\'x&#039; =&#039;evil\'>y</p>',
            '<p title="a &amp; b onclick=1 &amp;quot; %2522">y</p>' => '<p title="a & b =1 &quot; &quot;">y</p>',
            '<p title="+ACI-x+ACI- +ADw-b+AD4- +AGE-">y</p>'       => '<p title="&quot;x&quot; &lt;b&gt; a">y</p>',
            // ... but not the chars that were not encoded in it
            '<p title=\'say "hi" onclick=1 %3C%27\'>y</p>'         => '<p title=\'say "hi" =1 &lt;&#039;\'>y</p>',
            '<p title="it\'s &#39;x&#39; onclick=1 %3E">y</p>'     => '<p title="it\'s \'x\' =1 &gt;">y</p>',
            '<p title="a > b &gt; c %3C d onclick=1">y</p>'        => '<p title="a > b > c &lt; d ">y</p>',
            // the text of the value is not changed
            '<p title="x&quot; class=&quot;evil">y</p>'            => '<p title="x&quot; class=&quot;evil">y</p>',
            '<p title="x%22 class=%22evil">y</p>'                  => '<p title="x%22 class=%22evil">y</p>',
        ] as $input => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($input . self::FOUND), $input);
            static::assertTrue($antiXss->isXssFound(), $input);
        }

        // harmless: the original is returned
        foreach ([
            '<p title="x&quot; class=&quot;evil">y</p>',
            '<p title="x%22 class=%22evil">y</p>',
            '<p title=\'x&#39; class=&#39;evil\'>y</p>',
            '<a href="/ok?a=%22x%22&amp;b=2" title="&quot;x&quot;">y</a>',
            '<p title=a&#32;b lang=en>y</p>',
            '<p title=a&#60; lang="en">y</p>',
            '<p title="a+b-c 1 + 1 - 2">y</p>',
        ] as $harmless) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound(), $harmless);
        }
    }

    public function testRemovedTextInAQuotedValueStaysInTheValue()
    {
        foreach ([
            '<p title="&quot; onclick=&quot;alert(1)">x</p>'                          => ['title'],
            '<p title="%22 onclick=%22alert(1)" class="b">x</p>'                      => ['title', 'class'],
            '<p title="&#34; style=&#34;color:red" class="b">x</p>'                   => ['title', 'class'],
            '<p title="&quot; formaction=&quot;x" class="b">x</p>'                    => ['title', 'class'],
            '<img alt="&quot; onerror=&quot;alert(1)" class="b">'                     => ['alt', 'class'],
            '<a title="&quot; href=&quot;javascript:alert(1)" class="b">x</a>'        => ['title', 'class'],
            '<p title=\'&#39; onclick=&#39;alert(1)\' class="b">x</p>'                => ['title', 'class'],
            '<p title="&lt;a href=&quot;javascript:alert(1)&quot;&gt;" class="b">x</p>' => ['title', 'class'],
        ] as $input => $expectedNames) {
            self::assertAttributeNames($expectedNames, $input);
        }
    }

    public function testEncodedCharsInAnUnquotedValueKeepTheValue()
    {
        foreach ([
            '<p title=a&#32;b lang=en>x</p>'               => '<p title="a&#32;b" lang=en>x</p>',
            '<p title=a%20b lang=en>x</p>'                 => '<p title="a%20b" lang=en>x</p>',
            '<p title=a&#61;b lang=en>x</p>'               => '<p title="a=b" lang=en>x</p>',
            '<p title=a&nbsp;b/lang=en>x</p>'              => '<p title="a&nbsp;b/lang=en">x</p>',
            '<p title=a"b"&#32;c lang=en>x</p>'            => '<p title="a&quot;b&quot; c" lang=en>x</p>',
            '<p title=a&#13;b lang=en>x</p>'               => '<p title="a&#13;b" lang=en>x</p>',
            '<p title=a&#60;b lang="en">x</p>'             => '<p title="a&lt;b" lang="en">x</p>',
            '<p title=%3Cb lang=en>x</p>'                  => '<p title="&lt;b" lang=en>x</p>',
            // the encoded values of a tag are all quoted, if one of them needs it
            '<p title=a&#32;b lang=e&#110; id=i>x</p>'     => '<p title="a&#32;b" lang="e&#110;" id=i>x</p>',
            '<p id="i"title=a&#32;b lang=en>x</p>'         => '<p id="i"title="a&#32;b" lang=en>x</p>',
            // no quotes are needed
            '<p title=a&amp;b lang=e&#110; id=%69>x</p>'   => '<p title=a&b lang=en id=i>x</p>',
            '<p title=a+b=c>x</p>'                         => '<p title=a+b=c>x</p>',
        ] as $input => $expected) {
            $output = (new AntiXSS())->xss_clean($input . self::FOUND);
            static::assertSame(self::attributes($expected), self::attributes($output), $input . ' => ' . $output);
        }
    }

    public function testANameAtTheEndOfAValueDoesNotRemoveItsClosingQuote()
    {
        foreach (['style=', 'onclick=', 'formaction=', 'xlink:href=', 'srcdoc=', 'autofocus=', 'a style = ', 'style=style='] as $end) {
            foreach (['"', '\''] as $quote) {
                $value = $quote . 'a ' . $end . $quote;
                self::assertAttributeNames(['title', 'class', 'lang'], "<p title={$value} class={$quote}b id=evil{$quote} lang=\"en\">x</p>");
                self::assertAttributeNames(['title', 'class', 'lang'], "<p title={$value} class={$quote}b{$quote} lang={$quote}id=evil {$quote}>x</p>");
                self::assertAttributeNames(['id', 'title', 'class'], "<p id={$quote}{$quote} title={$value} class={$quote}{$end}{$quote}>x</p>");
            }
        }

        // the real attributes are still removed, also behind such a value
        foreach (['"', '\''] as $quote) {
            foreach (['style', 'onclick', 'formaction', 'xlink:href'] as $name) {
                $evil = $name . '=' . $quote . 'x y' . $quote;
                $output = (new AntiXSS())->xss_clean("<p title={$quote}a {$name}={$quote} class={$quote}b{$quote} {$evil} lang=en {$evil}>x</p>");
                static::assertSame(['title', 'class', 'lang'], \array_keys(self::attributes($output)), $output);
                $output = (new AntiXSS())->xss_clean("<p {$evil} title={$quote}a {$name}=b{$quote} {$evil}{$evil}>x</p><b {$evil}>y</b>");
                static::assertSame(['title'], \array_keys(self::attributes($output)), $output);
                static::assertStringEndsWith('>x</p><b >y</b>', $output);
            }
        }
    }

    public function testManyNamesInTheValuesOfOneTag()
    {
        foreach (['style', 'formaction', 'onclick', 'xlink:href'] as $name) {
            foreach ([
                // the name is found again in the same value
                "<p title='a {$name}=\"x y\" b {$name}=' class='c d' lang='e'>x</p>"              => ['title', 'class', 'lang'],
                "<p title='a {$name}=\"x\" {$name}=\"y\" {$name}=' class='c' lang='e f'>x</p>"    => ['title', 'class', 'lang'],
                // ... or in the next value
                "<p title='a {$name}=' class='b {$name}=' lang='c d'>x</p>"                       => ['title', 'class', 'lang'],
                "<p title='a {$name}=' class=\"b {$name}=\" lang='c d'>x</p>"                     => ['title', 'class', 'lang'],
                "<p title='a {$name}=\"x y\"' class='b {$name}=' lang='c d'>x</p>"                => ['title', 'class', 'lang'],
                // ... or it is a real attribute behind these values
                "<p title='a {$name}=' class='b' {$name}='x y' lang='c' {$name}=\"x y\">x</p>"    => ['title', 'class', 'lang'],
                "<p title='a {$name}=\"x y\" b' {$name}='x y' class='b {$name}=' lang='c d'>x</p>" => ['title', 'class', 'lang'],
                "<p title=\"a {$name}='\" {$name}='x y' lang='c'>x</p>"                           => ['title', 'lang'],
                "<p title=\"a {$name}='\"{$name}='x y'{$name}='z'lang='c d'>x</p>"                => ['title', 'lang'],
            ] as $input => $expectedNames) {
                self::assertAttributeNames($expectedNames, $input);
                // the next tag starts without an open value
                $output = (new AntiXSS())->xss_clean("<b title='a {$name}='>x</b>" . $input);
                static::assertStringStartsWith("<b title='a ", $output);
                static::assertSame($expectedNames, \array_keys(self::attributes((string) \substr($output, (int) \strpos($output, '<p')))), $output);
            }
        }
    }

    public function testTextOfAnotherAttributeIsNotAPartOfTheLink()
    {
        foreach (['tel:1', 'foo', '#top', 'mailto:a@b.example', ''] as $url) {
            foreach (['data: lang=en id=evil z', 'see document. id=evil z', 'href=x window.open src=x data: id=evil'] as $text) {
                foreach (['"', '\''] as $quote) {
                    self::assertAttributeNames(['href', 'title', 'class'], "<a href=\"{$url}\" title={$quote}{$text}{$quote} class=\"b\">x</a>");
                    self::assertAttributeNames(['title', 'href', 'class'], "<a title={$quote}{$text}{$quote} href='{$url}' class='b'>x</a>");
                    self::assertAttributeNames(['title', 'class', 'rel'], "<a title='see href={$url}' class={$quote}{$text}{$quote} rel='x'>x</a>");
                    self::assertAttributeNames(['src', 'title', 'class'], "<img src=\"{$url}\" title={$quote}{$text}{$quote} class=\"b\">");
                }
            }
        }

        foreach ([
            '<a href="tel:1" title="see document.title">x</a>'            => '<a href="tel:1" title="see document.title">x</a>',
            '<a href="foo" title="1" lang="1">x</a>'                      => '<a href="foo" title="1" lang="1">x</a>',
            '<a href="foo" title="a" title="a">x</a>'                     => '<a href="foo" title="a" title="a">x</a>',
            '<a href="foo" title="a" title="a" b=;>x</a>'                 => '<a href="foo" title="a">x</a>',
            // the link itself is still checked, and only the link is changed
            '<a href="foo document.x" title="a" class="b">x</a>'          => '<a href="" title="a" class="b">x</a>',
            '<a href=\'foo data:x\' title="a" class="b">x</a>'            => '<a href="" title="a" class="b">x</a>',
            '<a title="a" href="javascript:alert(1)" class="b">x</a>'     => '<a title="a" href="" class="b">x</a>',
            '<img alt="data:" src="foo window.x" class="b">'              => '<img alt="data:" src="" class="b">',
        ] as $input => $expected) {
            static::assertSame($expected, (new AntiXSS())->xss_clean($input . self::FOUND), $input);
        }

        // a text that looks like an internal placeholder is not replaced by the value of another attribute
        foreach (["\u{FDD2}0\u{FDD2}", '&#xFDD2;0&#xFDD2;', '&amp;#xFDD2;0&amp;#xFDD2;', '%EF%B7%920%EF%B7%92'] as $placeholder) {
            $output = (new AntiXSS())->xss_clean('<a title="x id=evil" ' . $placeholder . ' href="foo">x</a>' . self::FOUND);
            static::assertSame(1, \substr_count($output, 'id=evil'), $output);
            static::assertSame('x id=evil', self::attributes($output)['title'], $output);
        }
    }

    public function testNamesOfTemplateLanguages()
    {
        foreach (['(title)', '[title]', 'title$', 'title)'] as $name) {
            $output = (new AntiXSS())->xss_clean('<p ' . $name . '="x&quot; class=&quot;evil" lang=en>x</p>' . self::FOUND);
            static::assertSame([$name, 'lang'], \array_keys(self::attributes($output)), $output);
        }

        // the text in the value of such a name is not taken for an attribute of the tag
        $output = (new AntiXSS())->xss_clean('<a x$="a title=\'b\' href=\'https://evil.example/\'" lang="en">x</a>' . self::FOUND);
        static::assertArrayNotHasKey('href', self::attributes($output), $output);
    }

    public function testUnquotedValuesOfNamesWithSpecialChars()
    {
        foreach (['a&b', 'a%b', '&b', '=b', 'a&#9;b', 'ab'] as $name) {
            foreach (['z', 'x/y=z'] as $value) {
                foreach (['', ' lang="en"', ' lang=e%20n'] as $attribute) {
                    foreach (['<p ' . $name . '={value}' . $attribute . '>', '<p' . $attribute . ' ' . $name . '={value}>'] as $tag) {
                        $output = (new AntiXSS())->xss_clean(\str_replace('{value}', $value . '&#32;class=evil', $tag) . self::FOUND);
                        $attributes = self::attributes($output);
                        static::assertCount($attribute === '' ? 1 : 2, $attributes, $output);
                        static::assertSame($value . ' class=evil', $attributes[$name] ?? null, $output);
                    }
                }

                // the quotes are not added in the middle of the value
                $output = (new AntiXSS())->xss_clean('<p ' . $name . '=' . $value . '&amp;t lang=e%20n>' . self::FOUND);
                static::assertSame('<p ' . $name . '="' . $value . '&amp;t" lang="e%20n">', $output);
            }
        }
    }

    public function testAQuoteBehindAnUnknownNameIsNotTheStartOfAnUnquotedValue()
    {
        // "a&#9;" is no name for the filter, so the "b=" is a part of a value that it does not know
        foreach (['"', '\''] as $quote) {
            $input = '<p a&#9;=' . $quote . 'x b=&#32;y class=evil' . $quote . ' lang=en>x</p>';
            $output = (new AntiXSS())->xss_clean($input);
            static::assertSame(['a&#9;', 'lang'], \array_keys(self::attributes($output)), $output);
        }
    }

    public function testEncodedCharsInAnUnquotedValue()
    {
        $separators = [
            '&#32;', '&#32', '&#x20;', '&#9;', '&Tab;', '&#10;', '&NewLine;', '&#12;', '&#160;', '&nbsp;', '&#x3000;', '&#x2003;',
            '%20', '%09', '%0a', '%2520', '&amp;#32;', '&amp;nbsp;', '\u0020', '&gt;', '&#62;', '%3E', '&#43;ACA-', '%2BACA-', '&#34;&#32;', '&#39;%20',
        ];

        foreach (['p', 'x-y'] as $tag) {
            foreach ($separators as $separator) {
                foreach (['title=x' . $separator . 'class=evil', 'title=x' . $separator . 'class&#61;evil', 'title=' . $separator . 'class=evil'] as $attribute) {
                    self::assertAttributeNames(['title', 'lang'], "<{$tag} {$attribute} lang=\"en\">x</{$tag}>");
                    self::assertAttributeNames(['id', 'title', 'lang'], "<{$tag} id=\"i\" {$attribute} lang='en'>x</{$tag}>");
                }
            }
        }

        // INFO: attributes without quotes are removed from these tags, if something else was found
        foreach (['a', 'img'] as $tag) {
            foreach ($separators as $separator) {
                $output = (new AntiXSS())->xss_clean("<{$tag} title=x{$separator}class=evil lang=\"en\">x</{$tag}>" . self::FOUND);
                static::assertSame([], \array_diff(\array_keys(self::attributes($output)), ['title', 'lang']), $output);
                static::assertArrayHasKey('lang', self::attributes($output), $output);
            }
        }
    }

    public function testEncodedQuotesInAQuotedValue()
    {
        $quotes = [
            '"'  => ['&quot;', '&quot', '&QUOT;', '&#34;', '&#34', '&#x22;', '&amp;quot;', '&amp;amp;#34;', '%22', '%2522', '%26quot;', '\u0022', '%u0022', '+ACI-', '&#43;ACI-'],
            '\'' => ['&apos;', '&#39;', '&#039;', '&#x27;', '&amp;#39;', '&amp;apos;', '%27', '%2527', '\u0027', '%u0027', '+ACc-', '&#43;ACc-'],
        ];

        foreach (['p', 'a', 'img'] as $tag) {
            foreach ($quotes as $quote => $encodedQuotes) {
                foreach ($encodedQuotes as $encoded) {
                    foreach ([
                        'x' . $encoded . ' class=' . $encoded . 'evil',
                        $encoded . ' class=evil ',
                        'x' . $encoded . '&gt;&lt;b class=' . $encoded . 'evil',
                        'x' . $encoded . "\n" . 'class=evil ' . $encoded . $encoded,
                    ] as $value) {
                        self::assertAttributeNames(['title', 'lang'], "<{$tag} title={$quote}{$value}{$quote} lang=\"en\">x</{$tag}>");
                        self::assertAttributeNames(['id', 'title', 'lang'], "<{$tag} id=\"i\" title={$quote}{$value}{$quote} lang='en'>x</{$tag}>");
                    }
                }
            }
        }
    }

    /**
     * A value with more chars than "pcre.backtrack_limit" is still found as a value.
     *
     * INFO: a pattern that was already compiled with the JIT in this process does not fail, so this needs a fresh process
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testLongValues()
    {
        $originalJit = \ini_get('pcre.jit');
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
        \ini_set('pcre.jit', '0');
        \ini_set('pcre.backtrack_limit', '50000');

        try {
            foreach (['"' => '&quot;', '\'' => '&#39;'] as $quote => $encoded) {
                $value = \str_repeat('ab ', 40000) . $encoded . ' class=' . $encoded . 'evil';
                $output = (new AntiXSS())->xss_clean('<p title=' . $quote . $value . $quote . ' lang=en>x</p>' . self::FOUND);
                $attributes = self::attributes($output);
                static::assertSame(['title', 'lang'], \array_keys($attributes));
                static::assertSame(\html_entity_decode($value, \ENT_QUOTES, 'UTF-8'), $attributes['title']);
            }
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }
    }

    public function testUtf7InAQuotedValueIsStillReported()
    {
        // the decoded text is a value, but it was encoded to hide a tag or an attribute
        foreach ([
            '<p title="+ACI- class=+ACI-evil">x</p>' => '<p title="&quot; class=&quot;evil">x</p>',
            '<p title=\'+ACc- a\'>x</p>'             => '<p title=\'&#039; a\'>x</p>',
            '<p title="+ADw-b">x</p>'                => '<p title="&lt;b">x</p>',
        ] as $input => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($input));
            static::assertTrue($antiXss->isXssFound(), $input);
        }

        // text behind a quoted value is decoded as before
        $antiXss = new AntiXSS();
        static::assertSame('<p title="a">b</p>', $antiXss->xss_clean('<p title="a">+ADw-script+AD4-1+ADw-/script+AD4-b</p>'));
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * If the text in front of a quoted value is removed, then the quotes are still the quotes of a value: otherwise a
     * ">" in the value ends the tag, and the rest of the text becomes html.
     */
    public function testRemovedTextKeepsTheNextQuotedValue()
    {
        $value = '"><b data-new=1>x"';
        foreach ([
            // the name and the "=" of the next attribute were removed, too
            '<p javascript:x title=' . $value . '>u</p>'                  => '<p  title=' . $value . '>u</p>',
            '<p javascript:x id=1 title=' . $value . '>u</p>'             => '<p  title=' . $value . '>u</p>',
            '<p lang=a,vbscript:x title=' . $value . '>u</p>'             => '<p lang=a, title=' . $value . '>u</p>',
            "<p view-source:x\ntitle = '><b data-new=1>x'>u</p>"          => "<p \ntitle = '><b data-new=1>x'>u</p>",
            // the whole value was removed
            '<p lang=javascript:x title=' . $value . '>u</p>'             => '<p lang title=' . $value . '>u</p>',
            '<p lang=document.cookie title=' . $value . '>u</p>'          => '<p lang title=' . $value . '>u</p>',
            '<p lang=onclick=x title=' . $value . '>u</p>'                => '<p lang title=' . $value . '>u</p>',
            '<p lang=style= title=' . $value . '>u</p>'                   => '<p lang title=' . $value . '>u</p>',
            '<p lang=</script title=' . $value . '>u</p>'                 => '<p lang title=' . $value . '>u</p>',
            '<img alt=%00 title=' . $value . '>' . self::FOUND            => '<img  title=' . $value . '>',
            // the whole name was removed
            '<p document.cookie=' . $value . '>u</p>'                     => '<p data-removed=' . $value . '>u</p>',
            '<p lang="de" javascript:x=' . $value . '>u</p>'              => '<p lang="de" data-removed=' . $value . '>u</p>',
            '<p lang=javascript :x=' . $value . '>u</p>'                  => '<p lang =' . $value . '>u</p>',
            // end tags have attributes, too
            '<p>u</p javascript:x title=' . $value . '>'                  => '<p>u</p  title=' . $value . '>',
        ] as $input => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($input), $input);
            static::assertTrue($antiXss->isXssFound(), $input);
            static::assertSame($expected, (new AntiXSS())->xss_clean($expected), $input);
        }

        // a harmless attribute without a value is not changed, if there is nothing to remove
        $antiXss = new AntiXSS();
        static::assertSame('<p lang= title="a">b</p>', $antiXss->xss_clean('<p lang= title="a">b</p>'));
        static::assertFalse($antiXss->isXssFound());

        // text is not changed
        static::assertSame(
            'a = b = "c" <p title="a = b = \'c\'">a = b = "c", = "d"</p>',
            (new AntiXSS())->xss_clean('a = b = "c" <p title="a = b = \'c\'">a = b = "c", = "d"</p>' . self::FOUND)
        );
    }

    /**
     * Every removed text at every place in front of the quoted value, also with another replacement.
     */
    public function testRemovedTextNeverEndsTheTag()
    {
        $texts = [
            'javascript:x', 'JavaScript:', 'j&#97;vascript:x', 'javascript :x', 'jar:x', 'applescript:x', 'vbscript:x',
            'vbs:x', 'wscript:x', 'jscript:x', 'behavior:x', 'mocha:x', 'livescript:x', 'view-source:x',
            'document.cookie', '(document).cookie', 'document.write', '.parentNode', '.innerHTML', '.appendChild',
            '-moz-binding', 'window.location', 'expression(', '&lt;script&gt;', 'style=', 'style=x', 'onclick=',
            'onclick=x', 'formaction=x', 'xlink:href=x', 'xlink:href=javascript:x', 'srcdoc=', 'srcdoc=x', '</script',
        ];
        $prefixes = ['', 'id="i" ', 'lang=', 'lang= ', 'lang=a,', 'lang=[', 'lang=a ', 'lang="a" ', "lang\n=\n"];
        $suffixes = [' title=', ' id=1 title=', "\n\ttitle = ", '=', " id='1' title="];

        $count = 0;
        foreach (['', '[removed]'] as $replacement) {
            $antiXss = (new AntiXSS())->setReplacement($replacement);
            foreach ($texts as $text) {
                foreach ($prefixes as $prefix) {
                    foreach ($suffixes as $suffix) {
                        foreach (['"', '\''] as $quote) {
                            $value = $quote . '><b data-new=1>x' . $quote;
                            $input = '<p ' . $prefix . $text . $suffix . $value . '>u</p>';

                            // the quote is already a part of an unquoted value in the input, e.g. 'style= title="...'
                            if (!\in_array('><b data-new=1>x', self::attributes($input), true)) {
                                continue;
                            }

                            $output = $antiXss->xss_clean($input);

                            $attributes = self::attributes($output);
                            static::assertContains('><b data-new=1>x', $attributes, $input . ' => ' . $output);
                            static::assertArrayNotHasKey('data-new', $attributes, $input . ' => ' . $output);
                            static::assertStringEndsWith($value . '>u</p>', $output, $input);
                            ++$count;
                        }
                    }
                }
            }
        }
        static::assertGreaterThan(5000, $count);
    }

    /**
     * The browser reads almost every char as a part of a name, so these names must also be found behind a removed text.
     */
    public function testRemovedTextKeepsTheNextQuotedValueOfAnUnusualName()
    {
        $texts = ['javascript:x', 'document.cookie', '.innerHTML', '&lt;script&gt;', 'style=', 'onclick=x', 'xlink:href=x', '</script'];
        $names = ['=title', '=ti=tle', 'ti\'tle', 'ti"tle', 't`x', 'é', '=é', 'a<b', 'a&b', '@x', 'x.y', '{x}', '[x]', 'x:y', '1', '-'];

        $count = 0;
        foreach ($texts as $text) {
            foreach (['', 'lang=', 'lang= ', 'lang=a,', 'lang="a" '] as $prefix) {
                foreach ($names as $name) {
                    foreach ([' ', "\n\t", ' id=1 '] as $whitespace) {
                        foreach (['"', '\''] as $quote) {
                            $value = $quote . '><b data-new=1>x' . $quote;
                            $input = '<p ' . $prefix . $text . $whitespace . $name . '=' . $value . '>u</p>';
                            if (!\in_array('><b data-new=1>x', self::attributes($input), true)) {
                                continue;
                            }

                            $output = (new AntiXSS())->xss_clean($input);
                            static::assertContains('><b data-new=1>x', self::attributes($output), $input . ' => ' . $output);
                            static::assertStringEndsWith($value . '>u</p>', $output, $input);
                            ++$count;
                        }
                    }
                }
            }
        }
        static::assertGreaterThan(2000, $count);
    }

    public function testRepairOfAttributes()
    {
        $method = new \ReflectionMethod(AntiXSS::class, '_repair_attributes');
        if (\PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        foreach ([
            // without a value
            '<p a= b="c">'                       => '<p a b="c">',
            "<p a\t=\n b\f=\r 'c'>"              => "<p a\t\n b\f=\r 'c'>",
            '<p a= b= c="d" e= f=\'g\'>'         => '<p a= b= c="d" e f=\'g\'>',
            '<p a= =b="c">'                      => '<p a b="c">',
            '<p a= b\'c"d="e">'                  => '<p a b\'c"d="e">',
            '<p a= b="">'                        => '<p a b="">',
            '<p a= = "b">'                       => '<p a data-removed= "b">',
            '<p id=1 a= b="c">'                  => '<p id=1 a b="c">',
            '<p id a= b="c">'                    => '<p id a b="c">',
            '<p id="1"a= b="c">'                 => '<p id="1"a b="c">',
            '<p id=""a= b="c">'                  => '<p id=""a b="c">',
            '<p/a= b="c">'                       => '<p/a b="c">',
            '<p / /a= b="c">'                    => '<p / /a b="c">',
            // without a name
            '<p ="a">'                           => '<p data-removed="a">',
            "<p = \n'a'>"                        => "<p data-removed= \n'a'>",
            '<p ="">'                            => '<p data-removed="">',
            '<p /="a">'                          => '<p /data-removed="a">',
            '<p id="1"="a">'                     => '<p id="1"data-removed="a">',
            '<p ="a"=\'b\' c= d="e" ="f">'       => '<p data-removed="a"data-removed=\'b\' c d="e" data-removed="f">',
            '<p a= ="b">'                        => '<p a data-removed="b">',
            // tags
            '<P A= B="c">'                       => '<P A B="c">',
            '</p a= b="c">'                      => '</p a b="c">',
            '</P a= b="c">'                      => '</P a b="c">',
            '<x-y a= b="c">'                     => '<x-y a b="c">',
            '<_ a= b="c"><: a= b="c">'           => '<_ a b="c"><: a b="c">',
            '<é a= b="c">'                       => '<é a b="c">',
            '<b<p a= b="c">'                     => '<b<p a b="c">',
            '<i>a</i><p a= b="c">d<p ="e">'      => '<i>a</i><p a b="c">d<p data-removed="e">',
            '<p a="<b c= d=\'e\'" f= g="h">'     => '<p a="<b c d=\'e\'" f g="h">',
            '<p a= b="c'                         => '<p a b="c',
            // text
            'a= b="c" ="d"'                      => 'a= b="c" ="d"',
            '<p>a= b="c" ="d"</p>'               => '<p>a= b="c" ="d"</p>',
            '<p a=b>c= d="e" ="f"'               => '<p a=b>c= d="e" ="f"',
            '<p a=>c= d="e"'                     => '<p a=>c= d="e"',
            '<1 a= b="c">'                       => '<1 a= b="c">',
            '< p a= b="c">'                      => '< p a= b="c">',
            '</ p a= b="c">'                     => '</ p a= b="c">',
            '<//p a= b="c">'                     => '<//p a= b="c">',
            '<! a= b="c">'                       => '<! a= b="c">',
            '<'                                  => '<',
            'a= b="c" <'                         => 'a= b="c" <',
            'a= b="c" </'                        => 'a= b="c" </',
            'a= b="c" <p a ='                    => 'a= b="c" <p a =',
            // values
            '<p a="b= c=" d="e">'                => '<p a="b= c=" d="e">',
            '<p a=\'b= c="d" ="e"\' f= g="h">'   => '<p a=\'b= c="d" ="e"\' f g="h">',
            '<p a=b= c="d">'                     => '<p a=b= c="d">',
            '<p a=b/c= d="e">'                   => '<p a=b/c= d="e">',
            '<p a=b="c" d="e">'                  => '<p a=b="c" d="e">',
            '<p a= b c="d">'                     => '<p a= b c="d">',
            '<p a= ==b="c">'                     => '<p a= ==b="c">',
            '<p a= b=c d="e">'                   => '<p a= b=c d="e">',
            // INFO: "='a" could also be a name, but not if the name in front of the "=" was removed
            '<p =\'a="b"\'>'                     => '<p data-removed=\'a="b"\'>',
            '<p =\'a\'="b">'                     => '<p data-removed=\'a\'data-removed="b">',
        ] as $input => $expected) {
            static::assertSame($expected, $method->invoke(new AntiXSS(), $input), $input);

            // ... also if something else must be repaired
            if (\substr($input, -1) === '>') {
                static::assertSame($expected . '<i a b="c">', $method->invoke(new AntiXSS(), $input . '<i a= b="c">'), $input);
            }
        }

        // text is also not changed between many tags
        $html = \str_repeat('<p title="a" lang=b id>a= b="c" ="d"</p>', 2000);
        static::assertSame($html . '<i a b="c">', $method->invoke(new AntiXSS(), $html . '<i a= b="c">'));
    }

    /**
     * An open tag at the end of the text is no reason for a warning or a deprecation (e.g. "ord()" of an empty string).
     */
    public function testRepairOfAttributesInFrontOfAnOpenTag()
    {
        \set_error_handler(static function (int $severity, string $message): bool {
            throw new \ErrorException($message, 0, $severity);
        });

        try {
            foreach (['<', '</', '<p', '</p', '<p ', '<p a', '<p a=', '<p a= ', '<p a="', '<p =', '<p ="', '<p a= b=', '<p a= ='] as $end) {
                static::assertStringStartsWith('<p lang title="a">b</p>', (new AntiXSS())->xss_clean('<p lang=document.cookie title="a">b</p>' . $end), $end);
            }
        } finally {
            \restore_error_handler();
        }
    }

    /**
     * If too many possible tags must be read, then everything that looks like an attribute without a value or without a
     * name is repaired, also in the text: the quoted value stays a value, in linear time.
     */
    public function testTooManyPossibleTagsRepairEveryAttribute()
    {
        // every "<b" can start a tag, and the unquoted value of each of them ends at the end of the text
        $tags = '<p x=' . \str_repeat('<b/y=', 40000);
        $value = '"><b data-new=1>x"';

        $method = new \ReflectionMethod(AntiXSS::class, '_repair_attributes');
        if (\PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        foreach ([
            // only the tags are repaired
            ''    => ['a= b="c" <p lang title=' . $value . '>', 'a= b="c" <p data-removed=' . $value . '>'],
            // too many tags: the text is repaired, too
            $tags => ['a b="c" <p lang title=' . $value . '>', 'a b="c" <p data-removed=' . $value . '>'],
        ] as $before => $expected) {
            foreach (['<p lang= title=' . $value . '>', '<p =' . $value . '>'] as $i => $tag) {
                $start = \microtime(true);
                $output = $method->invoke(new AntiXSS(), $before . ' a= b="c" ' . $tag);
                static::assertLessThan(5.0, \microtime(true) - $start);
                static::assertSame($before . ' ' . $expected[$i], $output);
            }
        }

        // the next name can start with a "="
        static::assertSame($tags . '> <p lang a=' . $value . '>', $method->invoke(new AntiXSS(), $tags . '> <p lang= =a=' . $value . '>'));

        // names are not repaired in the first steps
        static::assertSame($tags . '> ="a" <p lang title="b">', $method->invoke(new AntiXSS(), $tags . '> ="a" <p lang= title="b">', false));

        foreach (['lang=document.cookie title=', 'document.cookie='] as $removed) {
            $output = (new AntiXSS())->xss_clean($tags . ' <p ' . $removed . $value . '>u</p>');
            $attributes = self::attributes($output);
            static::assertContains('><b data-new=1>x', $attributes, $removed);
            static::assertArrayNotHasKey('data-new', $attributes, $removed);
            static::assertStringEndsWith($value . '>u</p>', $output);
        }
    }

    /**
     * The text of a kept block is not repaired.
     */
    public function testKeptPreAndCodeBlocksAreNotRepaired()
    {
        foreach (['', '<p x=' . \str_repeat('<b/y=', 40000)] as $tags) {
            foreach (['pre', 'code'] as $name) {
                $block = '<' . $name . '>a= b="c" ="d" <i title="e">f= g="h"</i></' . $name . '>';

                $antiXss = (new AntiXSS())->setKeepPreAndCodeTagContent(true);
                $output = $antiXss->xss_clean($block . '<p lang=document.cookie title="><b>x">u</p>' . $tags);
                static::assertStringStartsWith($block . '<p lang title="><b>x">u</p>', $output);
                static::assertTrue($antiXss->isXssFound());
            }
        }
    }

    /**
     * A long whitespace in or behind a removed text is read once, and not again for every char of it.
     *
     * INFO: this needs a fresh process, because PHP caches the patterns that were compiled with the JIT
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testLongWhitespaceNeedsLinearRuntimeWithoutPcreJit()
    {
        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');

        try {
            $whitespace = \str_repeat(' ', 150000);
            foreach ([
                '<p javascript:x' . $whitespace . 'y>u</p>'         => 'u</p>',
                '<p javascript:x' . $whitespace . 'title="a">u</p>' => 'title="a">u</p>',
                '<p lang=document.cookie' . $whitespace . 'y>u</p>' => 'y>u</p>',
                '<p document.cookie=' . $whitespace . '"a">u</p>'   => '"a">u</p>',
                '<p style=' . $whitespace . 'title="a">u</p>'       => '<p >u</p>', // the browser reads 'title="a"' as value
            ] as $input => $end) {
                $start = \microtime(true);
                $output = (new AntiXSS())->xss_clean($input);
                static::assertLessThan(5.0, \microtime(true) - $start, $end);
                static::assertStringEndsWith($end, $output);
            }
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
        }
    }

    /**
     * Many values that must be quoted / escaped need linear runtime.
     */
    public function testManyValuesNeedLinearRuntime()
    {
        foreach ([
            'unquoted' => 'a%d=x&#32;y ',
            'quoted'   => 'a%d="x&quot; y" ',
            'style'    => 'a%d="a style=" class="b" ',
            'action'   => 'a%d="a formaction=" class="b" ',
            'no value' => 'a%d=document.cookie class="b" ',
            'no name'  => 'document.cookie="%d" ',
            'next'     => 'javascript:x a%d="b" ',
        ] as $name => $attribute) {
            $attributes = '';
            for ($i = 0; $i < 1000; ++$i) {
                $attributes .= \sprintf($attribute, $i);
            }

            $start = \microtime(true);
            $output = (new AntiXSS())->xss_clean('<p ' . $attributes . '>' . self::FOUND);
            static::assertLessThan(10.0, \microtime(true) - $start, $name);
            static::assertStringEndsWith('>', $output);
        }
    }

    /**
     * A name without a value is read once, and not again for every char of it.
     *
     * INFO: this needs a fresh process, see "testLongValues()"
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testLongNamesNeedLinearRuntimeWithoutPcreJit()
    {
        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');

        try {
            foreach (['x', '&'] as $char) {
                $start = \microtime(true);
                $output = (new AntiXSS())->xss_clean('<a ' . \str_repeat($char, 150000) . ' title="a" href="foo">x</a>');
                static::assertLessThan(5.0, \microtime(true) - $start, $char);
                static::assertStringEndsWith(' title="a" href="foo">x</a>', $output);
            }
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
        }
    }
}
