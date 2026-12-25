<?php

declare(strict_types=1);

use voku\helper\AntiXSS;

/**
 * If a text is removed, then the quoted value behind it must stay a value, otherwise the text of it becomes html.
 *
 * INFO: a ">" in a quoted value always ends "<a>", "<img>", "<audio>", "<video>" and "<source>" in 4.1.x (fixed in 4.2).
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
            '<p lang=%00 title=' . $value . '>u</p>' . self::FOUND        => '<p lang title=' . $value . '>u</p>',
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
     * Many attributes that must be repaired need linear runtime.
     */
    public function testManyRepairsNeedLinearRuntime()
    {
        foreach ([
            'no value' => 'a%d=document.cookie class="b" ',
            'no name'  => 'document.cookie="%d" ',
            'next'     => 'javascript:x a%d="b" ',
        ] as $name => $attribute) {
            $attributes = '';
            for ($i = 0; $i < 1000; ++$i) {
                $attributes .= \sprintf($attribute, $i);
            }

            $start = \microtime(true);
            $output = (new AntiXSS())->xss_clean('<p ' . $attributes . '>');
            static::assertLessThan(10.0, \microtime(true) - $start, $name);
            static::assertStringEndsWith('>', $output);
        }
    }
}
