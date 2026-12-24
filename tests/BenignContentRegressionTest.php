<?php

declare(strict_types=1);

use voku\helper\AntiXSS;

require_once __DIR__ . '/fuzz/FuzzSupport.php';

/**
 * Harmless real-world content must stay unchanged and must not be reported as XSS.
 *
 * Every case here behaved like this in 4.1.46 (except where noted). Two of the 4.1.47 security fixes broke some of them:
 * - the namespace-prefix rule ("<x:script>") also encoded Office HTML like "<o:Title>", "<x:Selected/>",
 *   "<x:Header>" (XML names are case-sensitive and end at a non-name char, so these are no XHTML elements)
 * - the ISO-2022-JP rule treated every ESC byte as XSS, also ANSI color codes in log output
 *
 * @internal
 */
final class BenignContentRegressionTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @return array<string, array{0: string}>
     */
    public static function benignProvider(): array
    {
        return [
            // HTML exported / pasted from Microsoft Word and Excel
            'word paragraph'        => ['<p class="MsoNormal">Hello<o:p></o:p></p>'],
            'word properties'       => ['<o:DocumentProperties><o:Author>Jane</o:Author><o:Title>Report</o:Title><o:Pages>1</o:Pages></o:DocumentProperties>'],
            'word document'         => ['<w:WordDocument><w:View>Normal</w:View><w:Zoom>0</w:Zoom><w:TrackMoves/></w:WordDocument>'],
            'word styles'           => ['<w:LatentStyles DefLockedState="false"><w:LsdException Locked="false" Name="Normal"/></w:LatentStyles>'],
            'word smart tags'       => ['<st1:place w:st="on"><st1:City w:st="on">Berlin</st1:City></st1:place>'],
            'excel options'         => ['<x:WorksheetOptions><x:Selected/><x:Panes><x:Pane><x:Number>3</x:Number></x:Pane></x:Panes></x:WorksheetOptions>'],
            'excel worksheet'       => ['<x:ExcelWorksheet><x:Name>Sheet1</x:Name><x:WorksheetSource HRef="sheet001.htm"/></x:ExcelWorksheet>'],
            'excel formatting'      => ['<x:FormulaHidden/><x:Formatting/><x:Header>Top</x:Header>'],
            'office smart tag type' => ['<o:SmartTagType name="Script"/>'],
            'namespaced text'       => ['Use the tags <ns:selection> and <app:format> for this.'],
            // log output with ANSI colors
            'ansi colors'           => ["\x1B[32mOK\x1B[0m build finished"],
            // ordinary text
            'numeric references'    => ['Copyright &#169 2026, em dash &#8212 here, &#x2014 there'],
            'entity colon prose'    => ['JavaScript&#58; The Good Parts'],
            'title'                 => ['JavaScript: The Good Parts'],
            'title, one word'       => ["JavaScript: Basics\n"],
            'title, umlaut'         => ['JavaScript: Einführung in Klassen'],
            'title, no upper case'  => ['JavaScript: 教程'],
            'title, digits'         => ['JavaScript: 3 ways to loop'],
            'title, part'           => ['JavaScript: Part 2'],
            'title, "in"'           => ['JavaScript: Strings in Depth'],
            'title, "new"'          => ['JavaScript: what is new'],
            'title, "let"'          => ['JavaScript: let us go'],
            'title, two lines'      => ["JavaScript: The Good Parts\nby Douglas Crockford"],
            'word in a sentence'    => ['Languages: PHP, but not javascript: sorry'],
            'title, no script'      => ['Mocha: tests'],
            'title, punctuation'    => ['JavaScript: The Definitive Guide, 7th Edition!'],
            'title, "&"'            => ['JavaScript: Tips & Tricks'],
            'title, "\''            => ["JavaScript: What's new"],
            'title and html'        => ['JavaScript: The Good Parts<br>by me'],
            'title in a list'       => ['<ul><li>JavaScript: basics</li><li>JavaScript: Basics</li><li>jar: honey</li></ul>'],
            'title in a paragraph'  => ["<p>\n  I like HTML, CSS &amp; JavaScript: it's great (and fun), ES6/ES7 too.\n</p>"],
            'title behind ";"'      => ['<p>Languages: PHP; JavaScript: basics; Mocha: tests</p>'],
            'title and "="'         => ['<p>JavaScript: a = b</p>'],
            'title before a tag'    => ['I like JavaScript: basics <b>x</b> and VBScript: basics'],
            'label'                 => ['<dt><b>JavaScript:</b></dt><dd>x</dd>'],
            'title in attributes'   => ['<a href="/js" title="JavaScript: The Good Parts">x</a><img src="a.png" alt=\'Learn JavaScript: basics\'>'],
            'no script in attribute' => ['<p title="Mocha: tests" lang="en">Human behavior: a study</p>'],
            'e-mail in brackets'    => ['Write to <info@example.com> or <sales@example.org>'],
            'words with on'         => ['The onboarding is online only once: onset=early, oncall=yes'],
            'percent signs'         => ['Discount 10%0 off? No: 10% off, 100%25 sure, %0d%0a done'],
            'nested quotes'         => ['<p title=\'He said "hi"\'>Quote</p> and <span title="it\'s">x</span>'],
            'template'              => ['<template id="row"><td>cell</td></template>'],
            'nested templates'      => ['<template>a<template>b</template >c</template> <TEMPLATE/>d</TEMPLATE>'],
            'template behind html'  => ['<p title=\'"\' lang=en>1 < 2</p><img src="a.png" alt="a > b"><template title="a > b">x</template>'],
            'template name'         => ['<template-row>x <templates>y'],
            'text-only tags'        => ['<xmp><i></xmp><noembed><template></noembed ><noframes>x</NOFRAMES a><template>x</template>'],
            'install in a name'     => ['<installer id="x">x</installer> <install-steps>y</install-steps>'],
            // "on" in names and values that are no event handler attributes (see "EventHandlerAttributeTest")
            'event word in title'   => ['<p title="onreading mode">Read</p>'],
            'url with on params'    => ['<a href="https://example.com/?online=1&amp;onboarding=2">x</a>'],
            'svelte syntax'         => ['<div on:click="save">Save</div>'],
            'vue syntax'            => ['<div v-on:click="save" @click="save">Save</div>'],
            'xml config'            => ['<config><option name="online" value="on"/></config>'],
            'xml on elements'       => ['<onboarding><online>yes</online></onboarding>'],
            'log line'              => ['2026-11-19 ERROR handler onfoo=null failed (retry on=3)'],
            'json'                  => ['{"online":true,"onboarding":"done","onfoo":"x"}'],
            'email text'            => ["Hi,\nplease switch onboarding=on before Monday.\n> quoted: onfoo=1\nThanks"],
            'markdown code'         => ['Set `onfoo=1` and <kbd>on</kbd> to enable it.'],
            'on with digits'        => ['<my-el on1="x" on-x="y">z</my-el>'],
            // before 4.1.50, the event name after the "-" was removed
            'custom data attributes' => ['<div data-onupdate="manual" data-ontext="label" data-onclick="example">Example</div>'],
            'aria attribute'        => ['<div aria-onfocus-hint="x" class="onboarding">x</div>'],
            // found by the harmless inputs of "FuzzTest": a longer tag name that only starts with an evil tag name
            // (e.g. "head", "meta", "style", "base") was encoded, if the tag had an attribute or a "/"
            'html5 header'          => ['<header class="site"><h1>Title</h1></header><header id="x"/>'],
            'custom elements'       => ['<metadata-list id="m"><styled-text class="x">y</styled-text></metadata-list> <baseline data-x="1">z</baseline> <headline-box a="b">c</headline-box>'],
            // a "<" + whitespace is text: it was encoded and reported, also the tags behind it were encoded, and then
            // the zero width joiners (emoji, Indic scripts) were removed and the entities were decoded
            'less-than as text'     => ['a < (b), if a < b && c, 1 < 2.'],
            'less-than in html'     => ['<p>1 < 2</p><b>x</b>'],
            'encoded less-than'     => ["if a &lt; b &amp;&amp; c, x &lt; \u{1F469}\u{200D}\u{1F4BB} or \u{915}\u{94D}\u{200D}\u{937}"],
            'less-than in value'    => ['<p role="&lt; (see below)">x</p>'],
            // a ">" in a quoted value ended "<a>" / "<img>" / "<audio>" / "<video>" / "<source>" before, e.g. this
            // was changed to '<img src="a.png" > b">' and reported
            'greater-than in img'   => ['<img src="a.png" alt="a > b"> <img src="b.png" alt=\'if (a > 0)\' title="x" />'],
            'greater-than in link'  => ['<a href="https://example.com/?q=a>b" title="x > y">link</a> <a title=">" href="/p">y</a>'],
            // an event name in the text was removed, if there was any ">" behind it in the whole string (e.g. of a
            // later tag), not only if the name was in a tag (test cases from the "a-sadr/anti-xss" fork)
            'event word before tag' => ['<p>onend</p> onend <p>onend</p>'],
            'event word in list'    => ['<ul><li>onend</li></ul>'],
            'event word in prose'   => ['Click it (the onclick handler runs) <b>now</b>'],
            'event word and code'   => ['Elements that support the onload event handler: <code>img</code>, <code>body</code>'],
        ];
    }

    /**
     * @dataProvider benignProvider
     *
     * @param string $html
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('benignProvider')]
    public function testBenignContentIsUnchanged($html)
    {
        $antiXss = new AntiXSS();

        static::assertSame($html, $antiXss->xss_clean($html));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testEventNamesInATagOrAtTheEndAreStillRemoved()
    {
        foreach (
            [
                // in a tag (the next "<" / ">" behind the name is a ">"), also without a value
                '<img src=x onerror>'                     => '<img >',
                '<x onclick >'                            => '<x  >',
                'text onclick > more'                     => 'text  > more',
                'onclickonclick>'                         => '>',
                '<b onclick title="a<b">x</b>'            => '<b  title="a&lt;b">x</b>',
                // a quoted value can be an event name in other XML dialects (e.g. WML "<onevent type="ontimer">" or
                // XLink 'xlink:actuate="onLoad"'), so it's still removed
                '<img src="a.png" alt="onerror">'         => '<img src="a.png" alt="">',
                // at the end of the string, the application could add an "=" (e.g. in a tag of a template)
                '<p>x</p> onclick'                        => '<p>x</p> ',
                // with an "=" or "(...)" behind it
                '<p>x</p> onclick=alert(1) <b>y</b>'      => '<p>x</p> =alert&#40;1&#41; <b>y</b>',
                '<p>x</p> onclick(alert(1)) <b>y</b>'     => '<p>x</p> (alert&#40;1&#41;) <b>y</b>',
            ] as $html => $expected
        ) {
            $antiXss = new AntiXSS();

            static::assertSame($expected, $antiXss->xss_clean($html), $html);
            static::assertTrue($antiXss->isXssFound(), $html);
        }
    }

    public function testRealXhtmlElementsWithPrefixAreStillEncoded()
    {
        foreach (['<x:script>alert(1)</x:script>', '<xhtml:iframe src="//evil.example"></xhtml:iframe>', '<x:style>body{}</x:style>'] as $html) {
            $antiXss = new AntiXSS();
            $output = $antiXss->xss_clean($html);

            static::assertTrue($antiXss->isXssFound(), $html);
            static::assertFalse(\strpos($output, '<x:') !== false || \strpos($output, '<xhtml:') !== false, $html . ' -> ' . $output);
        }
    }

    public function testEvilTagsAreStillEncodedNextToTheseRules()
    {
        $antiXss = new AntiXSS();
        foreach (
            [
                // the evil tag name itself, with an attribute, "/" or another char than a name char behind it
                '<script a>alert(1)</script>', '<SCRIPT a>alert(1)</SCRIPT>', '<script/src=//example.com/x.js>',
                "<script\vsrc=//example.com/x.js>", '<x:script a>alert(1)</x:script>', '<iframe src=//example.com>',
                '<xml:namespace prefix="t">',
                // a "<" + whitespace in front of an evil tag
                '< script>alert(1)</script>', 'a < <script>alert(1)</script>', '< <img src=x onerror=alert(1)>',
            ] as $html
        ) {
            $output = $antiXss->xss_clean($html);

            static::assertTrue($antiXss->isXssFound(), $html);
            static::assertSame([], \voku\tests\fuzz\FuzzSupport::problems($output), $html . ' -> ' . $output);
        }
    }

    public function testAttacksNextToAGreaterThanInAQuotedValueAreRemoved()
    {
        foreach (
            [
                '<a title="1 > 0" href="javascript:alert(1)">x</a>'                    => '<a title="1 > 0" href="">x</a>',
                '<img alt="a > b" src="javascript:alert(1)">'                         => '<img alt="a > b" src="">',
                '<img alt="a > b" onerror="alert(1)" src=x>'                          => '<img alt="a > b" >',
                '<img src="a.png" alt=\'a > b\' onerror=alert(1) />'                    => '<img src="a.png" alt=\'a > b\' />',
                '<a href="#" title="<img src=x onerror=alert(1)>">x</a>'              => '<a href="#" title="&lt;img >">x</a>',
                // a quote only starts a value behind the "=": here the tag ends at the first ">" for the browser, too
                '<a title=x>y href="javascript:alert(1)">z</a>'                       => '<a title=x>y href="(1)">z</a>',
                '<a title=x"y>z" href="javascript:alert(1)">z</a>'                    => '<a >z" href="">z</a>',
                // an attribute name can start with "<": the tag ends behind it
                '<img <svg=""> src="x">'                                              => '<img svg=""> src="x">',
            ] as $html => $expected
        ) {
            $antiXss = new AntiXSS();
            $output = $antiXss->xss_clean($html);

            static::assertSame($expected, $output, $html);
            static::assertSame([], \voku\tests\fuzz\FuzzSupport::problems($output), $html . ' -> ' . $output);
            if ($html !== '<img <svg=""> src="x">') {
                static::assertTrue($antiXss->isXssFound(), $html);
            }
        }
    }

    public function testAnEmptyArrayIsNotReported()
    {
        $antiXss = new AntiXSS();

        static::assertNull($antiXss->isXssFound());
        static::assertSame([], $antiXss->xss_clean([]));
        static::assertFalse($antiXss->isXssFound());
        static::assertSame(['a' => [], 'b' => 'x'], $antiXss->xss_clean(['a' => [], 'b' => 'x']));
        static::assertFalse($antiXss->isXssFound());
        static::assertSame(['<b >x</b>', []], $antiXss->xss_clean(['<b onclick=alert(1)>x</b>', []]));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testIso2022JpEscapeSequencesAreStillReported()
    {
        foreach (["<scr\x1B(Bipt>", "<scr\x1B(Jipt>", "<scr\x1B\$Bipt>", "<scr\x1B\$@ipt>"] as $html) {
            $antiXss = new AntiXSS();
            $output = $antiXss->xss_clean($html);

            static::assertTrue($antiXss->isXssFound(), \bin2hex($html));
            static::assertFalse(\strpos($output, "\x1B") !== false, \bin2hex($html));
        }
    }
}
