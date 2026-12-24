<?php

declare(strict_types=1);

use voku\helper\AntiXSS;

/**
 * Class SanitizerSuitesTest
 *
 * The html from the test suites of three HTML sanitizers in Java and .NET, see "fixtures/sanitizer_suites/README.md".
 *
 * These sanitizers work with a list of allowed tags and attributes, so their expected results can not be used here.
 * Every case is "[input, output]" with the output of this library, or "null" if the input is not changed. If an output
 * is safe can only be decided by a browser: "browser/sanitizer-suites.php" checks all of them in Chromium, Firefox and
 * WebKit.
 *
 * Regenerate the outputs (only for intended changes): ANTI_XSS_UPDATE_CORPUS=1 php vendor/bin/phpunit tests/SanitizerSuitesTest.php
 *
 * @internal
 */
final class SanitizerSuitesTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @dataProvider suiteProvider
     *
     * @param string $file
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('suiteProvider')]
    public function testSuite(string $file)
    {
        $update = \getenv('ANTI_XSS_UPDATE_CORPUS') === '1';
        $antiXss = new AntiXSS();
        $lines = [];

        $tests = \json_decode((string) \file_get_contents($file), true);
        static::assertNotEmpty($tests);
        foreach ($tests as $test => $cases) {
            static::assertNotEmpty($cases, $test);
            $linesTest = [];
            foreach ($cases as $i => list($input, $expected)) {
                $message = $test . ' #' . $i . ': ' . $input;
                $output = $antiXss->xss_clean($input);

                // every change is reported, and the result is final
                static::assertTrue($output === $input || $antiXss->isXssFound() === true, $message);
                static::assertSame($output, $antiXss->xss_clean($output), $message);

                if ($update) {
                    $expected = $output === $input ? null : $output;
                }
                static::assertSame($expected ?? $input, $output, $message);

                $linesTest[] = '    ' . \json_encode([$input, $expected], \JSON_UNESCAPED_SLASHES);
            }
            $lines[] = '  ' . \json_encode($test) . ": [\n" . \implode(",\n", $linesTest) . "\n  ]";
        }

        if ($update) {
            \file_put_contents($file, "{\n" . \implode(",\n", $lines) . "\n}\n");
        }
    }

    /**
     * The tests of the java-html-sanitizer build long inputs from a repeated part ("HtmlSanitizerTest").
     */
    public function testRepeatedHtml()
    {
        $tests = [
            ['', '<unknown><image>', ''],
            ['', '<div>', ''],
            ['', '<foo>', '<tr></tr><ol>'],
            ['<ul>', '<li>', ''],
            ['<foo>', '<form></form>', ''],
            ['<foo>', '<tr></tr><ol>', ''],
            ['', '<table><div>', ''],
            ['', '<template>', ''],
            ['', '<svg></svg>', ''],
            ['<svg>', '<math>', '<li>'],
            ['<svg>', 'x</i>', ''],
            ['<svg><foreignObject>', 'x<br>', ''],
            ['', '<svg><foo></foo><br>', '<svg><br>'],
            ['<table><svg><foreignObject><input', ' a=b', '>'],
            ['<style>', '<b<b', '<i></style>'],
        ];
        foreach ($tests as list($before, $part, $after)) {
            $message = 'testing: ' . $before . $part . $after;

            $durations = [];
            foreach ([25000, 100000] as $length) {
                $input = $before . \str_repeat($part, (int) \ceil($length / \strlen($part))) . $after;

                $start = \microtime(true);
                $output = (new AntiXSS())->xss_clean($input);
                $durations[] = \microtime(true) - $start;

                if ($length === 25000) {
                    // no assertSame(): the diff of two long strings needs too much memory
                    static::assertTrue($output === (new AntiXSS())->xss_clean($output), $message);
                }
            }

            // The input is 4 times as long: 4 times the runtime is linear, 16 times is quadratic. The limit is relative,
            // because the code is several times slower with a coverage driver (1 second: very fast runs are not exact).
            static::assertLessThan(\max(1.0, 10 * $durations[0]), $durations[1], $message);
        }
    }

    public static function suiteProvider(): array
    {
        $files = [];
        foreach (['owasp-java-html-sanitizer', 'owasp-antisamy', 'mganss-htmlsanitizer'] as $suite) {
            $files[$suite] = [__DIR__ . '/fixtures/sanitizer_suites/' . $suite . '.json'];
        }

        return $files;
    }
}
