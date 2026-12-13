<?php

declare(strict_types=1);

use voku\tests\fuzz\FuzzSupport;

require_once __DIR__ . '/fuzz/FuzzSupport.php';

/**
 * Seeded fuzz tests for the kinds of issues of the security reports for this library:
 *
 * - XSS: the output of random XSS-like inputs is split into tags like a browser does it, and must not contain an
 *   evil tag, an event handler or evil attribute, a "javascript:" url (also encoded) or markup that is still open
 *   at the end (it would swallow what the page prints next), see "FuzzSupport::problems()"
 * - fail closed: the same, if PCRE fails ("pcre.jit=0" and a small "pcre.backtrack_limit")
 * - CPU DoS: random inputs with a repeated or nested part need linear time
 * - memory DoS: they need linear memory
 * - false positives: random harmless html, text and arrays (multilingual, emoji, entities, words like "script" or
 *   "onboarding") are returned unchanged and not reported, also by an instance that cleaned an XSS input before,
 *   and an XSS item in an array changes only that item, see "FuzzSupport::checkHarmlessInputs()"
 *
 * The tests are deterministic (a fixed seed per test). For a longer or another run:
 *
 * ANTI_XSS_FUZZ_SEED=random ANTI_XSS_FUZZ_RUNS=20 vendor/bin/phpunit -c phpunit.xml --no-coverage tests/FuzzTest.php
 *
 * ANTI_XSS_FUZZ_SEED: an int or "random" (the failure message shows the seed), ANTI_XSS_FUZZ_RUNS: a multiplier for
 * the number of inputs.
 *
 * @internal
 */
final class FuzzTest extends \PHPUnit\Framework\TestCase
{
    public function testTheChecksFindTheProblems()
    {
        $unsafe = [
            '<script>alert(1)</script>',
            '<SCRIPT>',
            '<x:script>',
            '<é:svg onload=1>',
            '<b onclick=alert(1)>',
            '<b/OnPointerRawUpdate=alert(1)>',
            '<a href="javascript:alert(1)">',
            '<a href=" &#x6a;ava&#x09;script&#58alert(1)">',
            '<a href="&#106avascript:alert(1)">',
            '<a href=\'java&NewLine;script:alert(1)\'>',
            '<a href="data:text/html;base64,PHNjcmlwdD4=">',
            '<area href=d&#97;ta:text/html;base64,PHNjcmlwdD4=#x=\'y\'>',
            '<iframe src="x">',
            '<b style="x:expression(alert(1))">',
            '<b title=">" style="x">',
            '<b srcdoc="&lt;script&gt;">',
            'a<b title="',
            'a<b',
            'a</b',
            'a<![x&gt;',
            'a<!-- x',
            'a<?x',
            'a</ x',
        ];
        foreach ($unsafe as $output) {
            static::assertNotSame([], FuzzSupport::problems($output), 'not found: ' . $output);
        }

        $safe = [
            '',
            'a < b',
            'a<',
            '<p class="x">Hello <b>world</b></p>',
            '<a href="https://example.com/?a=1&amp;b=2" title="java script">x</a>',
            '<img src="data:image/png;base64,iVBOR">',
            '<b title="data:text/html;base64,PHNjcmlwdD4=">',
            '<b title="onclick=alert(1)">',
            '<b onclick>',
            '<b data-onclick="1">',
            '<X:SCRIPT>',
            '<:script>',
            '<1 onclick=1>',
            '<svg-x>',
            '&lt;script&gt;',
            '<!-- x --> <![endif]> <?x?>',
        ];
        foreach ($safe as $output) {
            static::assertSame([], FuzzSupport::problems($output), 'found: ' . $output);
        }
    }

    public function testRandomInputsGiveSafeOutput()
    {
        $seed = self::seed(20261212);
        $failures = FuzzSupport::checkRandomInputs($seed, 1500 * self::runs());

        static::assertSame([], $failures, self::failureMessage($seed, $failures));
    }

    public function testRandomHarmlessInputsAreUnchangedAndNotReported()
    {
        $seed = self::seed(20261216);
        $failures = FuzzSupport::checkHarmlessInputs($seed, 600 * self::runs());

        static::assertSame([], $failures, self::failureMessage($seed, $failures));
    }

    public function testRandomInputsGiveSafeOutputAlsoIfPcreFails()
    {
        foreach ([100, 5000] as $backtrackLimit) {
            $seed = self::seed(20261213 + $backtrackLimit);
            $failures = self::runWorker(
                ['mode' => 'safety', 'seed' => $seed, 'iterations' => 600 * self::runs()],
                '-d pcre.jit=0 -d pcre.backtrack_limit=' . $backtrackLimit
            );

            static::assertSame([], $failures, 'pcre.jit=0, pcre.backtrack_limit=' . $backtrackLimit . "\n" . self::failureMessage($seed, $failures));
        }
    }

    public function testRandomInputsNeedLinearTime()
    {
        $seed = self::seed(20261214);
        $factor = 4;
        $result = self::runWorker(['mode' => 'scaling', 'seed' => $seed, 'shapes' => 40 * self::runs(), 'bytes' => 8000, 'factor' => $factor]);

        $failures = [];
        foreach ($result['results'] as $measurement) {
            if (
                $measurement['error'] !== null
                ||
                (
                    $measurement['big'] >= FuzzSupport::MIN_TIME_TO_CHECK
                    &&
                    (
                        $measurement['big'] > FuzzSupport::MAX_GROWTH * $measurement['small']
                        ||
                        $measurement['big'] > FuzzSupport::MAX_TIME_COMPARED_TO_BENIGN_HTML * $result['benign']
                    )
                )
            ) {
                $failures[] = $measurement + ['input' => self::export($measurement['shape'][0]) . ' . str_repeat(' . self::export($measurement['shape'][1]) . ', $n) . ' . self::export($measurement['shape'][2]) . ' . str_repeat(' . self::export($measurement['shape'][3]) . ', $n) . ' . self::export($measurement['shape'][4])];
            }
        }

        static::assertSame(
            [],
            $failures,
            'seed: ' . $seed . ', benign html (' . (8000 * $factor) . ' bytes): ' . \round($result['benign'], 4) . " s\n"
            . 'the inputs (8000 and ' . (8000 * $factor) . " bytes, see \"FuzzSupport::buildScalingInput()\"):\n" . \print_r($failures, true)
        );
    }

    public function testRandomInputsNeedLinearMemory()
    {
        $seed = self::seed(20261215);
        \mt_srand($seed);

        // the inputs of the memory findings: one tag with many "<" or "&name" (also in a quoted value) ...
        $shapes = [];
        foreach (['<', '&aa', 'a&b', '<a', '%3C'] as $repeated) {
            $shapes[] = ['<b ', $repeated, '', '', '>'];
            $shapes[] = ['<b x="', $repeated, '', '', '">'];
        }

        // ... and random inputs
        $count = (\function_exists('memory_reset_peak_usage') ? 20 : 6) * self::runs();
        for ($i = 0; $i < $count; ++$i) {
            $shape = FuzzSupport::randomScalingShape();

            // also as one big tag (e.g. many "<" or "&name" in a tag)
            if ($i % 2 === 1) {
                $shape[0] = '<b ' . $shape[0];
                $shape[4] .= '>';
            }

            $shapes[] = $shape;
        }

        // INFO: without "memory_reset_peak_usage()" (PHP < 8.2) one process per input
        $results = [];
        foreach (\function_exists('memory_reset_peak_usage') ? [$shapes] : \array_chunk($shapes, 1) as $chunk) {
            $results = \array_merge($results, self::runWorker(['mode' => 'memory', 'shapes' => $chunk, 'bytes' => 131072], '-d memory_limit=1G'));
        }

        // INFO: PHP 7 needs more memory for the same strings and arrays (the scanned version: 62 - 87 bytes per input
        //       byte for these inputs, PHP 8: 50 - 74; before #233: up to 53.5 / 37.5, now up to ~30 / ~22)
        $limit = \PHP_VERSION_ID < 80000 ? 36 : 28;

        $failures = [];
        foreach ($results as $i => $result) {
            if ($result['error'] !== null || $result['bytes_per_input_byte'] > $limit) {
                $failures[] = $result + ['shape' => \array_map([self::class, 'export'], $shapes[$i])];
            }
        }

        static::assertSame([], $failures, 'seed: ' . $seed . "\nmax. " . $limit . " bytes per input byte (128 KiB, see \"FuzzSupport::buildScalingInput()\"):\n" . \print_r($failures, true));
    }

    /**
     * @param int $default
     *
     * @return int
     */
    private static function seed($default)
    {
        $seed = \getenv('ANTI_XSS_FUZZ_SEED');
        if ($seed === 'random') {
            return \random_int(1, \PHP_INT_MAX);
        }

        return \is_string($seed) && \ctype_digit($seed) ? (int) $seed : $default;
    }

    /**
     * @return int
     */
    private static function runs()
    {
        $runs = \getenv('ANTI_XSS_FUZZ_RUNS');

        return \is_string($runs) && \ctype_digit($runs) && (int) $runs > 0 ? (int) $runs : 1;
    }

    /**
     * @param int     $seed
     * @param array[] $failures
     *
     * @return string
     */
    private static function failureMessage($seed, array $failures)
    {
        $message = 'seed: ' . $seed . " (ANTI_XSS_FUZZ_SEED)\n";
        foreach ($failures as $failure) {
            $message .= 'iteration ' . $failure['iteration'] . ":\n"
                . '  input:    ' . self::export($failure['input']) . "\n"
                . '  output:   ' . self::export($failure['output']) . "\n"
                . '  problems: ' . \implode(', ', $failure['problems']) . "\n";
        }

        return $message;
    }

    /**
     * @param mixed $value
     *
     * @return string <p>PHP code for the value: a double-quoted string, also for control chars and invalid UTF-8</p>
     */
    private static function export($value)
    {
        if (\is_array($value)) {
            $items = [];
            foreach ($value as $key => $item) {
                $items[] = self::export($key) . ' => ' . self::export($item);
            }

            return '[' . \implode(', ', $items) . ']';
        }

        if (!\is_string($value)) {
            return \var_export($value, true);
        }

        return '"' . \addcslashes($value, "\0..\37\"\\\$\177..\377") . '"';
    }

    /**
     * Runs "tests/fuzz/worker.php" without code coverage (timing, PCRE settings, memory of one call).
     *
     * @param array  $job
     * @param string $phpOptions
     *
     * @return array
     */
    private static function runWorker(array $job, $phpOptions = '')
    {
        $jobFile = (string) \tempnam(\sys_get_temp_dir(), 'anti_xss_fuzz_');
        \file_put_contents($jobFile, \serialize($job));

        $output = [];
        \exec(
            'XDEBUG_MODE=off ' . \escapeshellarg(\PHP_BINARY)
            . ' -d xdebug.coverage_enable=0 -d xdebug.default_enable=0 -d pcov.enabled=0 -d max_execution_time=0 '
            . $phpOptions . ' '
            . \escapeshellarg(__DIR__ . '/fuzz/worker.php') . ' ' . \escapeshellarg($jobFile) . ' 2>&1',
            $output,
            $exitCode
        );
        \unlink($jobFile);

        static::assertSame(0, $exitCode, \implode("\n", $output));
        $result = \unserialize((string) \base64_decode((string) \end($output), true), ['allowed_classes' => false]);
        if (!\is_array($result)) {
            static::fail(\implode("\n", $output));
        }

        return $result;
    }
}
