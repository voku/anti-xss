<?php

/**
 * Runs a part of "tests/FuzzTest.php" in a separate process: without code coverage (timing), with other PCRE settings
 * ("-d pcre.jit=0 -d pcre.backtrack_limit=..."), or for the peak memory of one call.
 *
 * usage: php worker.php <file with the serialized job>; prints the base64 encoded, serialized result
 *
 * INFO: PHP 7.1 compatible
 */

declare(strict_types=1);

use voku\helper\AntiXSS;
use voku\tests\fuzz\FuzzSupport;

require \dirname(__DIR__, 2) . '/vendor/autoload.php';
require_once __DIR__ . '/FuzzSupport.php';

// every notice / warning is a failure, like in PHPUnit
\set_error_handler(static function ($severity, $message, $file, $line) {
    throw new \ErrorException($message, 0, $severity, $file, $line);
});

$job = \unserialize((string) \file_get_contents($argv[1]), ['allowed_classes' => false]);
if (!\is_array($job)) {
    exit(1);
}

switch ($job['mode']) {
    case 'safety':
        $result = FuzzSupport::checkRandomInputs($job['seed'], $job['iterations']);

        break;
    case 'scaling':
        $result = FuzzSupport::measureScaling($job['seed'], $job['shapes'], $job['bytes'], $job['factor']);

        break;
    case 'memory':
        // warm up (autoload, regex cache), then one call per input: in this process only with
        // "memory_reset_peak_usage()" (PHP >= 8.2), otherwise the caller starts one process per input
        (new AntiXSS())->xss_clean('<a href="x" onclick="y">z</a>');
        $result = [];
        foreach ($job['shapes'] as $shape) {
            $input = FuzzSupport::buildScalingInput($shape, $job['bytes']);
            if (\function_exists('memory_reset_peak_usage')) {
                \memory_reset_peak_usage();
            }
            $before = \memory_get_usage();
            try {
                (new AntiXSS())->xss_clean($input);
                $error = null;
            } catch (\Throwable $e) {
                $error = \get_class($e) . ': ' . $e->getMessage();
            }
            $result[] = [
                'bytes_per_input_byte' => (\memory_get_peak_usage() - $before) / \strlen($input),
                'error'                => $error,
            ];
            unset($input);
        }

        break;
    default:
        exit(1);
}

echo \base64_encode(\serialize($result));
