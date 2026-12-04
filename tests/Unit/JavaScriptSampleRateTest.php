<?php

declare(strict_types=1);

use Ranetrace\Php\JavaScript\SampleRate;

test('a configured sample rate is read as the share of errors to send', function (mixed $configured, float $rate): void {
    expect(SampleRate::of($configured))->toBe($rate)
        ->and(SampleRate::isOff($configured))->toBe($rate === 0.0);
})->with([
    'a float' => [0.25, 0.25],
    'a numeric string, as an environment variable gives it' => ['0.25', 0.25],
    'one' => [1, 1.0],
    'above one' => [3, 1.0],
    'zero' => [0, 0.0],
    'a zero string' => ['0', 0.0],
    'below zero' => [-0.5, 0.0],
    'null' => [null, 1.0],
    'an empty string, as an environment variable left empty gives it' => ['', 1.0],
    'a word' => ['half', 1.0],
    'a boolean' => [true, 1.0],
    'a list' => [[0.5], 1.0],
]);
