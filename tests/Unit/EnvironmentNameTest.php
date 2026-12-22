<?php

declare(strict_types=1);

use Ranetrace\Php\Support\EnvironmentName;

/**
 * The errors endpoint requires a name and refuses the item without one, which
 * is final, so a blank variable in an environment file would cost every error.
 */
test('a name with nothing in it is sent as production', function (mixed $configured): void {
    expect(EnvironmentName::fromConfig($configured))->toBe('production');
})->with([
    'an empty string' => [''],
    'a space' => [' '],
    'a Windows line ending' => ["\r"],
    'a non-breaking space' => ["\u{A0}"],
    'false' => [false],
]);

test('a name is sent without the whitespace around it', function (string $configured, string $sent): void {
    expect(EnvironmentName::fromConfig($configured))->toBe($sent);
})->with([
    'a Windows line ending' => ["staging\r", 'staging'],
    'spaces around a name that holds one' => ['  eu west ', 'eu west'],
    'a name of the longest length' => [' '.str_repeat('é', 50).' ', str_repeat('é', 50)],
]);
