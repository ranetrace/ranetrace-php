<?php

declare(strict_types=1);

use Ranetrace\Php\JavaScript\IgnoredErrors;

test('a message that holds a configured pattern in any case is matched', function (string $message): void {
    expect(IgnoredErrors::matches(['Script error.', 'Échec du chargement'], $message))->toBeTrue();
})->with([
    'the pattern itself' => ['Script error.'],
    'inside a longer message' => ['Uncaught Script error. at line 0'],
    'in another case' => ['SCRIPT ERROR.'],
    'in another case beyond ascii' => ['ÉCHEC DU CHARGEMENT de app.js'],
]);

test('a message that holds no configured pattern is not matched', function (): void {
    expect(IgnoredErrors::matches(['Script error.'], 'Uncaught TypeError: cart.total is not a function'))->toBeFalse();
});

test('an entry that is not a non-empty string matches nothing', function (mixed $entry): void {
    expect(IgnoredErrors::matches([$entry], 'Request failed with status 404'))->toBeFalse();
})->with([
    'an empty string' => [''],
    'a number' => [404],
    'null' => [null],
    'a nested list' => [['404']],
]);

test('an empty list matches nothing', function (): void {
    expect(IgnoredErrors::matches([], 'Script error.'))->toBeFalse();
});

test('a value that is not a list matches the built-in patterns', function (mixed $configured): void {
    expect(IgnoredErrors::matches($configured, 'ResizeObserver loop limit exceeded'))->toBeTrue()
        ->and(IgnoredErrors::matches($configured, 'Uncaught TypeError: cart.total is not a function'))->toBeFalse();
})->with([
    'false' => [false],
    'null' => [null],
    'a string' => ['Only this one'],
    'a number' => [5],
]);
