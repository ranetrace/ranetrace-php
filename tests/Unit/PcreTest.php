<?php

declare(strict_types=1);

use Ranetrace\Php\Support\Pcre;

test('every call throws when PCRE gives up, rather than answer that nothing matches', function (Closure $call): void {
    // Text that is not UTF-8 is what a pattern with the `u` modifier gives up on.
    expect(fn (): mixed => $call('/a/u', "a\xff"))->toThrow(UnexpectedValueException::class, 'Malformed UTF-8');
})->with([
    'match' => [fn (string $pattern, string $text): ?array => Pcre::match($pattern, $text)],
    'matchAt' => [fn (string $pattern, string $text): string => Pcre::matchAt($pattern, $text)],
    'matchAll' => [fn (string $pattern, string $text): array => Pcre::matchAll($pattern, $text)],
    'replace' => [fn (string $pattern, string $text): string => Pcre::replace([$pattern => 'b'], $text)],
    'replaceCallback' => [fn (string $pattern, string $text): string => Pcre::replaceCallback($pattern, fn (): string => 'b', $text)],
]);

test('a match comes with its offsets, and no match is null or an empty string', function (): void {
    expect(Pcre::match('/(?<letter>b)/', 'abab', 2))->toBe([0 => ['b', 3], 'letter' => ['b', 3], 1 => ['b', 3]])
        ->and(Pcre::match('/c/', 'abab'))->toBeNull()
        ->and(Pcre::matchAt('/\Gb/', 'abab', 1))->toBe('b')
        ->and(Pcre::matchAt('/\Gb/', 'abab', 2))->toBe('');
});
