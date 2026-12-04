<?php

declare(strict_types=1);

use Ranetrace\Php\Config;
use Ranetrace\Php\JavaScript\Snippet;

/**
 * @param  array<string, mixed>  $overrides  Merged into `javascript_errors`.
 * @param  array<string, mixed>  $root  Merged into the root config.
 */
function snippet(array $overrides = [], array $root = []): Snippet
{
    return new Snippet(testConfig(array_replace([
        'javascript_errors' => array_replace(['enabled' => true], $overrides),
        'internal_logging' => ['enabled' => false],
    ], $root)));
}

test('it renders nothing when javascript error tracking is off', function (array $overrides, array $root): void {
    expect(snippet($overrides, $root)->render(['endpoint' => '/ranetrace/js-errors']))->toBe('');
})->with([
    'feature disabled' => [['enabled' => false], []],
    'sdk disabled' => [['enabled' => true], ['enabled' => false]],
    'no api key' => [['enabled' => true], ['key' => '']],
]);

test('it refuses to render without an endpoint, because this sdk mounts no routes', function (array $options): void {
    snippet()->render($options);
})->with([
    'missing' => [[]],
    'empty' => [['endpoint' => '']],
    'not a string' => [['endpoint' => 123]],
])->throws(InvalidArgumentException::class, 'requires an `endpoint` option');

test('it wraps the capture script in a script tag with no nonce by default', function (): void {
    $rendered = snippet()->render(['endpoint' => '/ranetrace/js-errors']);

    expect($rendered)->toStartWith('<script>')
        ->and($rendered)->toEndWith('</script>')
        ->and($rendered)->not->toContain('nonce=');
});

test('it emits a nonce attribute when the host supplies one', function (): void {
    expect(snippet()->render(['endpoint' => '/e', 'nonce' => 'abc123']))
        ->toStartWith('<script nonce="abc123">');
});

test('it escapes the nonce so it cannot break out of the attribute', function (): void {
    expect(snippet()->render(['endpoint' => '/e', 'nonce' => 'a"><script>x']))
        ->toStartWith('<script nonce="a&quot;&gt;&lt;script&gt;x">');
});

test('it substitutes the config token completely', function (): void {
    $rendered = snippet()->render(['endpoint' => '/ranetrace/js-errors']);

    expect($rendered)->not->toContain('__RANETRACE_CONFIG__');
});

test('it injects the endpoint and the configured runtime values', function (): void {
    $rendered = snippet([
        'sample_rate' => 0.25,
        'capture_console_errors' => true,
        'max_breadcrumbs' => 5,
    ])->render(['endpoint' => 'https://app.test/ranetrace/js-errors']);

    expect(capturedScriptConfig($rendered))->toBe([
        'endpoint' => 'https://app.test/ranetrace/js-errors',
        'enabled' => true,
        'sampleRate' => 0.25,
        'captureConsoleErrors' => true,
        'maxBreadcrumbs' => 5,
        'ignoredErrors' => Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS,
    ]);
});

test('it defaults to the shared ignored error list so the script and the relay filter alike', function (): void {
    $config = capturedScriptConfig(snippet()->render(['endpoint' => '/e']));

    expect($config['ignoredErrors'])->toBe(Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS)
        ->and($config['ignoredErrors'])->toHaveCount(15)
        ->and($config['sampleRate'])->toBe(1.0)
        ->and($config['captureConsoleErrors'])->toBeFalse()
        ->and($config['maxBreadcrumbs'])->toBe(20);
});

test('an environment variable left empty gives the script the default sample rate and breadcrumb count', function (): void {
    withEnv('RANETRACE_JAVASCRIPT_ERRORS_SAMPLE_RATE', '');
    withEnv('RANETRACE_JAVASCRIPT_ERRORS_MAX_BREADCRUMBS', '');

    $config = capturedScriptConfig(snippet()->render(['endpoint' => '/e']));

    expect($config['sampleRate'])->toBe(1.0)
        ->and($config['maxBreadcrumbs'])->toBe(20);
});

test('a configured ignored error list replaces the defaults in the script', function (): void {
    $rendered = snippet(['ignored_errors' => ['Only this one']])->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered)['ignoredErrors'])->toBe(['Only this one']);
});

test('the ignored errors setting reaches the script as the relay reads it', function (mixed $configured, array $patterns): void {
    $rendered = snippet(['ignored_errors' => $configured])->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered)['ignoredErrors'])->toBe($patterns);
})->with([
    'null' => [null, Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
    'an empty string' => ['', Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
    'a comma string' => ['a,b', Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
    'an empty list' => [[], []],
]);

test('the script is handed the sample rate as the relay reads it', function (mixed $configured, float $rate): void {
    $rendered = snippet(['sample_rate' => $configured])->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered)['sampleRate'])->toBe($rate);
})->with([
    'a share' => [0.25, 0.25],
    'zero, the off switch' => [0, 0.0],
    'below zero' => [-1, 0.0],
    'above one' => [3, 1.0],
    'not a number' => ['half', 1.0],
]);

/**
 * In the browser an empty pattern is found in every message, which silences
 * every error, and an entry that is not a string throws inside the script.
 */
test('an ignored errors entry that is not a non-empty string never reaches the script', function (): void {
    $rendered = snippet(['ignored_errors' => ['', null, 404, ['nested'], false, 'Only this one']])->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered)['ignoredErrors'])->toBe(['Only this one']);
});

/**
 * `false` or a number where the list belongs is a mistake, not a wish to
 * ignore nothing: that is written as an empty list.
 */
test('an ignored errors value that is not a list gives the script the built-in patterns', function (mixed $configured): void {
    $rendered = snippet(['ignored_errors' => $configured])->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered)['ignoredErrors'])->toBe(Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS);
})->with(['false' => [false], 'a number' => [5]]);

test('an empty ignored errors list ignores nothing in the script', function (): void {
    $rendered = snippet(['ignored_errors' => []])->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered)['ignoredErrors'])->toBe([]);
});

/**
 * The shared script can send `X-CSRF-TOKEN`, because the Laravel SDK's relay sits
 * behind CSRF middleware. This SDK's relay does a same-origin check instead, so
 * the config it emits must leave `csrfToken` out and leave the header unsent.
 */
test('it carries no csrf token, because the relay checks the origin instead', function (): void {
    $rendered = snippet()->render(['endpoint' => '/e']);

    expect(capturedScriptConfig($rendered))->not->toHaveKey('csrfToken');
});

test('a closing script tag inside a config value cannot terminate the tag early', function (): void {
    $rendered = snippet(['ignored_errors' => ['</script><script>alert(1)</script>']])->render(['endpoint' => '/e']);

    expect(mb_substr_count($rendered, '</script>'))->toBe(1)
        ->and(capturedScriptConfig($rendered)['ignoredErrors'])->toBe(['</script><script>alert(1)</script>']);
});
