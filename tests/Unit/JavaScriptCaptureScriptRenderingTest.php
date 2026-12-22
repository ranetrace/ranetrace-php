<?php

declare(strict_types=1);

use Ranetrace\Php\Config;
use Ranetrace\Php\JavaScript\CaptureScript;

/**
 * `CaptureScript` is the seam both SDKs render the shared browser script through.
 * `JavaScriptCaptureScriptTest` guards the readable source and
 * `JavaScriptCaptureScriptBuildTest` the minified twin it ships; these guard the
 * substitution, which is the part a consuming host depends on.
 *
 * What `withConfig()` returns is the minified twin, so nothing here may key on a
 * local name or on the source's formatting: both are gone. The config literal is
 * found through `capturedScriptConfig()`, and the assertions below stand on the
 * substituted JSON itself, which is this class's own output and untouched by the
 * minifier.
 */
test('it substitutes the config token completely', function (): void {
    $script = CaptureScript::withConfig(['endpoint' => '/e', 'enabled' => true]);

    expect($script)->not->toContain('__RANETRACE_CONFIG__')
        ->and($script)->toContain('{"endpoint":"/e","enabled":true}')
        ->and(capturedScriptConfig($script))->toBe(['endpoint' => '/e', 'enabled' => true]);
});

test('it returns the bare script body, leaving the script tag to the host', function (): void {
    $script = mb_trim(CaptureScript::withConfig(['enabled' => true]));

    expect($script)->not->toStartWith('<script')
        ->not->toEndWith('</script>')
        // A self-contained IIFE in strict mode, which is what a host can inline
        // anywhere without it leaking a name into the page.
        ->toStartWith('(function()')
        ->toContain('"use strict"')
        ->toEndWith('})();');
});

/**
 * The whole point of the shared class: a host may put anything the script reads
 * into the config, including a key the other host has no notion of. Laravel needs
 * `csrfToken`; a plain-PHP host omits it and the header is never sent.
 */
test('a host-specific config key is carried through untouched', function (): void {
    $script = CaptureScript::withConfig(['enabled' => true, 'csrfToken' => 'laravel-token']);

    expect(capturedScriptConfig($script))->toBe(['enabled' => true, 'csrfToken' => 'laravel-token']);
});

/**
 * The Laravel SDK builds its config from Laravel's repository and renders
 * through this class too, so the list is reduced here and not by each host.
 */
test('the ignored errors a host passes are reduced to the non-empty strings', function (mixed $configured, array $rendered): void {
    expect(capturedScriptConfig(CaptureScript::withConfig(['ignoredErrors' => $configured]))['ignoredErrors'])->toBe($rendered);
})->with([
    'a mixed list' => [['Script error.', '', null, 404, 1.5, true, ['nested'], 'Load failed'], ['Script error.', 'Load failed']],
    'a keyed list' => [['first' => 'Script error.', 'second' => ''], ['Script error.']],
    'an empty list' => [[], []],
    'not a list at all' => ['Script error.', Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
    'null' => [null, Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
    'false' => [false, Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
    'a number' => [5, Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS],
]);

test('the sample rate a host passes is read as the share of errors to send', function (mixed $configured, float $rendered): void {
    expect(capturedScriptConfig(CaptureScript::withConfig(['sampleRate' => $configured]))['sampleRate'])->toBe($rendered);
})->with([
    'a share' => [0.25, 0.25],
    'a numeric string' => ['0.25', 0.25],
    'an empty string' => ['', 1.0],
    'a word' => ['half', 1.0],
    'null' => [null, 1.0],
    'zero' => [0, 0.0],
    'above one' => [3, 1.0],
]);

test('the breadcrumb count a host passes is read as a whole number', function (mixed $configured, int $rendered): void {
    expect(capturedScriptConfig(CaptureScript::withConfig(['maxBreadcrumbs' => $configured]))['maxBreadcrumbs'])->toBe($rendered);
})->with([
    'a number' => [5, 5],
    'a numeric string' => ['5', 5],
    'an empty string' => ['', 20],
    'null' => [null, 20],
    'a word' => ['many', 20],
]);

test('a sample rate of 1.0 stays spelled as a float', function (): void {
    expect(CaptureScript::withConfig(['sampleRate' => 1.0]))->toContain('{"sampleRate":1.0}');
});

test('a closing script tag inside a config value cannot terminate the host tag early', function (): void {
    $script = CaptureScript::withConfig(['ignoredErrors' => ['</script><script>alert(1)</script>']]);

    expect($script)->not->toContain('</script>')
        ->and(capturedScriptConfig($script)['ignoredErrors'])->toBe(['</script><script>alert(1)</script>']);
});

/**
 * JSON_HEX_QUOT must stay unset: it would escape the structural double quotes of
 * the object literal too, and `&quot;` outside a string is not valid JavaScript.
 */
test('structural quotes survive so the literal is valid javascript', function (): void {
    expect(CaptureScript::withConfig(['endpoint' => '/e']))
        ->toContain('{"endpoint":"/e"}')
        ->not->toContain('&quot;');
});

test('unicode in a config value is not escaped', function (): void {
    expect(CaptureScript::withConfig(['ignoredErrors' => ['naïve']]))->toContain('naïve');
});

/**
 * JSON has no way to write a byte that is not UTF-8. Refused, one of them in a
 * pattern or a URL leaves nothing to substitute, and the script is a syntax error
 * on every page.
 */
test('an invalid byte in a config value costs that character and not the script', function (): void {
    $script = CaptureScript::withConfig(['endpoint' => "/caf\xE9/js-errors", 'enabled' => true, 'ignoredErrors' => ["caf\xE9 closed", 'Script error.']]);

    expect(capturedScriptConfig($script))->toBe([
        'endpoint' => '/caf�/js-errors',
        'enabled' => true,
        'ignoredErrors' => ['caf� closed', 'Script error.'],
    ]);
});
