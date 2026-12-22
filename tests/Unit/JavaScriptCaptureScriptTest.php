<?php

declare(strict_types=1);

use Ranetrace\Php\JavaScript\ErrorItemBuilder;
use Ranetrace\Php\Support\StringLimit;

/**
 * There is no JavaScript test runner in this package, so the capture script is
 * guarded from here instead. These assertions are not style checks: each one
 * pins a behaviour the relay depends on, so a refactor that quietly drops one
 * fails here rather than in a customer's browser.
 *
 * This file guards the READABLE SOURCE, which is where the behaviour is written
 * and the only file a human edits. What ships is its minified twin, and that is
 * guarded separately by `JavaScriptCaptureScriptBuildTest`: the twin's hash has
 * to match the source's stamp, so a behaviour pinned here is a behaviour the
 * shipped script has. Because the two are tied by that stamp, the assertions
 * below can keep reading the source's own spelling, comments, names and all,
 * which nothing outside this file may do.
 */
function captureScript(): string
{
    return (string) file_get_contents(dirname(__DIR__, 2).'/resources/js/error-tracker.js');
}

test('the template exposes exactly one config token for the snippet to replace', function (): void {
    expect(mb_substr_count(captureScript(), '__RANETRACE_CONFIG__'))->toBe(1)
        ->and(captureScript())->toContain('let config = __RANETRACE_CONFIG__;');
});

test('it registers both capture listeners, the error one in the capture phase', function (): void {
    expect(captureScript())
        ->toContain("window.addEventListener('error', function(event) {")
        ->toContain("window.addEventListener('unhandledrejection', function(event) {")
        ->toContain('    }, true);');
});

/**
 * The capture phase hands the listener the `error` event of every resource that
 * failed to load, fired on its element and carrying nothing. Reported under a
 * made-up name, every blocked tag manager or broken image would become an error
 * with nothing in it to act on. `JavaScriptCaptureScriptBehaviourTest` runs both
 * paths where node is present.
 */
test('the error listener leaves an event fired on an element alone and makes up no message', function (): void {
    $script = captureScript();

    $listener = mb_strpos($script, "window.addEventListener('error', function(event) {");
    $guard = mb_strpos($script, 'if (event.target !== window) {');
    $send = mb_strpos($script, "message: describeOr(textOf(event.error, 'message'), event.message),");

    expect($guard)->toBeGreaterThan($listener)
        ->and($send)->toBeGreaterThan($guard)
        ->and($script)->not->toContain('Unknown error');
});

test('the deduplication key is built from message, filename, line and column', function (): void {
    expect(captureScript())->toContain('return `${message}|${filename}|${line}|${column}`;');
});

test('the ring buffer and dedup caches keep their agreed limits', function (): void {
    expect(captureScript())
        ->toContain('const ERROR_CACHE_SIZE = 50;')
        ->toContain('const KEEPALIVE_SIZE_LIMIT = 60000;')
        ->toContain('if (breadcrumbs.length > config.maxBreadcrumbs) {');
});

/**
 * A report with one field over the relay's limit is refused whole. The browser
 * cannot ask PHP for the limits, so they stand in the script as numbers.
 */
test('the script cuts at the limits the relay and the item builder hold', function (string $limit): void {
    expect(captureScript())->toContain("const {$limit} = ".constant(ErrorItemBuilder::class.'::'.$limit).';');
})->with([
    'MAX_MESSAGE_LENGTH',
    'MAX_STACK_LENGTH',
    'MAX_URL_LENGTH',
    'MAX_BREADCRUMB_MESSAGE_LENGTH',
    'MAX_TYPE_LENGTH',
    'MAX_FILENAME_LENGTH',
    'MAX_BREADCRUMB_CATEGORY_LENGTH',
]);

test('the script ends a cut text as the item builder does', function (): void {
    expect(captureScript())->toContain("const SUFFIX = '".StringLimit::SUFFIX."';");
});

test('it posts with the two headers every host sends', function (): void {
    expect(captureScript())
        ->toContain("'Content-Type': 'application/json'")
        ->toContain("requestHeaders['X-Requested-With'] = 'XMLHttpRequest';")
        ->toContain('headers: relayHeaders(),');
});

/**
 * The header is in the shared script so the Laravel SDK, whose relay sits behind
 * CSRF middleware, can keep sending it. It must stay behind the config flag: this
 * SDK's relay does a same-origin check instead and configures no token, and an
 * unconditional `X-CSRF-TOKEN: undefined` would be a header it never sent before.
 */
test('the csrf header is sent only when the host configured a token', function (): void {
    $script = captureScript();

    $guard = mb_strpos($script, 'if (config.csrfToken) {');
    $header = mb_strpos($script, "requestHeaders['X-CSRF-TOKEN'] = config.csrfToken;");

    expect($guard)->toBeInt()
        ->and($header)->toBeGreaterThan($guard)
        ->and(mb_substr_count($script, 'X-CSRF-TOKEN'))->toBe(2);
});

test('a failed send is warned about, never rethrown', function (): void {
    expect(captureScript())->toContain("console.warn('Failed to send error to Ranetrace:', err);");
});

test('it records all five breadcrumb sources', function (string $marker): void {
    expect(captureScript())->toContain($marker);
})->with([
    ["addBreadcrumb('navigation', 'Page loaded', {"],
    ["addBreadcrumb('user', 'Click', {"],
    ["addBreadcrumb('user', 'Form submitted', {"],
    ["addBreadcrumb('http', 'XHR completed', {"],
    ["addBreadcrumb('http', 'XHR failed', {"],
    ["addBreadcrumb('http', 'Fetch completed', {"],
    ["addBreadcrumb('http', 'Fetch failed', {"],
]);

test('browser info reports the seven fields the relay rebuilds', function (string $field): void {
    expect(captureScript())->toContain($field.':');
})->with([
    'screen_width',
    'screen_height',
    'viewport_width',
    'viewport_height',
    'device_memory',
    'hardware_concurrency',
    'connection_type',
]);

test('the keepalive trim ladder keeps its three rungs in order', function (): void {
    $script = captureScript();

    $breadcrumbTrim = mb_strpos($script, 'errorData.breadcrumbs.length / 2');
    $contextDrop = mb_strpos($script, 'errorData.context = {};');
    $giveUp = mb_strpos($script, 'return { body: body, keepalive: false };');

    expect($breadcrumbTrim)->toBeInt()
        ->and($contextDrop)->toBeGreaterThan($breadcrumbTrim)
        ->and($giveUp)->toBeGreaterThan($contextDrop);
});

test('console error interception stays behind its config flag', function (): void {
    expect(captureScript())->toContain('if (consoleIsWrapped || !config.captureConsoleErrors) {')
        ->toContain("message: 'Console Error: ' + message,")
        ->toContain("type: 'ConsoleError',");
});

test('it exposes the manual capture api', function (): void {
    expect(captureScript())
        ->toContain('window.Ranetrace.captureError = function(error, context) {')
        ->toContain('window.Ranetrace.addBreadcrumb = addBreadcrumb;');
});

test('an unhandled rejection unwraps its reason with the documented defaults', function (): void {
    expect(captureScript())
        ->toContain("let message = 'Unhandled Promise Rejection';")
        ->toContain("let type = 'UnhandledRejection';")
        ->toContain('if (isError(reason)) {');
});
