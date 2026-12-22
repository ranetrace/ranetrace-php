<?php

declare(strict_types=1);

use Ranetrace\Php\Errors\ErrorContext;
use Ranetrace\Php\Support\StringLimit;

/*
 * The framework-adapter half of the shared error builder.
 *
 * `ranetrace/ranetrace-laravel` does not read a superglobal: it states what its
 * `Request` observed and what its ROUTER says is secret-bearing, and this
 * builder does the shaping. These tests drive that seam directly, because the
 * plain-PHP reporter can never reach it: it has no router to resolve a path
 * secret from and no clock but its own.
 */

test('a host that states its own request has that request shaped, not a superglobal', function (): void {
    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: false,
        headers: ['host' => ['app.test'], 'user-agent' => ['Mozilla/5.0'], 'cookie' => ['session=abc']],
        url: 'https://app.test/orders/42?api_key=sk-live',
        method: 'post',
    ));

    expect($payload['headers'])->toBe([
        'host' => ['app.test'],
        'user-agent' => ['Mozilla/5.0'],
        'cookie' => ['***'],
    ])
        ->and($payload['url'])->toBe('https://app.test/orders/42?api_key=[REDACTED]')
        ->and($payload['method'])->toBe('POST')
        ->and($payload['is_console'])->toBeFalse();
});

/**
 * The backend refuses an error whose method is outside the contract's list, so
 * a WebDAV or a cache purge request would lose every error it raised.
 */
test('a request method the backend refuses is sent as null, and the rest of the request arrives', function (string $method): void {
    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: false,
        url: 'https://app.test/cache/home',
        method: $method,
    ));

    expect($payload['method'])->toBeNull()
        ->and($payload['url'])->toBe('https://app.test/cache/home')
        ->and($payload['message'])->toBe('Something broke');
})->with(['PURGE', 'PROPFIND', 'TRACE', 'QUERY', 'get ']);

/**
 * The client IP chain is PII, and no IP leaves the host. It is masked like any
 * other header the allowlist does not name, while the (non-PII) proto header
 * beside it stays plaintext.
 */
test('the client IP chain is masked rather than captured', function (): void {
    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: false,
        headers: [
            'x-forwarded-for' => ['203.0.113.7, 198.51.100.2'],
            'x-forwarded-proto' => ['https'],
        ],
    ));

    expect($payload['headers']['x-forwarded-for'])->toBe(['***'])
        ->and($payload['headers']['x-forwarded-proto'])->toBe(['https']);
});

/**
 * A path segment carries no marker saying "this is a token", so the host that
 * has a router resolves the values and this builder redacts them. Nothing else
 * about the URL is rewritten.
 */
test('the path segment values the host declared secret are redacted from the URL', function (): void {
    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: false,
        url: 'http://app.test/reset-password/live-reset-token-xyz789?page=2',
        sensitivePathValues: ['live-reset-token-xyz789'],
    ));

    expect($payload['url'])->toBe('http://app.test/reset-password/[REDACTED]?page=2');
});

/**
 * The Referer describes a request that is NOT the one being reported, so its
 * secret-bearing segments have to be resolved per URL rather than reused from
 * the current route.
 */
test('a referer is redacted from the path values the host resolves for that url', function (): void {
    $asked = [];

    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: false,
        headers: ['referer' => ['http://app.test/invitations/invite-token-abc?token=live']],
        url: 'http://app.test/dashboard',
        sensitivePathValues: ['not-the-referers-secret'],
        refererPathValues: function (string $url) use (&$asked): array {
            $asked[] = $url;

            return ['invite-token-abc'];
        },
    ));

    expect($payload['headers']['referer'])->toBe(['http://app.test/invitations/[REDACTED]?token=[REDACTED]'])
        ->and($asked)->toBe(['http://app.test/invitations/invite-token-abc?token=live']);
});

test('a host that pins the capture time gets its value, not the builder clock', function (): void {
    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: true,
        timestamp: '2026-08-19T09:30:45+00:00',
    ));

    expect($payload['timestamp'])->toBe('2026-08-19T09:30:45+00:00');
});

test('a host that states its console command line has it scrubbed and bounded', function (): void {
    $payload = errorBuilder()->build(new RuntimeException('Something broke'), ErrorContext::provided(
        isConsole: true,
        consoleCommand: 'artisan queue:work --token=sk-live-secret',
        consoleArguments: ['artisan', 'queue:work', '--token=sk-live-secret'],
    ));

    expect($payload['console_command'])->toBe('artisan queue:work --token=[REDACTED]')
        ->and($payload['console_arguments'])->toBe(['artisan', 'queue:work', '--token=[REDACTED]'])
        ->and($payload['headers'])->toBeNull()
        ->and($payload['url'])->toBeNull();
});

/**
 * @param  list<string>  $arguments
 * @return array<string, mixed>
 */
function consoleErrorPayload(array $arguments, array $overrides = []): array
{
    return errorBuilder($overrides)->build(
        new RuntimeException('Something broke'),
        ErrorContext::fromServer(['argv' => $arguments], isConsole: true),
    );
}

test('a console secret typed as the word after its option is redacted, in the arguments and in the command line', function (array $arguments, array $expected, array $overrides = []): void {
    $payload = consoleErrorPayload(['artisan', 'user:create', ...$arguments], $overrides);

    expect($payload['console_arguments'])->toBe(['artisan', 'user:create', ...$expected])
        ->and($payload['console_command'])->toBe('artisan user:create '.implode(' ', $expected));
})->with([
    'a value' => [['--password', 'hunter2', '--admin'], ['--password', '[REDACTED]', '--admin']],
    'a value with spaces' => [['--password', 'correct horse battery', 'jane'], ['--password', '[REDACTED]', 'jane']],
    'a name that holds the sensitive word' => [['--db-password', 'hunter2'], ['--db-password', '[REDACTED]']],
    'a name in capitals' => [['--API-KEY', 'abc123'], ['--API-KEY', '[REDACTED]']],
    'a single dash before the whole name' => [['-password', 'hunter2'], ['-password', '[REDACTED]']],
    'a name the host added' => [['--pin', '4821'], ['--pin', '[REDACTED]'], ['scrubbing' => ['extra_keys' => ['pin']]]],
    'the last argument' => [['--password'], ['--password']],
    'another option next' => [['--password', '--token', 'abc123'], ['--password', '--token', '[REDACTED]']],
    'the form with an equals sign' => [['--password=hunter2', 'jane'], ['--password=[REDACTED]', 'jane']],
    'a value with spaces after an equals sign' => [['--password=correct horse battery', 'jane'], ['--password=[REDACTED]', 'jane']],
    'an option and its value in one argument' => [['--password hunter2', 'jane'], ['--password [REDACTED]', 'jane']],
    'a space after the equals sign' => [['--password=', 'hunter2', 'jane'], ['--password=', '[REDACTED]', 'jane']],
    'a short option' => [['-p', 'hunter2'], ['-p', 'hunter2']],
    'an option that is not sensitive' => [['--name', 'jane'], ['--name', 'jane']],
    'a number of tokens' => [['--max-tokens', '4096', '--prompt-tokens=12'], ['--max-tokens', '4096', '--prompt-tokens=12']],
    'a number that can be a login code' => [['--token', '123456', '--tokens=0123', '--password=4096'], ['--token', '[REDACTED]', '--tokens=[REDACTED]', '--password=[REDACTED]']],
    'a sensitive word that is no option' => [['password', 'jane'], ['password', 'jane']],
]);

test('a console secret written over several arguments is still redacted in the command line', function (): void {
    $payload = consoleErrorPayload(['artisan', 'http:get', '-H', 'Authorization:', 'Bearer', 'abc123']);

    expect($payload['console_command'])->toBe('artisan http:get -H Authorization: Bearer [REDACTED]');
});

test('a header typed without quotes loses its secret, in the arguments and in the command line', function (array $arguments, array $expected): void {
    $payload = consoleErrorPayload(['artisan', 'http:get', ...$arguments]);

    expect($payload['console_arguments'])->toBe(['artisan', 'http:get', ...$expected])
        ->and($payload['console_command'])->toBe('artisan http:get '.implode(' ', $expected));
})->with([
    'a bearer token' => [['-H', 'Authorization:', 'Bearer', 'abc123', 'https://a.test'], ['-H', 'Authorization:', 'Bearer', '[REDACTED]', 'https://a.test']],
    'a bearer token that starts with a dash' => [['-H', 'Authorization:', 'Bearer', '-abc123'], ['-H', 'Authorization:', 'Bearer', '[REDACTED]']],
    'the header glued to its option' => [['-HAuthorization:', 'basic', 'abc123', '-v'], ['-HAuthorization:', 'basic', '[REDACTED]', '-v']],
    'the scheme glued to its header' => [['--header', 'Authorization:Bearer', 'abc123'], ['--header', 'Authorization:Bearer', '[REDACTED]']],
    'the scheme in the argument of its header' => [['-H', 'Proxy-Authorization: Bearer', 'abc123'], ['-H', 'Proxy-Authorization: Bearer', '[REDACTED]']],
    'the scheme and the token in one argument' => [['-H', 'Authorization:', 'Bearer abc123', 'jane'], ['-H', 'Authorization:', 'Bearer [REDACTED]', 'jane']],
    'the parameters of a digest' => [
        ['-H', 'Authorization:', 'Digest', 'username=jane,', 'response=abc123', '-v'],
        ['-H', 'Authorization:', 'Digest', '[REDACTED]', '[REDACTED]', '-v'],
    ],
    'another scheme' => [['-H', 'Authorization:', 'Token', 'abc123', '-v'], ['-H', 'Authorization:', '[REDACTED]', '[REDACTED]', '-v']],
    'a token and no scheme' => [['-H', 'Authorization:', 'abc/123==', 'jane'], ['-H', 'Authorization:', '[REDACTED]', 'jane']],
    'another header' => [['-H', 'X-Api-Key:', 'abc123', 'https://a.test'], ['-H', 'X-Api-Key:', '[REDACTED]', 'https://a.test']],
    'a value that starts with a dash' => [['-H', 'X-Api-Key:', '-abc123', 'jane'], ['-H', 'X-Api-Key:', '[REDACTED]', 'jane']],
    'a header without a value' => [['-H', 'Authorization:'], ['-H', 'Authorization:']],
    'a header that is not sensitive' => [['-H', 'Accept:', 'text/html', 'jane'], ['-H', 'Accept:', 'text/html', 'jane']],
    'the value of a sensitive option that looks like a header' => [['--password', 'token:', 'jane'], ['--password', '[REDACTED]', 'jane']],
    'a word about a token' => [['Bearer', 'authorization', 'jane'], ['Bearer', 'authorization', 'jane']],
]);

test('an option whose value is only a scheme loses the credential after it', function (array $arguments, array $expected): void {
    $payload = consoleErrorPayload(['artisan', 'call', ...$arguments]);

    expect($payload['console_arguments'])->toBe(['artisan', 'call', ...$expected])
        ->and($payload['console_command'])->toBe('artisan call '.implode(' ', $expected));
})->with([
    'behind an equals sign' => [['--authorization=Bearer', 'abc123', 'jane'], ['--authorization=Bearer', '[REDACTED]', 'jane']],
    'another sensitive option' => [['--token=basic', 'abc123', '-v'], ['--token=basic', '[REDACTED]', '-v']],
    'as an argument of its own' => [['--authorization', 'Bearer', 'abc123', 'jane'], ['--authorization', 'Bearer', '[REDACTED]', 'jane']],
    'in one argument with its option' => [['--token Bearer', 'abc123', 'jane'], ['--token Bearer', '[REDACTED]', 'jane']],
    'a blank behind the scheme' => [['--token=Bearer ', 'abc123', 'jane'], ['--token=Bearer ', '[REDACTED]', 'jane']],
    'a credential that starts with a dash' => [['--token=Bearer', '-abc123', 'jane'], ['--token=Bearer', '[REDACTED]', 'jane']],
    'the parameters of a digest' => [['--authorization=Digest', 'username=jane,', 'response=abc123', '-v'], ['--authorization=Digest', '[REDACTED]', '[REDACTED]', '-v']],
    'without dashes' => [['AUTHORIZATION=Bearer', 'abc123', 'jane'], ['AUTHORIZATION=Bearer', '[REDACTED]', 'jane']],
    'another scheme' => [['--authorization=Token', 'abc123', 'jane'], ['--authorization=[REDACTED]', '[REDACTED]', 'jane']],
    'another scheme with parameters' => [['--authorization', 'Hawk', 'id=1,', 'mac=abc123', '-v'], ['--authorization', '[REDACTED]', '[REDACTED]', '[REDACTED]', '-v']],
    'a token without a scheme, and an option' => [['--authorization=abc123', '--force', 'jane'], ['--authorization=[REDACTED]', '--force', 'jane']],
    'the scheme and the token in one argument' => [['--authorization=Bearer abc123', 'jane'], ['--authorization=[REDACTED]', 'jane']],
    'another scheme glued to its header' => [['-H', 'Authorization:Token', 'abc123', '-v'], ['-H', 'Authorization:[REDACTED]', '[REDACTED]', '-v']],
    'an option that is not sensitive' => [['--auth=Basic', 'jane'], ['--auth=Basic', 'jane']],
]);

test('an option or a header after a scheme keeps its own value redacted', function (array $arguments, array $expected): void {
    expect(consoleErrorPayload(['artisan', 'call', ...$arguments])['console_arguments'])->toBe(['artisan', 'call', ...$expected]);
})->with([
    'an option and its value' => [['--token-type', 'bearer', '--password', 'hunter2'], ['--token-type', 'bearer', '--password', '[REDACTED]']],
    'an option after an equals sign' => [['--token-type=bearer', '--client-secret', 's3cr3t'], ['--token-type=bearer', '--client-secret', '[REDACTED]']],
    'an option with its value' => [['--token-type=bearer', '--password=hunter2', 'jane'], ['--token-type=bearer', '--password=[REDACTED]', 'jane']],
    'a name in capitals' => [['--token-type=bearer', '--API-KEY', 'abc123'], ['--token-type=bearer', '--API-KEY', '[REDACTED]']],
    'a name that can be a credential' => [['--token-type=bearer', '--oauth2Secret', 'abc123'], ['--token-type=bearer', '[REDACTED]', '[REDACTED]']],
    'a name behind a single dash' => [['--token-type=bearer', '-password', 'hunter2'], ['--token-type=bearer', '[REDACTED]', '[REDACTED]']],
    'a short option' => [['--token-type=bearer', '-p', 'jane'], ['--token-type=bearer', '-p', 'jane']],
    'a flag and an argument' => [['--token-type=bearer', '--force', 'jane'], ['--token-type=bearer', '--force', 'jane']],
    'after a header' => [['-H', 'Authorization:', '--password', 'hunter2'], ['-H', 'Authorization:', '--password', '[REDACTED]']],
    'after a header and its scheme' => [['-H', 'Authorization: Bearer', '--password=hunter2'], ['-H', 'Authorization: Bearer', '--password=[REDACTED]']],
    'after a scheme that is an argument' => [['-H', 'Authorization:', 'Bearer', '--password', 'hunter2'], ['-H', 'Authorization:', 'Bearer', '--password', '[REDACTED]']],
    'after a scheme with another name' => [['--authorization', 'Token', '--password', 'hunter2'], ['--authorization', '[REDACTED]', '--password', '[REDACTED]']],
    'after the parameters of a digest' => [['--authorization=Digest', 'response=abc123,', '--password=hunter2'], ['--authorization=Digest', '[REDACTED]', '--password=[REDACTED]']],
    'a header' => [['--token-type=bearer', 'Authorization:', 'Bearer', 'abc123'], ['--token-type=bearer', '[REDACTED]', 'Bearer', '[REDACTED]']],
    'a header taken for the value of a flag' => [['--show-token', 'Authorization: Bearer', 'abc123', 'jane'], ['--show-token', '[REDACTED]', '[REDACTED]', 'jane']],
    'a header glued to its option' => [['--token-type=bearer', '-HX-Api-Key:', 'abc123', 'jane'], ['--token-type=bearer', '[REDACTED]', '[REDACTED]', 'jane']],
    'a credential that starts with a dash' => [['--authorization=Bearer', '-abc123', 'jane'], ['--authorization=Bearer', '[REDACTED]', 'jane']],
    'a credential that starts with two' => [['--authorization', 'Token', '--aB3xYz', 'jane'], ['--authorization', '[REDACTED]', '[REDACTED]', 'jane']],
]);

test('a scheme behind a quote that is still open has its credential in the next argument', function (string $option): void {
    $payload = consoleErrorPayload(['artisan', 'call', $option, 'S3cr3t"', 'jane']);

    expect($payload['console_arguments'])->toBe(['artisan', 'call', $option, '[REDACTED]', 'jane'])
        ->and($payload['console_command'])->not->toContain('S3cr3t');
})->with([
    'an option' => ['--authorization="Bearer'],
    'a header' => ['--header="Authorization: Bearer'],
    'json' => ['--data={"authorization":"Bearer'],
]);

test('a console command line longer than its limit is cut after its secrets are redacted', function (): void {
    $payload = consoleErrorPayload(['artisan', ...array_fill(0, 80, '--password'), 'hunter2', ...array_fill(0, 2_000, 'file.csv')]);

    expect(mb_strlen($payload['console_command']))->toBe(1_000)
        ->and($payload['console_command'])->toContain('--password [REDACTED] file.csv')
        ->toEndWith('... (truncated)')
        ->and($payload['console_arguments'])->toHaveCount(50);
});

/**
 * A minified or generated source line would otherwise bloat the item on its
 * own. The suffix sits OUTSIDE the cap here, unlike every other truncated
 * field: the context field has no cap of its own, so the fifteen-character
 * overshoot per line is harmless and this is what both SDKs have always sent.
 */
test('an over-long source line is capped inside the preview and keeps its newline', function (): void {
    $file = tempDirectory().'/minified.php';
    file_put_contents($file, "short line\n".str_repeat('x', 5_000)."\nlast line\n");

    $exception = new Exception('Something broke');
    (new ReflectionProperty(Exception::class, 'file'))->setValue($exception, $file);
    (new ReflectionProperty(Exception::class, 'line'))->setValue($exception, 2);

    $lines = explode("\n", (string) errorBuilder()->build($exception, ErrorContext::provided(isConsole: true))['context']);

    expect($lines[0])->toBe('short line')
        ->and(mb_strlen($lines[1]))->toBe(2_000 + mb_strlen(StringLimit::SUFFIX))
        ->and($lines[1])->toEndWith(StringLimit::SUFFIX)
        ->and($lines[2])->toBe('last line');
});
