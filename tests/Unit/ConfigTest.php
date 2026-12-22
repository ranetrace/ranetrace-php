<?php

declare(strict_types=1);

use Ranetrace\Php\Config;

test('it ships the documented defaults', function (): void {
    $config = new Config;

    expect($config->get('enabled'))->toBeTrue()
        ->and($config->get('key'))->toBe('')
        ->and($config->get('fingerprint_salt'))->toBeNull()
        ->and($config->get('base_url'))->toBe('https://api.ranetrace.com/v1')
        ->and($config->get('framework'))->toBeNull()
        ->and($config->get('framework_version'))->toBeNull()
        ->and($config->get('user_resolver'))->toBeNull()
        ->and($config->get('flush_on_shutdown'))->toBeTrue();
});

test('it ships the documented feature defaults', function (): void {
    $config = new Config;

    expect($config->get('errors.enabled'))->toBeTrue()
        ->and($config->get('errors.timeout'))->toBe(10)
        ->and($config->get('errors.capture_user_email'))->toBeFalse()
        ->and($config->get('errors.capture_source'))->toBeTrue()
        ->and($config->get('events.enabled'))->toBeTrue()
        ->and($config->get('events.timeout'))->toBe(10)
        ->and($config->get('logging.enabled'))->toBeFalse()
        ->and($config->get('logging.level'))->toBe('notice')
        ->and($config->get('logging.excluded_channels'))->toBe([])
        ->and($config->get('javascript_errors.enabled'))->toBeFalse()
        ->and($config->get('javascript_errors.throttle'))->toBe('60,1')
        ->and($config->get('javascript_errors.sample_rate'))->toBe(1.0)
        ->and($config->get('javascript_errors.capture_console_errors'))->toBeFalse()
        ->and($config->get('javascript_errors.max_breadcrumbs'))->toBe(20)
        ->and($config->get('javascript_errors.allowed_origins'))->toBe([]);
});

test('it ships the documented batch, scrubbing and internal logging defaults', function (): void {
    $config = new Config;

    expect($config->get('batch.max_buffer_size'))->toBe(5000)
        ->and($config->get('batch.lock_wait'))->toBe(1)
        ->and($config->get('scrubbing.extra_keys'))->toBe([])
        ->and($config->get('internal_logging.enabled'))->toBeTrue()
        ->and($config->get('internal_logging.level'))->toBe('debug')
        ->and($config->get('internal_logging.days'))->toBe(14)
        ->and($config->get('internal_logging.stderr_fallback'))->toBeTrue();
});

test('the default ignored javascript errors match the fifteen shipped patterns', function (): void {
    $ignored = (new Config)->get('javascript_errors.ignored_errors');

    expect($ignored)->toHaveCount(15)
        ->and($ignored)->toContain('ResizeObserver loop limit exceeded')
        ->and($ignored)->toContain('Script error.')
        ->and($ignored)->toContain('ChunkLoadError')
        ->and($ignored)->toContain('Illegal invocation');
});

/**
 * `IgnoredErrors` reads this value in both SDKs, and the Laravel SDK hands it
 * over as Laravel's config holds it. A coercion here would make `null`, `''`
 * or a comma string mean something else in this SDK than in that one.
 */
test('the ignored javascript errors are handed on as configured', function (mixed $configured): void {
    $config = new Config(['javascript_errors' => ['ignored_errors' => $configured]]);

    expect($config->get('javascript_errors.ignored_errors'))->toBe($configured);
})->with([
    'null' => [null],
    'an empty string' => [''],
    'a comma string' => ['Script error.,Load failed'],
    'a string spelling an environment file can hold' => ['null'],
    'false' => [false],
    'an empty list' => [[]],
    'a list' => [['Only this one']],
]);

test('buffer path defaults under the system temp directory', function (): void {
    expect((new Config)->get('buffer_path'))->toBe(sys_get_temp_dir().'/ranetrace-buffer');
});

test('the base url drops a trailing slash and falls back to the default when blank', function (mixed $configured, string $resolved): void {
    expect((new Config(['base_url' => $configured]))->baseUrl())->toBe($resolved);
})->with([
    'a trailing slash' => ['https://api.example.test/v1/', 'https://api.example.test/v1'],
    'blank' => ['', 'https://api.ranetrace.com/v1'],
    'null' => [null, 'https://api.ranetrace.com/v1'],
]);

test('project root defaults to the directory holding the composer autoloader', function (): void {
    $root = (new Config)->get('project_root');

    expect($root)->toBeString()
        ->and(is_dir($root))->toBeTrue()
        ->and(is_file($root.'/composer.json'))->toBeTrue();
});

/**
 * PHP names a loaded file by its real path, so a root spelled any other way is
 * the start of none of them.
 */
test('a configured project root is resolved to its real path', function (string $spelling): void {
    $base = (string) realpath(tempDirectory());
    mkdir($base.'/releases/1/public', 0775, true);
    symlink($base.'/releases/1', $base.'/current');

    withEnv('RANETRACE_PROJECT_ROOT', $base.$spelling);

    expect((new Config)->get('project_root'))->toBe($base.'/releases/1')
        ->and((new Config(['project_root' => $base.$spelling]))->get('project_root'))->toBe($base.'/releases/1');
})->with([
    'a symlink to the release' => ['/current'],
    'a trailing separator after the symlink' => ['/current/'],
    'a path that climbs out of a directory' => ['/releases/1/public/..'],
]);

test('a project root that does not resolve is kept as given', function (string $root): void {
    expect((new Config(['project_root' => $root]))->get('project_root'))->toBe($root);
})->with([
    'a directory that does not exist' => ['/srv/nowhere/../app'],
    'an empty root' => [''],
    'a relative root, which would resolve against the working directory' => ['src'],
]);

test('environment falls back to APP_ENV and then to production', function (): void {
    withEnv('APP_ENV', 'staging');
    expect((new Config)->get('environment'))->toBe('staging');

    withEnv('APP_ENV', null);
    expect((new Config)->get('environment'))->toBe('production');
});

test('environment variables fill in the keys the config array omits', function (): void {
    withEnv('RANETRACE_KEY', 'env-key');
    withEnv('RANETRACE_ERRORS_TIMEOUT', '25');
    withEnv('RANETRACE_LOGGING_ENABLED', 'true');
    withEnv('RANETRACE_JAVASCRIPT_ERRORS_SAMPLE_RATE', '0.25');
    withEnv('RANETRACE_BASE_URL', 'https://api.example.test/v1');

    $config = new Config;

    expect($config->key())->toBe('env-key')
        ->and($config->get('errors.timeout'))->toBe(25)
        ->and($config->get('logging.enabled'))->toBeTrue()
        ->and($config->get('javascript_errors.sample_rate'))->toBe(0.25)
        ->and($config->get('base_url'))->toBe('https://api.example.test/v1');
});

test('it reads the string spellings an environment file can hold', function (): void {
    withEnv('RANETRACE_ENABLED', 'false');
    withEnv('RANETRACE_ERRORS_ENABLED', '0');
    withEnv('RANETRACE_FINGERPRINT_SALT', 'null');

    $config = new Config;

    expect($config->get('enabled'))->toBeFalse()
        ->and($config->get('errors.enabled'))->toBeFalse()
        ->and($config->get('fingerprint_salt'))->toBeNull();
});

/**
 * A host that fills these arrays itself can put a real boolean in them.
 */
test('a boolean in $_ENV or $_SERVER is read as the word for it', function (): void {
    foreach (['RANETRACE_ENABLED', 'RANETRACE_ERRORS_ENABLED', 'RANETRACE_LOGGING_ENABLED'] as $name) {
        withEnv($name, null);
    }

    $_ENV['RANETRACE_ENABLED'] = false;
    $_SERVER['RANETRACE_ERRORS_ENABLED'] = false;
    $_ENV['RANETRACE_LOGGING_ENABLED'] = true;

    $config = new Config;

    expect($config->get('enabled'))->toBeFalse()
        ->and($config->get('errors.enabled'))->toBeFalse()
        ->and($config->get('logging.enabled'))->toBeTrue()
        ->and($config->unreadSwitches())->toBe([]);
});

/**
 * `getenv()` answers false for a variable that is not set, and a host can copy
 * that into these arrays.
 */
test('a boolean false for a setting that is no switch means not set', function (): void {
    foreach (['RANETRACE_KEY', 'RANETRACE_ERRORS_TIMEOUT', 'APP_ENV'] as $name) {
        withEnv($name, null);
        $_ENV[$name] = false;
    }

    $config = new Config;

    expect($config->get('key'))->toBe('')
        ->and($config->get('errors.timeout'))->toBe(10)
        ->and($config->get('environment'))->toBe('production');
});

/**
 * An environment file with Windows line endings leaves a carriage return at
 * the end of every value, and `true` with one after it is not `true`.
 */
test('an environment value is read without the whitespace around it', function (string $variable, string $value, string $dotKey, mixed $expected): void {
    withEnv($variable, $value);

    expect((new Config)->get($dotKey))->toBe($expected);
})->with([
    'a switch turned on' => ['RANETRACE_LOGGING_ENABLED', "true\r", 'logging.enabled', true],
    'a switch turned on with 1' => ['RANETRACE_LOGGING_ENABLED', ' 1 ', 'logging.enabled', true],
    'a switch turned off' => ['RANETRACE_ERRORS_ENABLED', "false\r", 'errors.enabled', false],
    'a url' => ['RANETRACE_BASE_URL', " https://api.example.test/v1\r", 'base_url', 'https://api.example.test/v1'],
    'a level' => ['RANETRACE_LOGGING_LEVEL', "warning\r", 'logging.level', 'warning'],
    'an unset spelling' => ['RANETRACE_FRAMEWORK', "null\r", 'framework', null],
    'a path that ends in a byte that is not valid UTF-8' => ['RANETRACE_BUFFER_PATH', "/srv/caf\xE9\r", 'buffer_path', "/srv/caf\xE9"],
    'a list, with the spaces inside its items kept' => ['RANETRACE_LOGGING_EXCLUDED_CHANNELS', " slow queries , audit\r", 'logging.excluded_channels', ['slow queries', 'audit']],
    'the application environment' => ['APP_ENV', "staging\r", 'environment', 'staging'],
]);

/**
 * Every byte of the salt goes into the hashes, so reading it any other way
 * would give every visitor a new one.
 */
test('the fingerprint salt keeps the whitespace around it', function (): void {
    withEnv('RANETRACE_FINGERPRINT_SALT', ' salt ');

    expect((new Config)->get('fingerprint_salt'))->toBe(' salt ');
});

test('an on/off setting reads true, false, 1 and 0 and is off for anything else', function (mixed $value, bool $expected, array $unread): void {
    $config = new Config(['errors' => ['enabled' => $value]]);

    expect($config->get('errors.enabled'))->toBe($expected)
        ->and($config->unreadSwitches())->toBe($unread === [] ? [] : ['errors.enabled' => $unread[0]]);

    if (! is_string($value)) {
        return;
    }

    withEnv('RANETRACE_ERRORS_ENABLED', $value);

    expect((new Config)->get('errors.enabled'))->toBe($expected)
        ->and((new Config)->unreadSwitches())->toBe($unread === [] ? [] : ['RANETRACE_ERRORS_ENABLED' => $unread[0]]);
})->with([
    'true' => [true, true, []],
    'the word true' => ['true', true, []],
    'the word true in another case' => ['TRUE', true, []],
    '1' => ['1', true, []],
    'the number 1' => [1, true, []],
    'false' => [false, false, []],
    'the word false in another case' => ['False', false, []],
    '0' => ['0', false, []],
    'the number 0' => [0, false, []],
    'blank' => ['', false, []],
    'only spaces' => ['  ', false, []],
    'null' => [null, false, []],
    'on' => ['on', false, ['on']],
    'yes' => ['yes', false, ['yes']],
    'off' => ['off', false, ['off']],
    'another number' => [2, false, ['2']],
    'something that is no word' => [[], false, ['array']],
    'a value that may be a secret' => ['rt_live_0123456789abcdef0123456789', false, ['rt_live_0123456789ab']],
]);

test('list-valued keys accept a comma separated environment variable', function (): void {
    withEnv('RANETRACE_SCRUBBING_EXTRA_KEYS', 'x_signature, internal_seed');
    withEnv('RANETRACE_JAVASCRIPT_ERRORS_ALLOWED_ORIGINS', 'https://a.test,https://b.test');

    $config = new Config;

    expect($config->get('scrubbing.extra_keys'))->toBe(['x_signature', 'internal_seed'])
        ->and($config->get('javascript_errors.allowed_origins'))->toBe(['https://a.test', 'https://b.test']);
});

test('a lock wait of part of a second is kept', function (): void {
    withEnv('RANETRACE_BATCH_LOCK_WAIT', '1.5');

    expect((new Config)->lockWait())->toBe(1.5)
        ->and((new Config(['batch' => ['lock_wait' => 0.5]]))->lockWait())->toBe(0.5);
});

test('the config array wins over the environment', function (): void {
    withEnv('RANETRACE_KEY', 'env-key');
    withEnv('RANETRACE_ERRORS_TIMEOUT', '25');

    $config = new Config(['key' => 'array-key', 'errors' => ['timeout' => 3]]);

    expect($config->key())->toBe('array-key')
        ->and($config->get('errors.timeout'))->toBe(3);
});

test('it reads nested values by dot key and returns the fallback for anything missing', function (): void {
    $config = new Config(['logging' => ['level' => 'warning']]);

    expect($config->get('logging.level'))->toBe('warning')
        ->and($config->get('logging.nope'))->toBeNull()
        ->and($config->get('logging.nope', 'fallback'))->toBe('fallback')
        ->and($config->get('nope.nope.nope', 7))->toBe(7);
});

test('unknown keys are kept rather than rejected, so a newer host config still boots', function (): void {
    $config = new Config(['future_feature' => ['enabled' => true, 'mode' => 'fast']]);

    expect($config->get('future_feature.mode'))->toBe('fast')
        ->and($config->get('errors.timeout'))->toBe(10);
});

test('enabled requires the master switch, the feature switch and a key', function (): void {
    expect((new Config(['key' => 'k']))->enabled('errors'))->toBeTrue()
        ->and((new Config(['key' => 'k']))->enabled())->toBeTrue()
        ->and((new Config(['key' => '']))->enabled('errors'))->toBeFalse()
        ->and((new Config(['key' => 'k', 'enabled' => false]))->enabled('errors'))->toBeFalse()
        ->and((new Config(['key' => 'k']))->enabled('logging'))->toBeFalse()
        ->and((new Config(['key' => 'k', 'logging' => ['enabled' => true]]))->enabled('logging'))->toBeTrue();
});

test('enabled is false for a feature the config does not know', function (): void {
    expect((new Config(['key' => 'k']))->enabled('page_visits'))->toBeFalse();
});

test('key returns an empty string when nothing configured one', function (): void {
    expect((new Config)->key())->toBe('')
        ->and((new Config(['key' => null]))->key())->toBe('');
});

test('a key of nothing but whitespace counts as missing and keeps capture off', function (string $key): void {
    $config = new Config(['key' => $key]);

    expect($config->key())->toBe('')
        ->and($config->enabled())->toBeFalse()
        ->and($config->enabled('errors'))->toBeFalse();
})->with([
    'a space' => [' '],
    'tabs and newlines' => ["\t\n "],
]);

test('a whitespace-only key from the environment counts as missing', function (): void {
    withEnv('RANETRACE_KEY', "\t\n ");

    $config = new Config;

    expect($config->key())->toBe('')
        ->and($config->enabled('errors'))->toBeFalse();
});

test('a real key padded with whitespace is trimmed', function (): void {
    withEnv('RANETRACE_KEY', " env-key\n");

    expect((new Config(['key' => '  array-key  ']))->key())->toBe('array-key')
        ->and((new Config)->key())->toBe('env-key');
});

test('a non-string key is a loud configuration error', function (): void {
    new Config(['key' => 12345]);
})->throws(InvalidArgumentException::class, 'must be a string');

test('a user resolver that is not callable is a loud configuration error', function (): void {
    new Config(['user_resolver' => 'not-a-function']);
})->throws(InvalidArgumentException::class, 'must be callable or null');

test('a callable user resolver is accepted and returned as given', function (): void {
    $resolver = static fn (): array => ['id' => 7, 'email' => null];

    $config = new Config(['key' => 'k', 'user_resolver' => $resolver]);

    expect($config->get('user_resolver'))->toBe($resolver)
        ->and(($config->get('user_resolver'))())->toBe(['id' => 7, 'email' => null]);
});

test('framework identity is configurable from the array or the environment', function (): void {
    withEnv('RANETRACE_FRAMEWORK', 'symfony');
    withEnv('RANETRACE_FRAMEWORK_VERSION', '7.2.1');

    expect((new Config)->get('framework'))->toBe('symfony')
        ->and((new Config)->get('framework_version'))->toBe('7.2.1')
        ->and((new Config(['framework' => 'slim']))->get('framework'))->toBe('slim');
});

test('all returns the resolved config including unknown keys', function (): void {
    $all = (new Config(['key' => 'k', 'custom' => 1]))->all();

    expect($all['key'])->toBe('k')
        ->and($all['custom'])->toBe(1)
        ->and($all['batch']['max_buffer_size'])->toBe(5000);
});
