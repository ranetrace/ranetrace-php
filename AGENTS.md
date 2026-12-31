# Ranetrace PHP SDK: agent reference

Quick reference for agents working in an application that uses `ranetrace/ranetrace-php`. For working **on** this package, read `CLAUDE.md` instead.

## What this package is

`ranetrace/ranetrace-php` is the framework-agnostic PHP SDK for [Ranetrace](https://ranetrace.com). It captures errors, log records, custom events and browser JavaScript errors, buffers them to a local file spool, and ships them to the Ranetrace API in batches.

- Namespace `Ranetrace\Php\`. The one class a host touches is `Ranetrace\Php\Ranetrace`.
- Requires PHP `^8.4`, `ext-curl`, `ext-json`, `ext-mbstring`, `monolog/monolog ^3`, `psr/log ^3`.
- No queue, no container, no framework. Anything it cannot discover is configuration.
- Website analytics is **not** in this SDK. It needs request middleware and stays a `ranetrace/ranetrace-laravel` feature.
- In a Laravel application, use `ranetrace/ranetrace-laravel` instead. It requires this package for its shared internals and does its own wiring, so do not also call `Ranetrace::init()` or `registerErrorHandlers()` there: that adds a second, separately configured capture path next to Laravel's.

## Install and bootstrap

```bash
composer require ranetrace/ranetrace-php
```

```php
use Monolog\Logger;
use Ranetrace\Php\Ranetrace;

$ranetrace = Ranetrace::init([
    'key' => getenv('RANETRACE_KEY') ?: '',
    'environment' => getenv('APP_ENV') ?: 'production',
    'framework' => 'Symfony',              // optional, both default to null
    'framework_version' => \Symfony\Component\HttpKernel\Kernel::VERSION,
    'user_resolver' => static fn (): ?array => ['id' => 1, 'email' => 'a@b.test'],
]);

$ranetrace->registerErrorHandlers();       // required for automatic capture

$logger = new Logger('app');
$logger->pushHandler($ranetrace->monologHandler());
```

`Ranetrace::init()` stores the instance; `Ranetrace::instance()` returns it or `null`. `new Ranetrace([...])` builds one without the static. Config keys are nested arrays (`'logging' => ['enabled' => true]`) and every key falls back to its `RANETRACE_*` environment variable, then to the default.

## Public API

| Call | Does |
|---|---|
| `Ranetrace::init(array $config): self` | Build and remember the instance. |
| `Ranetrace::instance(): ?self` | The remembered instance, or null. |
| `registerErrorHandlers(): void` | Install the exception and fatal-shutdown handlers. One set per process: called again, on this or another instance, the last instance to register reports. |
| `report(Throwable $e): void` | Capture one throwable. Never throws. |
| `trackEvent(string $name, array $properties = [], int\|string\|null $userId = null): void` | Buffer one event. Throws `InvalidArgumentException` on an invalid name. |
| `events(): Events\EventTracker` | `sale()`, `productAddedToCart()`, `userRegistered()`, `userLoggedIn()`, `pageView()`, `custom()`. |
| `monologHandler(int\|string\|Level\|null $level = null): Logging\RanetraceHandler` | Monolog handler; default level is `logging.level` (`notice`), not Monolog's `debug`. |
| `javascriptSnippet(array $options = []): string` | `<script>` tag. `endpoint` is **required** (throws without it); `nonce` optional. Empty string when the feature is off. |
| `relay(): JavaScript\Relay` | `handle()` for superglobals (reads `php://input` + `$_SERVER`, echoes JSON), `handleRequest(array $server, array $payload): RelayResponse` for a framework. |
| `flush(?string $type = null): void` | Drain the buffer now. `flushQuietly()` is the never-throw variant. |
| `heartbeat(): void` | Tell Ranetrace the worker ran. Sends at most one request every 5 minutes, however often it is called. For a scheduled job only, never a web request. `vendor/bin/ranetrace-flush` calls it. Never throws. |
| `sendTest(): Worker\TestReport` | Send one test error and one test event straight to the API, beside the buffer. `accepted()` says whether the API took at least one, `render()` is the text `vendor/bin/ranetrace-test` prints. |
| `config(): Config`, `buffer(): Buffer\FileBuffer`, `pauses(): Buffer\PauseStore` | Diagnostics. |
| `withHttpClient(HttpClientInterface $http): self` | Replace the transport (proxy, mTLS, tests). |

Event names must be snake_case, 3 to 50 characters, starting with a letter: `/^[a-z][a-z0-9_]*$/D`. The API refuses every other name, so there is no option to skip the check. The name is checked while events are off as well. To keep a name from another system, track the event under a valid name and put the original in a property.

## Environment variables

| Variable | Config key | Default |
|---|---|---|
| `RANETRACE_ENABLED` | `enabled` | `true` |
| `RANETRACE_KEY` | `key` | empty (nothing is captured without it) |
| `RANETRACE_BASE_URL` | `base_url` | `https://api.ranetrace.com/v1` |
| `RANETRACE_ENVIRONMENT` | `environment` | `APP_ENV`, else `production`. The name is sent as at most 50 characters, and a longer one is cut. A blank one is sent as `production` |
| `RANETRACE_PROJECT_ROOT` | `project_root` | resolved from Composer's autoloader location. An absolute path you set is resolved to its real path |
| `RANETRACE_BUFFER_PATH` | `buffer_path` | `sys_get_temp_dir().'/ranetrace-buffer-'` and the first 12 characters of the key's SHA-256 hash; without a key `sys_get_temp_dir().'/ranetrace-buffer'` |
| `RANETRACE_FRAMEWORK` | `framework` | `null` |
| `RANETRACE_FRAMEWORK_VERSION` | `framework_version` | `null` |
| `RANETRACE_FINGERPRINT_SALT` | `fingerprint_salt` | falls back to the API key |
| `RANETRACE_FLUSH_ON_SHUTDOWN` | `flush_on_shutdown` | `true` |
| (config only) | `user_resolver` | `null`, must be callable returning `?array{id, email}`. A resolver that throws costs the item its user, never the item |
| `RANETRACE_ERRORS_ENABLED` | `errors.enabled` | `true` |
| `RANETRACE_ERRORS_TIMEOUT` | `errors.timeout` | `10` |
| `RANETRACE_ERRORS_CAPTURE_USER_EMAIL` | `errors.capture_user_email` | `false` |
| `RANETRACE_ERRORS_CAPTURE_SOURCE` | `errors.capture_source` | `true` (source lines leave the host) |
| `RANETRACE_EVENTS_ENABLED` | `events.enabled` | `true` |
| `RANETRACE_EVENTS_TIMEOUT` | `events.timeout` | `10` |
| `RANETRACE_LOGGING_ENABLED` | `logging.enabled` | **`false`** |
| `RANETRACE_LOGGING_LEVEL` | `logging.level` | `notice` |
| `RANETRACE_LOGGING_EXCLUDED_CHANNELS` | `logging.excluded_channels` | `[]` (csv in env) |
| `RANETRACE_LOGGING_TIMEOUT` | `logging.timeout` | `10` |
| `RANETRACE_JAVASCRIPT_ERRORS_ENABLED` | `javascript_errors.enabled` | **`false`** |
| `RANETRACE_JAVASCRIPT_ERRORS_SAMPLE_RATE` | `javascript_errors.sample_rate` | `1.0` |
| `RANETRACE_JAVASCRIPT_ERRORS_CAPTURE_CONSOLE_ERRORS` | `javascript_errors.capture_console_errors` | `false` |
| `RANETRACE_JAVASCRIPT_ERRORS_MAX_BREADCRUMBS` | `javascript_errors.max_breadcrumbs` | `20` |
| `RANETRACE_JAVASCRIPT_ERRORS_ALLOWED_ORIGINS` | `javascript_errors.allowed_origins` | `[]` (csv in env) |
| `RANETRACE_JAVASCRIPT_ERRORS_THROTTLE` | `javascript_errors.throttle` | `'60,1'` (carried for parity, **not enforced**) |
| `RANETRACE_JAVASCRIPT_ERRORS_TIMEOUT` | `javascript_errors.timeout` | `10` |
| (config only) | `javascript_errors.ignored_errors` | 15 built-in noise patterns |
| `RANETRACE_BATCH_MAX_BUFFER_SIZE` | `batch.max_buffer_size` | `5000` |
| `RANETRACE_BATCH_LOCK_WAIT` | `batch.lock_wait` | `1`, in seconds, and `0.5` is half of one |
| `RANETRACE_SCRUBBING_EXTRA_KEYS` | `scrubbing.extra_keys` | `[]` (csv in env, added to built-ins) |
| `RANETRACE_INTERNAL_LOGGING_ENABLED` | `internal_logging.enabled` | `true` |
| `RANETRACE_INTERNAL_LOGGING_LEVEL` | `internal_logging.level` | `debug` |
| `RANETRACE_INTERNAL_LOGGING_DAYS` | `internal_logging.days` | `14` |
| `RANETRACE_INTERNAL_STDERR_FALLBACK` | `internal_logging.stderr_fallback` | `true` |

`enabled()` requires all three: the master switch, the feature's own switch, and a key that is not blank (the key is trimmed where `Config` reads it).

Whitespace around a value in the environment is dropped, a Windows line ending included, except around `RANETRACE_FINGERPRINT_SALT`, where every byte counts. A value passed to `init()` is read as given, apart from the key and the environment name.

Keep each `*_TIMEOUT` at 8 seconds or more. The server takes up to 8 seconds over a batch, and a client that gives up sooner sends a batch again that the server already stored.

## Required wiring

Two things are not automatic. Without either, the SDK captures or delivers nothing.

1. **`$ranetrace->registerErrorHandlers();`** installs `set_exception_handler` (chains the previous handler; rethrows when there was none, so PHP's own uncaught-exception output and non-zero exit survive) and a `register_shutdown_function` for fatals (`E_ERROR`, `E_PARSE`, `E_CORE_ERROR`, `E_COMPILE_ERROR`, `E_USER_ERROR`). `set_error_handler` is deliberately not installed: notices, warnings and deprecations are out of scope. `report()` works without any of this.
2. **A flush path.** Captured items sit in the file spool until a flush ships them. `flush_on_shutdown` is `true` by default, which covers the simplest deployment. That flush runs after every shutdown function registered before the shutdown began, your own included, so a fatal error and anything they capture are sent by the same process. When it has something to send, it closes the session and the response first (`fastcgi_finish_request()` or `litespeed_finish_request()`), so the visitor does not wait. Apache's module cannot do that: set `flush_on_shutdown` to `false` there and use cron. For steady throughput add cron:

```cron
* * * * * /path/to/app/vendor/bin/ranetrace-flush >/dev/null 2>&1
```

The line discards the command's output, so run `vendor/bin/ranetrace-flush` once by hand as the user of the cron job, with the cron job's environment, to check it: it prints nothing and exits `0` when it has a key and can use the buffer. It prints one line on stderr per problem and exits `1` when `RANETRACE_KEY` is not set in its environment, or when it cannot use the buffer.

Every minute matches the API's 60 requests per minute per endpoint for each website (all keys of one website share it); one run sends at most one batch per type. The binary is configured **entirely from the environment** (a cron entry has no bootstrap), so a key the application loads from a `.env` file or sets in its bootstrap does not reach it. It sets `flush_on_shutdown => false` for itself, prints nothing on success, exits `1` when it could not run, when `RANETRACE_KEY` is not set (unless `RANETRACE_ENABLED=false` and nothing waits, which stays quiet) or when it cannot use the buffer (run as a user other than the web server's, or a buffer directory it cannot create), and takes `--type=errors|events|logs|javascript_errors`. Shutdown flush and cron compose safely: a batch is locked by the process that sends it, and goes out again when that process ends without an answer.

**The cron job also tells Ranetrace that the worker runs.** The SDK sends nothing while the buffer is empty, so without a signal Ranetrace cannot tell an application with nothing to report from one whose cron job stopped. After each flush `vendor/bin/ranetrace-flush` sends a heartbeat to `POST {base}/heartbeat`, at most one every 5 minutes. It carries the SDK's name and the package version (`{"sdk": "php", "sdk_version": "v1.7.0"}`) and nothing else.

- It is sent when `RANETRACE_KEY` is set, `RANETRACE_ENABLED` is not `false`, the API has not rejected the key, which pauses everything for a while and the command can use the buffer. `--type` makes no difference.
- The flush at the end of a web request (`flush_on_shutdown`) never sends one. It stops whenever a site has no visitors, which would read as an application that stopped. So an application without the cron job sends no heartbeat and is never judged by one.
- What the API answers changes nothing: no pause, no retry before the next 5 minutes, the same exit code and no output. A heartbeat that was not accepted writes one `Heartbeat was not accepted` line to the internal log; an accepted one writes `Heartbeat sent` at debug level.
- The time of the last attempt is the `heartbeat` key of `{buffer_path}/state.json`. Until the first capture there is no buffer directory to keep it in, so `ranetrace-flush` then sends one on every run.
- A host that flushes from a scheduled job of its own, because its key is set in its bootstrap, calls `$ranetrace->heartbeat()` there after `$ranetrace->flush()`. Do not call it from a request, a shutdown function or anything else that only runs while the site has visitors.

A spool that nothing drains is kept until it is delivered, up to `batch.max_buffer_size` items per type, with the oldest dropped first beyond that. So with no cron and almost no traffic, captured data waits on disk for the next flush, and below the cap the SDK drops nothing, however long that takes. It lasts as long as its directory does: the default is in the system temp directory, which a reboot or a temp cleaner can empty. Set `RANETRACE_BUFFER_PATH` to a directory that is kept when captured data has to outlast either.

### Verify the install

```bash
vendor/bin/ranetrace-test
```

Run it as the user the web server runs as. It does not create the buffer directory: the first capture does, and until then the output says that it does not exist yet.

It captures one test error (`Test exception from Ranetrace`) and one test event (`test_event`), sends each straight to the API, and prints what the API answered per type, then the buffer path, what is waiting in it and any pauses. Exit code `0` when the API accepted at least one of the two, `1` otherwise. The test never writes to the buffer and never sets a pause; a 200 lifts a pause it disproves, such as the pause on everything a 401 left. Like the flush, the binary reads the environment only, so it does not see a key the application loads from a `.env` file or sets in its bootstrap: there, run `echo Ranetrace::instance()->sendTest()->render();` from the application's own console. The API stores an identical error once per 5 minutes, so a second run within 5 minutes reports the error as accepted, not stored.

## JavaScript relay

The host mounts it; the SDK registers no routes.

```php
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $_SERVER['REQUEST_URI'] === '/ranetrace/js-errors') {
    $ranetrace->relay()->handle();

    exit;
}
```

```php
echo $ranetrace->javascriptSnippet(['endpoint' => '/ranetrace/js-errors', 'nonce' => $cspNonce]);
```

- CSRF is replaced by a same-origin check: `Origin`, else `Referer`, must match `Host`/`SERVER_NAME` or appear in `javascript_errors.allowed_origins` (full origin or bare authority both accepted). Neither header present is allowed. The script sends no `X-CSRF-TOKEN` here because it is given no token; it can send one, and does when `ranetrace/ranetrace-laravel` renders the same script.
- `JavaScript\CaptureScript::withConfig(array $config): string` is the seam another SDK builds on: the bare script body with the given runtime config substituted, no `<script>` tag around it. It reads `sampleRate`, `maxBreadcrumbs` and `ignoredErrors` itself, as this SDK reads its own config, so a host hands those three over as configured. An application host wants `javascriptSnippet()` above instead.
- **The inlined script is minified**, under a third of the readable source's size, so it does not read well on a page. `resources/js/error-tracker.js` in this package is the readable source of exactly that script, and is the file to open when working out what it does. Nothing has to be built to use the SDK: the minified twin is committed and ships in the Composer package, so no consumer needs node or a build step.
- Set `$_SERVER['RANETRACE_SESSION_ID']` to a per-visit id if you want per-visit grouping. It is HMAC-hashed, never stored raw.
- `user_agent`, `environment`, `user_id` and `session_id` are server-added and never read from the posted payload.
- `browser_info.name` and `browser_info.version` are derived from that server-observed user agent (`Support\BrowserIdentity`), never read from the payload: one of Edge, Opera, Samsung Internet, Firefox, Chrome or Safari, and the major version (Safari keeps major.minor), or null for anything else, crawlers included.
- `javascript_errors.sample_rate` is applied once, in the browser: the script draws once for each different error on a page and sends that share of them, an error that lost its draw stays quiet when it repeats, and the relay buffers every report it is sent. The rate is part of the rendered page, so a page served from a full-page cache keeps the rate it was rendered with until that cache expires. A rate of `0` is the exception: it is an off switch the relay honours as well, so nothing is stored whoever posts. A value that is not a number, such as an environment variable left empty, is read as `1.0` by the script and the relay alike.
- `javascript_errors.ignored_errors` takes non-empty strings: a report whose message holds one of them, in any case, is dropped by the script before it is sent and by the relay. Any other entry (an empty string, a number, `null`, an array) is passed over on both sides, so write `'404'`, not `404`. A value that is not a list at all, such as `null`, `false` or a comma-separated string, is read as not configured, so the built-in patterns apply. To ignore nothing, write an empty list.
- Statuses: 200 (received, ignored by pattern, or sampled out at a rate of zero), 403 (disabled or origin rejected), 422 (validation), 500 (internal). Never throws.

## Common pitfalls

- **`buffer_path` on multi-worker or multi-user hosts.** The buffer is for one user: run the cron flush as the user the web server runs as. The directory is asked for as `0770` and gets what the umask leaves (`0750` under the usual `022`), and its files get the umask's mode (`0644` under `022`), so the directory is what keeps the payloads from other users, and a second user cannot share it. A flush run as another user drains nothing, cannot write the internal log either, and exits `1` with one line on stderr that names the buffer directory and tells you to run it as the web server's user. Multiple machines each need their own flush path. `array`-style per-process stores are exactly the problem this file buffer exists to avoid.
- **The wire contract is fixed.** A missing or wrongly typed key refuses the item. It is counted as failed and never sent again, and since a builder puts the same keys on every item of a type, one wrong key loses every item of that type. An extra key refuses an error as well, because the errors endpoint allow-lists its fields, and a heartbeat with a field of its own making is refused the same way. An extra key is dropped by the events, logs and JavaScript errors endpoints, and by the page visits endpoint the Laravel SDK sends to: the item is stored and the key's value never arrives. Never add fields to a payload, and never "enrich" a captured item on the way out. The exact shape per capture type ships in the package's `contract/` directory, readable through `Ranetrace\Php\Contract\WireContract`.
- **A captured item has a byte budget.** Each item is held to 70 KB JSON-encoded on its way to the buffer. Over that, an error is shrunk so that as much of it as fits arrives (see below); on every other type string fields above 8 KB are cut with a `... (truncated)` suffix, and free-shape array fields above 8 KB (event `properties`, log `context`) are replaced wholesale with a `_truncated` marker, and a field with a fixed shape keeps what fits (the newest JS-error `breadcrumbs`, the first `headers`) or becomes null; an item still over budget after that is dropped, and only the internal log records it. An item or field JSON cannot encode at all counts as over budget, never as empty. So do not hand the SDK a megabyte of event properties or log context expecting to read it back in the dashboard: pass an identifier and leave the bulk where it already lives.
- **An event is held to the events endpoint's limits before anything else.** The endpoint refuses an event over 5,120 bytes JSON-encoded, or with a top-level string property over 500 characters. So the SDK cuts a longer top-level string property to 500 bytes with a `... (truncated)` suffix, then replaces the largest top-level properties with a `_truncated` marker until the event fits, then `properties` as a whole, and drops the event only when even that does not fit. Each cut and each drop writes one warning to the internal log naming the event. A sale with a long products list arrives with its order id, total, currency and product count and without the list. So keep event properties to identifiers and figures: anything bulky is the first thing to go.
- **The JS relay needs host rate limiting.** It is a public unauthenticated POST and this SDK does not throttle it. `javascript_errors.throttle` is config-surface parity only. Put a limit in the framework, web server or CDN; 60/minute per client matches the Laravel SDK.
- **Internal diagnostics are isolated on purpose.** The SDK writes its own diagnostics to `{buffer_path}/internal-YYYY-MM-DD.log`, never through the host logger, so a failing send cannot be captured, buffered and re-sent in a loop. Do not route them into the application logger, and do not add anything to `excluded_channels` for loop protection.
- **Two failure postures.** Malformed config throws from the constructor (non-string `key`, non-callable `user_resolver`), and an invalid event name throws from `trackEvent()`. Everything else on a capture path is caught, written to the internal log and dropped. Do not add try/catch around capture calls expecting to see failures there.
- **`errors.capture_user_email` is off by default.** Only the user id travels until it is turned on.
- **Source lines leave the host by default.** An error carries its stack as structured frames, each with its file, line, class and function, and a few source lines (up to five either side) around each frame in your own code and around each throw site, its own and every previous exception's. Every line is secret-scrubbed first, as the message is, a window at a time so a secret that spans lines is caught. A call whose name holds a sensitive word (`setApiKey(...)`) and a short, curated list of credential-taking calls (`new PDO(...)`, `new mysqli(...)`, `mysqli_connect`, `ldap_bind`, `ftp_login`, `ssh2_auth_password`, `imap_open`, `withBasicAuth` and a few more, and `parent::__construct(...)` in a class that extends `PDO` or `mysqli`) lose every string literal among their arguments. Scrubbing does not catch a credential passed by position to a call on neither list, such as your own `connect($host, 'root', 'hunter2')`. Six kinds of secret are recognised by their value alone, wherever they stand in a source line, a message or any string in log context, event properties, breadcrumbs or an exception's `context()`: the password in a URL, with the user name and host kept (`pgsql://app:secret@db/app` arrives as `pgsql://app:[REDACTED]@db/app`), a token whose prefix says it is a credential: Stripe `sk_live_`, `rk_live_`, `whsec_` and `sk_org_` keys, AWS `AKIA` and `ASIA` access key ids, GitHub `ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_` and `github_pat_` tokens, Slack `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxe-` and `xapp-` tokens, GitLab `glpat-`, `gloas-`, `gldt-`, `glrt-`, `glrtr-`, `glcbt-`, `glptt-`, `glft-`, `glimt-`, `glagent-`, `glwt-`, `glsoat-` and `glffct-` tokens and JWTs, a Telegram bot token, on its own or in the path of a Bot API URL, where an HTTP client puts it in the message of a failed request (`https://api.telegram.org/bot<token>/sendMessage` arrives as `https://api.telegram.org/bot[REDACTED]/sendMessage`), the secret part of a Slack or Discord incoming webhook URL (`https://hooks.slack.com/services/[REDACTED]`, `https://discord.com/api/webhooks/<id>/[REDACTED]`), a password hash (bcrypt `$2a$`, `$2b$` and `$2y$`, argon2i and argon2id), and a PEM private key, which is redacted whole in a message or in data and keeps its BEGIN and END lines in source. Any other secret under a name it does not know, such as `$pin = '4821'`, is sent as written. Add such names to `scrubbing.extra_keys`. Neither the frames nor the `trace` string carry the values a function was called with, whatever `zend.exception_ignore_args` is set to: a line of `trace` reads `#0 app/Login.php(12): App\Login->attempt()`. The same goes for an exception in log context or event properties, one logged as the message, and the text PHP makes the message of a fatal error from. A trace your own code turns into a string and puts in log context or event properties keeps them, so pass the exception itself and not its `getTraceAsString()`. Before PHP 8.5, or with `fatal_error_backtraces` off, a fatal error has no stack and `frames` is null. Frames under `{project_root}/vendor` carry no source. A long stack keeps its 40 innermost and 10 outermost frames and says how many it left out, and at most 5 previous exceptions travel. To send no source line at all, set `RANETRACE_ERRORS_CAPTURE_SOURCE=false`: every frame's source and the error's own `context` and `highlight_line` are then null.
- **The project's absolute path stays on the host.** An error's `file` and its frames are sent relative to `project_root`, and the same root is taken off every path inside an error's message, trace, source lines, console command and exception context, and a log record's message, context and extra: `(View: /var/www/app/resources/views/a.blade.php)` arrives as `(View: resources/views/a.blade.php)`. The root named on its own arrives as `[project root]`, and an anonymous exception class is typed by its relative path, without the counter PHP ends its name in (`RuntimeException@anonymous app/Jobs/Import.php:3`). A path outside the root is sent as written. PHP names the files it loads by their real path, so a `project_root` you set is resolved to that: a symlink and `__DIR__.'/..'` both work, and a path written with the spelling you set is made relative as well. On a deployment reached through a symlink (`current` pointing at a release) that `project_root` does not name, the console script path is resolved to the release before the strip; any other text that names the symlinked path keeps it, so set `project_root` to the symlink when your application builds its paths from it. Also set `project_root` when the SDK cannot find it through Composer's autoloader, and do not expect to read a server path back in the dashboard.
- **A message that reads `[REDACTED]` means scrubbing failed.** When the scrubber cannot read a string (PCRE gave up, or could not compile the pattern, which a `scrubbing.extra_keys` list of more than about 9 KB in all causes, some 300 entries of 30 characters), the string is replaced whole and the item is still sent with its type, file and line. The internal log names the cause, in one line per cause a day and not one per string.
- **An over-budget error keeps as much as fits.** Over the 70 KB item budget, an error first has every string field above 8 KB cut to 8 KB with a `... (truncated)` suffix, apart from `context`, the source lines around the line that threw. In practice that is the message: the text `trace` is held to 5,000 characters when the error is built, so it is over 8 KB only when it is mostly non-ASCII. When that is enough, every frame and source line arrives. Still over, it drops frame source lines (outermost first, the first frame in your code and the throw sites last), then frames from the middle of the stack, then previous exceptions, with `context` whole. When even that does not fit, `context` itself is what is too large (a view with long lines outside ASCII, which JSON writes as six bytes a character): then `context` is cut to the whole lines around the failing line that fit in 8 KB, taken one above and one below in turn, with no suffix and with `highlight_line` moved to match, and the frames are kept as far as they fit. Last, oversize array fields are replaced. Its frames are never the reason it is dropped.
- **A float JSON cannot spell arrives as a string.** INF, -INF and NAN in a log record's context or extra, an event's properties, a throwable's `context()` or a JavaScript error's context are sent as `"INF"`, `"-INF"` and `"NAN"`, so a dashboard or query that expects a number there finds a string.
- **A throwable's own `context()` travels with its error.** A public `context()` method returning an array (Laravel's exceptions have one) is sent as the item's `exception_context`, scrubbed and trimmed to 50 top-level keys, 3 levels and 8 KB JSON-encoded. Put identifiers there, not payloads: what does not fit is dropped from the end.
- **Three conditions gate every feature:** the master switch `RANETRACE_ENABLED`, the feature's own flag, and a `RANETRACE_KEY` that is not blank. The master switch, errors and events default to on, so a missing key is the usual reason nothing is captured.
- **A cron flush without the key sends nothing and no longer pauses anything.** The flush reads the environment only, so when the application loads its key from a `.env` file or sets it in its bootstrap, the web process has the key and the cron job does not. Such a flush takes no item from the buffer and sets no pause, so it cannot hold back the web process, which shares the pause store. It writes `Skipping run, no API key is configured` to the internal log when items wait, prints `ranetrace-flush: RANETRACE_KEY is not set in this command's environment, so nothing is sent.` and the rest of that line on stderr, and exits `1`. Set `RANETRACE_KEY` in the cron job's environment. A site switched off with `RANETRACE_ENABLED=false` and nothing waiting is left quiet.

## Docs

- https://ranetrace.com/docs/php-installation
- https://ranetrace.com/docs/php-error-tracking
- https://ranetrace.com/docs/php-centralized-logging
- https://ranetrace.com/docs/php-event-tracking
- https://ranetrace.com/docs/php-javascript-errors
