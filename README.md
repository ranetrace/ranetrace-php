# Ranetrace for PHP

[![Latest Version on Packagist](https://img.shields.io/packagist/v/ranetrace/ranetrace-php.svg?style=flat-square)](https://packagist.org/packages/ranetrace/ranetrace-php)
[![Tests](https://img.shields.io/github/actions/workflow/status/ranetrace/ranetrace-php/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/ranetrace/ranetrace-php/actions/workflows/tests.yml)
[![Total Downloads](https://img.shields.io/packagist/dt/ranetrace/ranetrace-php.svg?style=flat-square)](https://packagist.org/packages/ranetrace/ranetrace-php)
[![License](https://img.shields.io/packagist/l/ranetrace/ranetrace-php.svg?style=flat-square)](LICENSE.md)

[Ranetrace](https://ranetrace.com) watches your production apps from both sides: uptime, certificates, DNS and performance from the outside; errors, logs, events and analytics from the inside. It tells you what needs your attention, why it matters and what to do.

This package is the inside half for any PHP application, from a plain PHP site to an application on a framework of its own. It has no framework dependency: it captures errors, logs, events and the JavaScript errors on your frontend, buffers them to a file on your host, and sends them to Ranetrace in batches, so capturing never waits for the API. What is sent at the end of a request goes out after the visitor has the page, on PHP-FPM, FrankenPHP and LiteSpeed. The outside half needs no package: Ranetrace checks any website from its URL alone.

Using Laravel? Install [ranetrace/ranetrace-laravel](https://github.com/ranetrace/ranetrace-laravel) instead. It wires the same capture into the framework for you and adds page-visit analytics, which this package does not have.

## What it captures

| Feature | Default | Switch | Docs |
|---|---|---|---|
| Errors: uncaught exceptions, fatal errors and the exceptions you report, with stack frames and the source lines around them | On | `RANETRACE_ERRORS_ENABLED` | [PHP error tracking](https://ranetrace.com/docs/php-error-tracking) |
| Events: the moments that matter to you, such as a sale or a sign-up | On | `RANETRACE_EVENTS_ENABLED` | [PHP event tracking](https://ranetrace.com/docs/php-event-tracking) |
| Logs: a Monolog handler for your own logger, `notice` and up | Off | `RANETRACE_LOGGING_ENABLED` | [PHP centralized logging](https://ranetrace.com/docs/php-centralized-logging) |
| JavaScript errors: the errors in your visitors' browsers, with breadcrumbs, through a relay you mount | Off | `RANETRACE_JAVASCRIPT_ERRORS_ENABLED` | [JavaScript error tracking with the PHP SDK](https://ranetrace.com/docs/php-javascript-errors) |

Nothing is captured until `RANETRACE_KEY` is set. `RANETRACE_ENABLED` is the master switch over every feature and defaults to `true`. Every setting can be passed to `Ranetrace::init()` as a config key. Each key falls back to its `RANETRACE_*` environment variable, then to its default, apart from `user_resolver` and `javascript_errors.ignored_errors`, which are set in code only.

## Install

Requires PHP 8.4 or newer, `ext-curl`, `ext-json` and `ext-mbstring`.

1. Install the package:

```bash
composer require ranetrace/ranetrace-php
```

2. Set your website's ingest key, from your Ranetrace account, in the environment of your web server and of the cron job below:

```bash
RANETRACE_KEY=your-key-here
```

3. Start the SDK once, as early in your bootstrap as you can, and install its error handlers:

```php
use Ranetrace\Php\Ranetrace;

require __DIR__.'/vendor/autoload.php'; // Composer's autoloader, if your bootstrap does not load it yet

$ranetrace = Ranetrace::init();

$ranetrace->registerErrorHandlers();
```

`registerErrorHandlers()` catches uncaught exceptions and fatal errors, and keeps the handlers your application registered before it. Anywhere later, `\Ranetrace\Php\Ranetrace::instance()` returns the same object, or `null` in a process that did not run `init()`.

To send who was signed in when something went wrong, pass a `user_resolver` to `init()`, a callable that returns `['id' => ..., 'email' => ...]` or `null`. Without it, no user is sent.

4. Send the buffer every minute from cron, as the user your web server runs as:

```cron
* * * * * /path/to/app/vendor/bin/ranetrace-flush >/dev/null 2>&1
```

The buffer is also sent when a PHP process ends, so a quiet site without cron still delivers once it has visitors; the cron job keeps a busy one flowing and sends the heartbeat that tells Ranetrace your application still reports. The command reads the environment only, so a key your application loads from a `.env` file does not reach it. Run `vendor/bin/ranetrace-flush` once by hand as that user: it prints nothing when all is well, and prints the reason and exits `1` when the key is missing or it cannot use the buffer.

5. Check it, as that same user, because a directory or file another user owns shuts your web server out:

```bash
vendor/bin/ranetrace-test
```

It sends one test error and one test event straight to the API, and prints what the API answered for each, then the state of the buffer:

```text
Ranetrace test

  Key      abcd... (RANETRACE_KEY)
  API      https://api.ranetrace.com/v1

  errors   accepted
  events   accepted

  Buffer   /tmp/ranetrace-buffer-3f9a1c0b7d2e
  Waiting  nothing
  Pauses   none

Open your website in Ranetrace to see what was accepted.
```

It exits `0` when the API accepted at least one of the two. Like the flush, it reads the environment only; when your application sets the key in its bootstrap, run `echo \Ranetrace\Php\Ranetrace::instance()->sendTest()->render();` from your own console, after `init()`, instead.

[PHP installation](https://ranetrace.com/docs/php-installation) covers the general config keys, the buffer on hosts with several users or servers, and a complete bootstrap.

### Turn on more

- **A handled exception:** `$ranetrace->report($exception);`
- **Events:** `$ranetrace->trackEvent('newsletter_signup', ['source' => 'footer']);`, or a helper such as `$ranetrace->events()->sale(orderId: 'ORDER-1', totalAmount: 89.97);`. An event name must be snake_case: any other name throws an `InvalidArgumentException`, the one capture call that raises into your code.
- **Logs:** set `RANETRACE_LOGGING_ENABLED=true` and push the handler onto your Monolog logger:

  ```php
  $logger = new \Monolog\Logger('app');
  $logger->pushHandler($ranetrace->monologHandler());
  ```

- **JavaScript errors:** set `RANETRACE_JAVASCRIPT_ERRORS_ENABLED=true`, mount the relay at a URL of your choosing and print the snippet in your layout:

```php
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $_SERVER['REQUEST_URI'] === '/ranetrace/js-errors') {
    $ranetrace->relay()->handle();

    exit;
}

echo $ranetrace->javascriptSnippet(['endpoint' => '/ranetrace/js-errors']);
```

The relay is a public endpoint and the SDK does not throttle it, so give it a rate limit in your framework, web server or CDN. 60 a minute per client matches the Laravel package.

## What leaves your application

Each feature sends what the table above describes. What a careful reader checks first:

- **Secrets are scrubbed** from every message, source line, log context, event property and breadcrumb before it is buffered: values under sensitive keys, string arguments to calls such as `setApiKey(...)`, `new PDO(...)` or `mysqli_connect(...)`, and secrets recognised by their value, such as the password in a database URL, Stripe, AWS, GitHub, GitLab and Slack tokens, JWTs, Telegram bot tokens, Slack or Discord webhook URLs, password hashes and private keys. Scrubbing cannot recognise a secret passed by position to a call of your own, or one under a name it does not know: add such names to `scrubbing.extra_keys` (`RANETRACE_SCRUBBING_EXTRA_KEYS`). [What scrubbing catches and misses](https://ranetrace.com/docs/php-error-tracking#source-lines).
- **Source lines travel by default.** An error carries up to five lines either side of the line that threw and of each frame in your own code. Frames in `vendor/` carry no lines, but when an exception is thrown inside a dependency, the lines around that throw site are sent. `RANETRACE_ERRORS_CAPTURE_SOURCE=false` keeps every source line on your host; the frames still travel as file, line, class and function.
- **The values passed to functions stay on your host**, whatever `zend.exception_ignore_args` is set to. A stack trace names each file, line and function and nothing between the parentheses: in the frames, in the text trace, and in the text of an exception you log or add to an event. What your code writes into a message or a log context itself is sent, scrubbed. That includes `getTraceAsString()` under a context key: log the exception instead.
- **Paths under your project root are sent relative to it**, and the root is taken off the paths inside messages, traces, source lines and log records too. A path outside the root is sent as written.
- **Users are known by their id**, and only with a `user_resolver` configured; the email address only when you also set `RANETRACE_ERRORS_CAPTURE_USER_EMAIL=true`. Errors and JavaScript errors carry the browser's user agent.
- **No IP address and no request body leave.** An error carries an allowlist of request headers, with every other header masked, cookies and authorization included. Events carry salted, one-way hashes of the visitor and set no cookies.

When capture itself fails, the SDK writes the reason to its own diagnostics file in the buffer directory and never raises it into your application. The two exceptions are mistakes you can fix at once: malformed config throws from `init()`, and an invalid event name from `trackEvent()`.

## For agents

**The MCP server.** Ranetrace hosts an MCP server, so an agent can investigate errors, read your monitors' verdicts and, if you allow it, resolve errors or open a maintenance window before a deploy. Nothing is installed in your application, and no token goes in your environment: the client connects over OAuth and you approve it in the browser, for one website, read-only unless you allow writes. In Claude Code:

```bash
claude mcp add --transport http ranetrace https://api.ranetrace.com/mcp
claude mcp login ranetrace
```

Other clients (claude.ai, ChatGPT, Codex, Cursor, VS Code, Gemini CLI) are in [MCP server](https://ranetrace.com/docs/mcp-server). `RANETRACE_KEY` only writes data in; it does not open the MCP server.

**The agent reference.** [AGENTS.md](AGENTS.md) ships with the package, at `vendor/ranetrace/ranetrace-php/AGENTS.md` in your application: the public API, every environment variable with its default, the required wiring and the pitfalls, condensed for an agent that installs or configures the SDK.

## Requirements

- PHP 8.4 or newer, PHP 8.6 included.
- `ext-curl`, `ext-json` and `ext-mbstring`.
- Monolog 3 and `psr/log` 3, which Composer installs with this package.
- A writable directory for the buffer, the system temp directory unless you set `RANETRACE_BUFFER_PATH`.
- Recommended: cron, or another scheduler, to run `vendor/bin/ranetrace-flush` every minute. Without it the buffer is sent only when a PHP process ends, and Ranetrace receives no heartbeat.

## Documentation and help

- Documentation: [ranetrace.com/docs](https://ranetrace.com/docs), starting at [PHP installation](https://ranetrace.com/docs/php-installation).
- Changes: [CHANGELOG.md](CHANGELOG.md), with what to do on upgrade.
- Questions and bugs: [GitHub issues](https://github.com/ranetrace/ranetrace-php/issues).
- Security vulnerabilities: email [contact@ranetrace.com](mailto:contact@ranetrace.com) rather than opening an issue.

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
