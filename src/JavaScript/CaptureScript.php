<?php

declare(strict_types=1);

namespace Ranetrace\Php\JavaScript;

use RuntimeException;

/**
 * The browser capture script, with a host's runtime config substituted into it.
 *
 * This is the one source for the script both Ranetrace SDKs serve, and every host
 * obtains it through this class. Each SDK's relay validates exactly what the
 * script sends, so with a second copy a fix applied to one would silently strand
 * the other, and nothing would fail until a browser in production posted a shape
 * the other relay does not accept.
 *
 * The host supplies the whole runtime config, because the two hosts do not build
 * it the same way: this SDK reads {@see \Ranetrace\Php\Config} (see {@see Snippet}),
 * the Laravel SDK reads Laravel's config repository, its router and its session.
 * Anything the script understands may therefore be supplied by either, and a key
 * a host leaves out is simply `undefined` in the browser. That is how `csrfToken`
 * stays a Laravel concern: its relay sits behind CSRF middleware and configures a
 * token, this SDK's relay verifies `Origin`/`Referer` and configures none, and the
 * script sends the `X-CSRF-TOKEN` header only when it was given one.
 *
 * This class deliberately does not wrap the result in a `<script>` tag. The tag's
 * attributes are the host's business: this SDK takes a nonce as an option, the
 * Laravel SDK asks `Vite::cspNonce()` for one.
 *
 * ## The script is a committed pair, and this class reads the minified half
 *
 * `resources/js/error-tracker.js` is the readable source, the file humans edit.
 * `resources/js/error-tracker.min.js` is its generated twin, and it is the one
 * read here, because this body is inlined into every page view of every site that
 * installs either SDK, where its comments and indentation would be downloaded by
 * every visitor on the critical path of a page they are waiting for. Minified it
 * is under a third of the source's size, and under half once gzipped;
 * `composer build-js` prints the current figures.
 *
 * The twin is committed rather than built on install because a PHP package is
 * installed by Composer, which runs no JavaScript toolchain. A consumer must
 * never need node, npm or a build step to render this script, so the bytes ship
 * in the Composer package the way any other resource does.
 *
 * A committed generated file can go stale, so `resources/js/build-manifest.json`
 * stamps the sha256 of both files along with the pinned esbuild version and the
 * exact command. The suite compares the hashes on every run, which needs no
 * JavaScript toolchain at all, so a source edit without a rebuild fails a test
 * here rather than shipping a twin that no longer matches. Rebuild with
 * `composer build-js` (`bin/build-capture-script`).
 *
 * Minification renames every local variable and function, so nothing may identify
 * this script by a local name or by anything that lives only in a comment. What
 * survives is string literals, property names, `window` members and the config
 * keys, which is what the guards in `tests/Unit` key on.
 */
final class CaptureScript
{
    /**
     * The one token the template exposes. Changing it here without changing the
     * template ships an unconfigured script that silently does nothing.
     *
     * Public because `bin/build-capture-script` and the guards that pin it have
     * to name the same token this class substitutes. A second spelling of it
     * somewhere else is exactly the drift this class exists to prevent.
     */
    public const string CONFIG_TOKEN = '__RANETRACE_CONFIG__';

    /**
     * The script body, ready to be placed inside a `<script>` tag.
     *
     * `sampleRate`, `maxBreadcrumbs` and `ignoredErrors` are read here,
     * whoever built the config, through {@see SampleRate::of()},
     * {@see MaxBreadcrumbs::of()} and {@see IgnoredErrors::patterns()}, which
     * say why each value is read the way it is. A key the host leaves out
     * stays out. `captureConsoleErrors` is left to each host, because Laravel's
     * `env()` leaves `'1'` a string, which a strict reading here would take as
     * off.
     *
     * @param  array<string, mixed>  $config  The runtime config the script reads. `endpoint`, `enabled`, `sampleRate`, `captureConsoleErrors`, `maxBreadcrumbs` and `ignoredErrors` are what it looks for; `csrfToken` is honoured when present.
     *
     * @throws RuntimeException When the script template cannot be read, which means a broken install.
     */
    public static function withConfig(array $config): string
    {
        if (array_key_exists('sampleRate', $config)) {
            $config['sampleRate'] = SampleRate::of($config['sampleRate']);
        }

        if (array_key_exists('maxBreadcrumbs', $config)) {
            $config['maxBreadcrumbs'] = MaxBreadcrumbs::of($config['maxBreadcrumbs']);
        }

        if (array_key_exists('ignoredErrors', $config)) {
            $config['ignoredErrors'] = IgnoredErrors::patterns($config['ignoredErrors']);
        }

        return str_replace(self::CONFIG_TOKEN, self::encode($config), self::template());
    }

    /**
     * The runtime config as a JavaScript object literal.
     *
     * JSON_HEX_TAG/AMP/APOS keep a `</script>` or a stray quote inside a config
     * value (an endpoint, an ignored-error pattern) from closing the tag the
     * script is being inlined into. JSON_HEX_QUOT is deliberately NOT set: it
     * would escape the structural double quotes too, and `&quot;` outside a
     * string is not valid JavaScript. JSON_PRESERVE_ZERO_FRACTION keeps a sample
     * rate of 1.0 spelled as a float, so the emitted config reads as what it is.
     * JSON_UNESCAPED_SLASHES leaves the endpoint URL readable; the usual reason
     * to escape a slash is `</script>`, and JSON_HEX_TAG already makes that
     * impossible by escaping the `<` itself. JSON_INVALID_UTF8_SUBSTITUTE puts
     * the replacement character where a value holds a byte that is not UTF-8:
     * json_encode() otherwise returns false, which leaves the script without a
     * config and every page with a syntax error.
     *
     * @param  array<string, mixed>  $config
     */
    private static function encode(array $config): string
    {
        return (string) json_encode(
            $config,
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_INVALID_UTF8_SUBSTITUTE,
        );
    }

    /**
     * @throws RuntimeException
     */
    private static function template(): string
    {
        $template = @file_get_contents(self::templatePath());

        if ($template === false) {
            throw new RuntimeException(
                'Unable to read the Ranetrace JavaScript error tracker template at '.self::templatePath().'. '.
                'It is a generated file that ships with the package, so in an application this means a broken install; '.
                'in a checkout of the package itself, run `composer build-js`.'
            );
        }

        return $template;
    }

    /**
     * The minified twin, never the readable source: this is the body a browser
     * downloads. See the class docblock for why the twin is committed.
     */
    private static function templatePath(): string
    {
        return dirname(__DIR__, 2).'/resources/js/error-tracker.min.js';
    }
}
