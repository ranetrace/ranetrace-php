/**
 * Ranetrace JavaScript Error Tracking
 * Version: 1.0.0
 *
 * Edit this file, then run `composer build-js`: the package ships
 * error-tracker.min.js, and that generated twin is what
 * `Ranetrace\Php\JavaScript\CaptureScript` reads and what a browser downloads.
 * This readable copy never reaches a page. The suite compares the sha256 of both
 * files against resources/js/build-manifest.json, so an edit here without a
 * rebuild fails the tests rather than shipping a stale script.
 *
 * Minification renames every local variable and function in this file, so nothing
 * outside it may identify the script by a local name or by a phrase that lives
 * only in these comments.
 *
 * This script automatically captures JavaScript errors and sends them to Ranetrace.
 * It includes support for:
 * - Global error handling (a capture-phase `error` listener)
 * - Unhandled promise rejections
 * - Console error capturing (optional)
 * - Breadcrumbs for debugging context
 * - Automatic error deduplication
 *
 * This file is a template, not a finished script: `Ranetrace\Php\JavaScript\CaptureScript`
 * replaces the config token assigned to `config` below with the JSON-encoded
 * runtime config before a host inlines it in a <script> tag. That token must stay
 * spelled exactly as CaptureScript::CONFIG_TOKEN and must occur exactly once, or
 * the host ships an unconfigured script.
 *
 * This is the ONE copy of the script. Both relays validate exactly what the
 * script sends, so with a second copy a fix to one would silently strand the
 * other. Both SDKs render this file, each supplying its own config, and a
 * capability only one host has (the CSRF token below) is switched on by that
 * config rather than by forking the script.
 */

(function() {
    'use strict';

    let config = __RANETRACE_CONFIG__;

    // Livewire's wire:navigate and Turbo swap the body and run its scripts again
    // in the same page, where the listeners and wrappers below still stand. The
    // run that set them up takes the new config, and this one ends here.
    if (window._ranetrace_navigated) {
        window._ranetrace_navigated(config);

        return;
    }

    if (!config.enabled) {
        return;
    }

    let breadcrumbs = [];

    // The page's own fetch, before the wrapper below records its requests as
    // breadcrumbs. The script's reports go through this one and leave none.
    const originalFetch = window.fetch;

    // Error deduplication
    const sentErrors = new Set();
    const ERROR_CACHE_SIZE = 50;

    // What this page draws with for the sample rate, see drawFor()
    const pageSeed = Math.random() * 4294967296;

    // Browsers cap fetch(keepalive: true) bodies at ~64KB total, in bytes. We
    // stay under it with headroom; if a payload still exceeds the cap after
    // trimming, we fall back to keepalive:false (loses page-unload survivability
    // but gets the payload through).
    const KEEPALIVE_SIZE_LIMIT = 60000;

    // What both relays accept, in characters. A report with one field over its
    // limit is refused whole, so each is cut here. The numbers are the ones in
    // Ranetrace\Php\JavaScript\ErrorItemBuilder, and so is the choice of which
    // fields end in the suffix when they were cut.
    const MAX_MESSAGE_LENGTH = 2000;
    const MAX_STACK_LENGTH = 10000;
    const MAX_URL_LENGTH = 2000;
    const MAX_BREADCRUMB_MESSAGE_LENGTH = 500;
    const MAX_TYPE_LENGTH = 100;
    const MAX_FILENAME_LENGTH = 500;
    const MAX_BREADCRUMB_CATEGORY_LENGTH = 100;
    const SUFFIX = '... (truncated)';

    /**
     * The headers every relay POST carries, read at each send because a
     * navigation can bring a new token.
     *
     * X-CSRF-TOKEN is sent only when the host configured a token. The Laravel
     * SDK's relay sits behind CSRF middleware and supplies one; the
     * framework-agnostic SDK's relay verifies Origin/Referer instead and supplies
     * none, so the header is absent there. A blank token is treated as no token:
     * it means no session was started, and an empty header would fail the CSRF
     * check anyway. Insertion order fixes the header order, which is the order
     * both relays have always been sent.
     */
    function relayHeaders() {
        const requestHeaders = {
            'Content-Type': 'application/json'
        };

        if (config.csrfToken) {
            requestHeaders['X-CSRF-TOKEN'] = config.csrfToken;
        }

        requestHeaders['X-Requested-With'] = 'XMLHttpRequest';

        return requestHeaders;
    }

    /**
     * What `read` returns, or an empty string when it throws.
     *
     * A value of the page's can throw from a getter, a toJSON() or a proxy, and
     * nothing this script does may throw into the page.
     */
    function attempt(read) {
        try {
            return read();
        } catch (e) {
            return '';
        }
    }

    /**
     * A property that has to be text, or an empty string when it is not. A form
     * gives a field precedence over its own property of that name, so any
     * property of an element can be another element.
     */
    function textOf(value, key) {
        const text = attempt(() => value[key]);

        return typeof text === 'string' ? text : '';
    }

    function attributeOf(element, name) {
        return attempt(() => element.getAttribute(name)) || '';
    }

    /**
     * A form's own property, past any field of that name: the getter on the
     * prototype still answers for the form, with `action` resolved to a full URL.
     */
    function formProperty(form, name) {
        return attempt(() => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name).get.call(form));
    }

    /**
     * The value as JSON. A bigint, which JSON has no way to write, becomes text.
     * Half a surrogate pair, which is what a cut through an emoji leaves, becomes
     * the replacement character: PHP refuses to read a JSON body that holds one.
     */
    function encode(value) {
        return JSON.stringify(value, (key, item) => typeof item === 'bigint' ? String(item) : item)
            ?.replace(/\\(u(?=d[89a-f])....|.)/g, escape => escape.length > 2 ? '\\ufffd' : escape);
    }

    /**
     * The value as it is now, reduced to what JSON can hold. When it cannot be
     * encoded as a whole (a circular reference, a getter that throws), each
     * property that is the cause is replaced and the others stay. A function or
     * an undefined property is left out, as JSON.stringify() leaves it out.
     */
    function toPlain(value) {
        try {
            return JSON.parse(encode(value));
        } catch (e) {
            const plain = {};

            attempt(() => Object.keys(value).forEach(key => {
                plain[key] = '[not encodable]';
                attempt(() => {
                    const text = encode(value[key]);

                    plain[key] = text && JSON.parse(text);
                });
            }));

            return plain;
        }
    }

    /**
     * The value as an object or a list, the one thing the relays take as the
     * `data` of a breadcrumb and as the context of a report.
     */
    function toDetails(value) {
        const plain = toPlain(value ?? {});

        return plain && typeof plain === 'object' ? plain : { value: plain };
    }

    function cut(text, maxLength, suffix = '') {
        return text.length > maxLength ? text.slice(0, maxLength - suffix.length) + suffix : text;
    }

    /**
     * cut() for text that can hold a secret. It leaves out the word the cut falls
     * in. The server recognizes a password in a URL, a hash or an access token
     * by the whole of it, so the first part of one would stay readable.
     *
     * When that would cost more than half of the text, as in a long URL, only
     * the last part of the word goes. One word without parts is cut as it is,
     * so that a text is never cut to nothing.
     */
    function cutText(text, maxLength, suffix = '') {
        if (text.length <= maxLength) {
            return text;
        }

        const end = maxLength - suffix.length;
        const startBehind = delimiters => {
            let start = end;

            while (start > 0 && !delimiters.includes(text[end]) && !delimiters.includes(text[start - 1])) {
                start--;
            }

            return start;
        };
        const word = startBehind(' \t\r\n"\'`<>');
        const part = startBehind('/?&#=,;|()[]{}');

        return text.slice(0, (word < end / 2 && part > word ? part : word) || end) + suffix;
    }

    /**
     * Whether the value can be read as an error. One from an iframe is not an
     * instance of this page's Error, so its message or stack tells.
     */
    function isError(value) {
        return attempt(() => value instanceof Error) || textOf(value, 'message') || textOf(value, 'stack');
    }

    /**
     * Any value in words, for a message.
     */
    function describe(value) {
        return attempt(() => {
            if (isError(value)) {
                return textOf(value, 'message') || textOf(value, 'name') || 'Error';
            }

            return value && typeof value === 'object' ? encode(toPlain(value)) : String(value);
        });
    }

    /**
     * The value in words, or `fallback` when that leaves nothing to read: the
     * relays refuse a report with a blank message, and one with a breadcrumb that
     * has a blank text.
     */
    function describeOr(fallback, value) {
        const text = describe(value ?? '');

        return text.trim() ? text : fallback;
    }

    /**
     * Add a breadcrumb for debugging context
     */
    function addBreadcrumb(category, message, data) {
        breadcrumbs.push({
            timestamp: new Date().toISOString(),
            category: cut(describeOr('custom', category), MAX_BREADCRUMB_CATEGORY_LENGTH),
            message: cutText(describeOr('(no message)', message), MAX_BREADCRUMB_MESSAGE_LENGTH, SUFFIX),
            data: toDetails(data)
        });

        // Keep only the last N breadcrumbs
        if (breadcrumbs.length > config.maxBreadcrumbs) {
            breadcrumbs.shift();
        }
    }

    /**
     * Get browser information
     */
    function getBrowserInfo() {
        return {
            screen_width: window.screen?.width,
            screen_height: window.screen?.height,
            viewport_width: window.innerWidth,
            viewport_height: window.innerHeight,
            device_memory: navigator.deviceMemory,
            hardware_concurrency: navigator.hardwareConcurrency,
            connection_type: navigator.connection?.effectiveType,
        };
    }

    /**
     * Check if error should be ignored
     */
    function shouldIgnoreError(message) {
        if (!message.trim()) return true;

        return config.ignoredErrors.some(pattern => {
            return message.toLowerCase().includes(pattern.toLowerCase());
        });
    }

    /**
     * Generate a unique key for error deduplication
     */
    function getErrorKey(message, filename, line, column) {
        return `${message}|${filename}|${line}|${column}`;
    }

    /**
     * Check if error was recently sent
     */
    function wasRecentlySent(errorKey) {
        if (sentErrors.has(errorKey)) {
            return true;
        }

        sentErrors.add(errorKey);

        // Prevent memory leak by limiting cache size
        if (sentErrors.size > ERROR_CACHE_SIZE) {
            const firstKey = sentErrors.values().next().value;
            sentErrors.delete(firstKey);
        }

        return false;
    }

    /**
     * The draw of an error against the sample rate, from 0 up to 1.
     *
     * It is computed from the error and the page's seed rather than drawn and
     * remembered. The same error then always has the same draw on a page, also
     * once the deduplication has forgotten it, and a page that stays open for
     * days has nothing to remember. FNV-1a, with a last mix that spreads keys
     * that differ in one character.
     */
    function drawFor(errorKey) {
        let hash = pageSeed;

        for (let index = 0; index < errorKey.length; index++) {
            hash = Math.imul(hash ^ errorKey.charCodeAt(index), 16777619);
        }

        hash = Math.imul(hash ^ (hash >>> 16), 2246822507);
        hash = Math.imul(hash ^ (hash >>> 13), 3266489909);

        return ((hash ^ (hash >>> 16)) >>> 0) / 4294967296;
    }

    /**
     * Send error to Ranetrace. Called from the page's own code as well as from a
     * listener, so whatever goes wrong here stays here.
     */
    function sendError(errorData) {
        attempt(() => reportError(errorData));
    }

    function reportError(errorData) {
        // A navigation can bring a config that switches the script off
        if (!config.enabled) {
            return;
        }

        // Check if error should be ignored
        if (shouldIgnoreError(errorData.message)) {
            return;
        }

        // Check for deduplication
        const errorKey = getErrorKey(
            errorData.message,
            errorData.filename,
            errorData.line,
            errorData.column
        );

        if (wasRecentlySent(errorKey)) {
            return;
        }

        // Apply sample rate, after the deduplication: a draw for every repeat
        // would send nearly every error that repeats
        if (config.sampleRate < 1.0 && drawFor(errorKey) >= config.sampleRate) {
            return;
        }

        errorData.message = cutText(errorData.message, MAX_MESSAGE_LENGTH, SUFFIX);
        errorData.stack = cutText(errorData.stack, MAX_STACK_LENGTH, SUFFIX);
        errorData.type = cut(errorData.type, MAX_TYPE_LENGTH);
        errorData.filename = cutText(errorData.filename, MAX_FILENAME_LENGTH);

        // Add breadcrumbs and browser info
        errorData.breadcrumbs = [...breadcrumbs];
        errorData.browser_info = getBrowserInfo();
        errorData.url = cutText(window.location.href, MAX_URL_LENGTH, SUFFIX);
        errorData.timestamp = new Date().toISOString();

        const { body, keepalive } = trimToFit(errorData);

        // The cap covers every keepalive request under way, the page's own
        // included, so a body that fits can still be refused
        post(body, keepalive)
            .catch(function(err) {
                if (!keepalive) {
                    throw err;
                }

                return post(body, false);
            })
            .catch(function(err) {
                // Silently fail - don't want error tracking to cause more errors
                console.warn('Failed to send error to Ranetrace:', err);
            });
    }

    function post(body, keepalive) {
        return originalFetch.call(window, config.endpoint, {
            method: 'POST',
            headers: relayHeaders(),
            body: body,
            keepalive: keepalive
        });
    }

    /**
     * The length in UTF-8 bytes. Without a TextEncoder every character outside
     * ASCII counts as three, which is never too few.
     */
    function byteLength(text) {
        return window.TextEncoder
            ? new TextEncoder().encode(text).length
            : text.replace(/[^\x00-\x7f]/g, '...').length;
    }

    /**
     * Shrink the error payload so it fits under the browser's keepalive body
     * cap (~64KB). Order of compromise: trim breadcrumbs → drop context →
     * fall back to keepalive:false (which has no body cap).
     */
    function trimToFit(errorData) {
        let body = encode(errorData);
        if (byteLength(body) <= KEEPALIVE_SIZE_LIMIT) {
            return { body: body, keepalive: true };
        }

        // 1) Drop oldest half of breadcrumbs (recent ones are most diagnostic)
        if (Array.isArray(errorData.breadcrumbs) && errorData.breadcrumbs.length > 0) {
            errorData.breadcrumbs = errorData.breadcrumbs.slice(
                Math.floor(errorData.breadcrumbs.length / 2)
            );
            body = encode(errorData);
            if (byteLength(body) <= KEEPALIVE_SIZE_LIMIT) {
                return { body: body, keepalive: true };
            }
        }

        // 2) Drop the free-form context object entirely
        if (errorData.context && Object.keys(errorData.context).length > 0) {
            errorData.context = {};
            body = encode(errorData);
            if (byteLength(body) <= KEEPALIVE_SIZE_LIMIT) {
                return { body: body, keepalive: true };
            }
        }

        // 3) Still oversize: send without keepalive (browser allows larger body
        // but the request won't survive a page unload).
        return { body: body, keepalive: false };
    }

    /**
     * Global error handler
     *
     * A listener in the capture phase also receives the `error` event of a
     * resource that failed to load (a blocked script, a broken image). The
     * browser fires that one on the element, and it carries no message, file,
     * line or error object. It is not a script error, so it is not reported.
     *
     * An event with a blank message takes its error object's. One where both are
     * blank is dropped by sendError() and never given a name here: every such
     * report would be grouped under that name with nothing in it to act on.
     */
    window.addEventListener('error', function(event) {
        if (event.target !== window) {
            return;
        }

        sendError({
            message: describeOr(textOf(event.error, 'message'), event.message),
            filename: event.filename || '',
            line: event.lineno || 0,
            column: event.colno || 0,
            stack: textOf(event.error, 'stack'),
            type: textOf(event.error, 'name') || 'Error'
        });
    }, true);

    /**
     * Unhandled promise rejection handler
     */
    window.addEventListener('unhandledrejection', function(event) {
        const reason = event.reason;

        let message = 'Unhandled Promise Rejection';
        let stack = '';
        let type = 'UnhandledRejection';

        if (isError(reason)) {
            message = describeOr(message, textOf(reason, 'message'));
            stack = textOf(reason, 'stack');
            type = textOf(reason, 'name') || type;
        } else if (typeof reason === 'string') {
            message = describeOr(message, reason);
        } else if (reason && typeof reason === 'object') {
            message = describe(reason);
        } else {
            message += ': ' + describe(reason);
        }

        sendError({
            message: message,
            stack: stack,
            type: type,
            filename: '',
            line: 0,
            column: 0
        });
    });

    /**
     * Capture console errors (optional). The console is wrapped only once a
     * config asks for it, and a later one can still switch the capture off.
     */
    let consoleIsWrapped = false;

    function wrapConsole() {
        if (consoleIsWrapped || !config.captureConsoleErrors) {
            return;
        }

        consoleIsWrapped = true;

        const originalConsoleError = console.error;
        console.error = function() {
            // Call original console.error
            originalConsoleError.apply(console, arguments);

            if (!config.captureConsoleErrors) {
                return;
            }

            // Capture the error
            const args = Array.from(arguments);
            const message = args.map(describe).join(' ');

            sendError({
                message: 'Console Error: ' + message,
                type: 'ConsoleError',
                stack: textOf(args.find(isError), 'stack'),
                filename: '',
                line: 0,
                column: 0
            });
        };
    }

    /**
     * Track clicks (helps debug user interactions before errors)
     */
    document.addEventListener('click', function(event) {
        const target = event.target;

        addBreadcrumb('user', 'Click', {
            tag: textOf(target, 'tagName').toLowerCase() || 'unknown',
            id: attributeOf(target, 'id'),
            class: attributeOf(target, 'class'),
            text: cutText(textOf(target, 'textContent'), 50)
        });
    }, true);

    /**
     * Track form submissions
     */
    document.addEventListener('submit', function(event) {
        const form = event.target;

        addBreadcrumb('user', 'Form submitted', {
            action: formProperty(form, 'action'),
            method: formProperty(form, 'method')
        });
    }, true);

    /**
     * Track AJAX requests
     */
    if (window.XMLHttpRequest) {
        const originalOpen = XMLHttpRequest.prototype.open;
        const originalSend = XMLHttpRequest.prototype.send;

        XMLHttpRequest.prototype.open = function(method, url) {
            this._ranetrace_method = method;
            this._ranetrace_url = url;
            return originalOpen.apply(this, arguments);
        };

        XMLHttpRequest.prototype.send = function() {
            const xhr = this;

            xhr.addEventListener('load', function() {
                addBreadcrumb('http', 'XHR completed', {
                    method: xhr._ranetrace_method,
                    url: xhr._ranetrace_url,
                    status: xhr.status
                });
            });

            xhr.addEventListener('error', function() {
                addBreadcrumb('http', 'XHR failed', {
                    method: xhr._ranetrace_method,
                    url: xhr._ranetrace_url
                });
            });

            return originalSend.apply(this, arguments);
        };
    }

    /**
     * Track fetch requests
     */
    if (originalFetch) {
        window.fetch = function() {
            // A Request carries both, and the options go over it
            const [input, options] = arguments;
            const url = textOf(input, 'url') || attempt(() => String(input));
            const method = textOf(options, 'method') || textOf(input, 'method') || 'GET';

            return originalFetch.apply(this, arguments)
                .then(function(response) {
                    addBreadcrumb('http', 'Fetch completed', {
                        method: method,
                        url: url,
                        status: response?.status
                    });
                    return response;
                })
                .catch(function(error) {
                    addBreadcrumb('http', 'Fetch failed', {
                        method: method,
                        url: url,
                        error: describe(error)
                    });
                    throw error;
                });
        };
    }

    function captureError(error, context) {
        sendError({
            message: describeOr('Error', error ?? String(error)),
            stack: textOf(error, 'stack'),
            type: textOf(error, 'name') || 'ManualError',
            filename: '',
            line: 0,
            column: 0,
            context: toDetails(context)
        });
    }

    // Expose API for manual error tracking
    window.Ranetrace = window.Ranetrace || {};
    window.Ranetrace.captureError = captureError;
    window.Ranetrace.addBreadcrumb = addBreadcrumb;

    /**
     * What each page needs, the first one and every one navigated to
     */
    function startPage() {
        wrapConsole();

        addBreadcrumb('navigation', 'Page loaded', {
            url: window.location.href
        });
    }

    startPage();

    /**
     * Go on in the page navigated to. The breadcrumbs and the errors already sent
     * stay. So does what the page put on window.Ranetrace, a wrapper of its own
     * around one of the two functions included: each is set only when missing.
     */
    window._ranetrace_navigated = function(newConfig) {
        config = newConfig;

        const api = window.Ranetrace = window.Ranetrace || {};
        api.captureError = api.captureError || captureError;
        api.addBreadcrumb = api.addBreadcrumb || addBreadcrumb;

        startPage();
    };

})();
