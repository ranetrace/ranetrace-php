/**
 * A stand-in browser page for the capture script, run by
 * tests/Unit/JavaScriptCaptureScriptBehaviourTest.php.
 *
 *     node browser.js <rendered script> <steps as JSON> [<draws as JSON>]
 *
 * It runs the rendered script in a page that has just enough of a browser for it
 * to start, takes the given steps one after the other, letting the page settle
 * after each, and prints as JSON what came of it:
 *
 * - `reports`: the reports that reached the relay, in order.
 * - `posts`: every attempt to post one, with its headers, its `keepalive` and
 *   whether the browser refused to send it.
 * - `thrown`: what the script threw into the page, from a listener or into the
 *   page's own code.
 * - `warnings` and `errors`: what was written to the console.
 *
 * A step is one of three things:
 *
 * - `{target, message, error, ...}` fires an `error` event at the listeners on
 *   `window`. The target is "window" (a script error) or "element" (a resource
 *   that failed to load, which a browser fires on the element itself and a
 *   capture-phase listener on `window` receives too). An `error` of
 *   `{name, message}` becomes an error object.
 * - `{run}` is JavaScript the page runs itself. Beside what a page always has, it
 *   finds `iframe`, whose `Error` is another realm's.
 * - `{script}` runs another rendered script in the same page, as a navigation
 *   does that swaps the body and keeps `window` and `document`.
 *
 * Draws, when given, are what `Math.random()` returns in the page: each in
 * turn, then from the first again. That makes the script's sampling a fixed
 * outcome a test can state.
 */
'use strict';

const fs = require('node:fs');
const vm = require('node:vm');

const RELAY = '/ranetrace/js-errors';

// What a browser lets all keepalive requests that are still under way carry
// together, in bytes. One that would go over it is refused with a TypeError.
const KEEPALIVE_QUOTA = 64 * 1024;

const [scriptPath, stepsJson, drawsJson] = process.argv.slice(2);
const draws = JSON.parse(drawsJson || '[]');

const outcome = { reports: [], posts: [], thrown: [], warnings: [], errors: [] };

let keepaliveBytesUnderWay = 0;

function settled() {
    return new Promise((resolve) => setImmediate(resolve));
}

// A browser reports what a listener throws and goes on to the next one.
function eventTarget() {
    const listeners = [];

    return {
        addEventListener(type, listener) {
            listeners.push({ type, listener });
        },
        dispatchEvent(event) {
            for (const { type, listener } of [...listeners]) {
                if (type !== event.type) {
                    continue;
                }

                try {
                    listener(event);
                } catch (error) {
                    outcome.thrown.push(String(error));
                }
            }
        },
    };
}

const page = {
    ...eventTarget(),
    document: eventTarget(),
    navigator: {},
    screen: { width: 1280, height: 720 },
    innerWidth: 1280,
    innerHeight: 720,
    location: { href: 'https://shop.test/checkout' },
    console: {
        warn: (...values) => outcome.warnings.push(values.map(String).join(' ')),
        error: (...values) => outcome.errors.push(values.length),
    },
    iframe: { Error, TypeError },
    Request,
    TextEncoder,
    URL,
    async fetch(url, options = {}) {
        if (url !== RELAY) {
            return { status: 200 };
        }

        const bytes = Buffer.byteLength(options.body);
        const refused = options.keepalive && keepaliveBytesUnderWay + bytes > KEEPALIVE_QUOTA;

        outcome.posts.push({ headers: options.headers, keepalive: options.keepalive, refused: Boolean(refused) });

        if (refused) {
            throw new TypeError('Failed to fetch');
        }

        outcome.reports.push(JSON.parse(options.body));

        if (options.keepalive) {
            keepaliveBytesUnderWay += bytes;
            await settled();
            keepaliveBytesUnderWay -= bytes;
        }

        return { status: 200 };
    },
};

if (draws.length > 0) {
    let drawn = 0;

    page.Math = Object.assign(Object.create(Math), { random: () => draws[drawn++ % draws.length] });
}

// In a browser the global object is the window, so `window.fetch` and a bare
// `fetch` are one thing. The script relies on that when it wraps fetch.
page.window = page;

vm.createContext(page);

// The page's own classes. A form gives a field precedence over its own property
// of that name, so `form.action` is the input of a form with a field named
// "action", while the property on the prototype still reads the attribute.
vm.runInContext(`
    class Event {
        constructor(type, properties) {
            Object.assign(this, { type }, properties);
        }
    }

    class Element {
        constructor(tagName, attributes = {}, textContent = '') {
            Object.assign(this, { tagName, textContent });
            Object.defineProperty(this, 'attributes', { value: attributes });
        }

        getAttribute(name) {
            return this.attributes[name] ?? null;
        }

        get id() {
            return this.attributes.id ?? '';
        }

        get className() {
            return this.attributes.class ?? '';
        }
    }

    class HTMLFormElement extends Element {
        constructor(attributes = {}, fields = {}) {
            super('FORM', attributes);

            for (const [name, field] of Object.entries(fields)) {
                Object.defineProperty(this, name, { value: field });
            }
        }

        get action() {
            return new URL(this.getAttribute('action') ?? '', location.href).href;
        }

        get method() {
            const method = (this.getAttribute('method') ?? '').toLowerCase();

            return ['post', 'dialog'].includes(method) ? method : 'get';
        }
    }

    Object.assign(window, { Event, Element, HTMLFormElement });
`, page);

function runScript(path) {
    vm.runInContext(fs.readFileSync(path, 'utf8'), page);
}

// The script sees the page as its global object, which node hands out under
// another identity than `page` has out here. An event fired on the window has to
// carry the one the script compares against.
const windowAsTheScriptSeesIt = vm.runInContext('window', page);
const element = { tagName: 'SCRIPT', src: 'https://tags.test/blocked.js' };

function fireError(described) {
    const event = {
        ...described,
        type: 'error',
        target: described.target === 'window' ? windowAsTheScriptSeesIt : element,
    };

    if (described.error) {
        event.error = Object.assign(new Error(described.error.message), { name: described.error.name });
    }

    page.dispatchEvent(event);
}

(async () => {
    runScript(scriptPath);
    await settled();

    for (const step of JSON.parse(stepsJson)) {
        if (step.script) {
            runScript(step.script);
        } else if (step.run) {
            try {
                await vm.runInContext(step.run, page);
            } catch (error) {
                outcome.thrown.push(String(error));
            }
        } else {
            fireError(step);
        }

        await settled();
        await settled();
    }

    process.stdout.write(JSON.stringify(outcome));
})();
