// Node 22+: run the served page with a half-duplex Fetch shim and real WebSockets.
// Node does not enforce Chrome's CORS, cookies, redirect, TLS or HTTP version rules.
import {runInNewContext} from "node:vm";

const pageUrl = new URL(process.argv[2]);
const response = await fetch(pageUrl);
if (!response.ok) throw new Error(`browser dialer page: ${response.status}`);
const html = await response.text();
const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
if (!script) throw new Error("browser dialer script missing");

async function halfDuplexFetch(url, options) {
    const referrer = options.referrer ? new URL(options.referrer, pageUrl).href : undefined;
    let uploadEnded = Promise.resolve();
    let body = options.body;
    if (body instanceof ReadableStream) {
        if (options.duplex !== "half" || options.redirect !== "error") {
            throw new Error("streaming request must opt into half-duplex Fetch without redirects");
        }
        let end;
        uploadEnded = new Promise(resolve => { end = resolve; });
        body = body.pipeThrough(new TransformStream({flush: end}));
    }
    const [reply] = await Promise.all([
        fetch(url, {...options, body, referrer}),
        uploadEnded,
    ]);
    return reply;
}

runInNewContext(script, {
    AbortController, ArrayBuffer, ReadableStream, URL, WebSocket, console,
    window: {location: pageUrl},
    document: {cookie: ""},
    fetch: halfDuplexFetch,
    setTimeout,
    setInterval: (callback) => setInterval(callback, 25),
}, {filename: pageUrl.href});
