// Node 22+ full-duplex stream-one test bridge, using a real HTTP/2 upstream.
import {connect} from "node:http2";

const page = new URL(process.argv[2]);
const html = await (await fetch(page)).text();
const token = html.match(/\/websocket\?token=([^"]+)/)?.[1];
if (!token) throw new Error("browser dialer token missing");
const control = new URL(`/websocket?token=${token}`, page);
control.protocol = page.protocol === "https:" ? "wss:" : "ws:";
const chunkSize = 64 * 1024;

function idle() {
    const ws = new WebSocket(control);
    ws.binaryType = "arraybuffer";
    ws.addEventListener("message", ({data}) => {
        idle();
        const job = JSON.parse(data);
        if (!job.streamRequest || !job.streamResponse) {
            ws.send("probe expects a stream-one request");
            ws.close();
            return;
        }
        bridge(ws, job);
    }, {once: true});
}

function bridge(ws, job) {
    const url = new URL(job.url);
    const session = connect(url.origin);
    const headers = {...job.extra?.headers};
    if (job.extra?.referrer) headers.referer = job.extra.referrer;
    if (job.extra?.cookies) {
        headers.cookie = Object.entries(job.extra.cookies).map(([k, v]) => `${k}=${v}`).join("; ");
    }
    const request = session.request({
        ...headers,
        ":method": job.method,
        ":path": url.pathname + url.search,
    }, {endStream: false});
    const incoming = request[Symbol.asyncIterator]();
    let remaining;
    let pulling = false;
    let ended = false;

    function send(data) {
        if (ws.readyState === WebSocket.OPEN) ws.send(data);
    }

    function fail(error) {
        send(`error: ${String(error.message ?? error).slice(0, 1000)}`);
        ws.close();
        session.destroy();
    }

    function ack(error) {
        if (error) fail(error);
        else send("ack");
    }

    session.on("error", fail);
    request.on("error", fail);
    request.on("response", headers => {
        if (headers[":status"] !== 200) fail(new Error(`HTTP status ${headers[":status"]}`));
    });
    ws.onclose = () => session.destroy();
    ws.onmessage = async ({data}) => {
        try {
            if (data === "pull" && !pulling) {
                pulling = true;
                if (!remaining?.length) {
                    const next = await incoming.next();
                    if (next.done) {
                        send("end");
                        return;
                    }
                    remaining = next.value;
                }
                send(remaining.subarray(0, chunkSize));
                remaining = remaining.subarray(chunkSize);
                pulling = false;
            } else if (data === "end" && !ended) {
                ended = true;
                request.end(ack);
            } else if (data instanceof ArrayBuffer && !ended && data.byteLength <= chunkSize) {
                request.write(Buffer.from(data), ack);
            } else {
                throw new Error("unexpected XHTTP streaming frame");
            }
        } catch (error) {
            fail(error);
        }
    };
    ws.send("ok");
}

idle();
