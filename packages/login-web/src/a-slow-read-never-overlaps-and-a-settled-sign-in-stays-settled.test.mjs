// The sign-in button reads the sign-in's state one read at a time. A read that
// takes longer than the interval does not have another started beside it, and
// once the sign-in is verified no later read can turn it into an error.
//
// The hook runs under React itself. There is no DOM here, so the container and
// the few browser globals React touches for a component that draws nothing are
// stubbed.
import assert from "node:assert";
import React from "react";
import { createRoot } from "react-dom/client";
import { useSessionPoll } from "../dist/useSessionPoll.js";

globalThis.window = globalThis;
globalThis.HTMLIFrameElement = class {};
globalThis.document = { activeElement: null, nodeType: 9, addEventListener() {}, removeEventListener() {} };
const container = {
  nodeType: 1, nodeName: "DIV", tagName: "DIV", namespaceURI: "http://www.w3.org/1999/xhtml",
  addEventListener() {}, removeEventListener() {},
  ownerDocument: globalThis.document,
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const answer = (status, body) => ({ ok: status === 200, status, json: async () => body });

// Mounts a component that only polls, for `ms`, and gives back every state it rendered.
// With `fresh`, the component hands the hook a new fetch on every render, as a page
// that writes its fetch inline does.
async function run(fetchFn, ms, intervalMs, fresh = false) {
  const states = [];
  function Poller() {
    const p = useSessionPoll("https://ia.example/api/login/session/the-site", "tok", { intervalMs, fetchFn: fresh ? (...a) => fetchFn(...a) : fetchFn });
    states.push(p.state);
    return null;
  }
  const root = createRoot(container);
  root.render(React.createElement(Poller));
  await sleep(ms);
  root.unmount();
  return states;
}

// 1. Every read takes 300 ms and the interval is 100 ms: still only one at a time.
{
  let inFlight = 0, most = 0, calls = 0;
  const states = await run(async () => {
    calls++; inFlight++; most = Math.max(most, inFlight);
    await sleep(300);
    inFlight--;
    return answer(200, { state: "pending" });
  }, 1000, 100);
  assert.equal(most, 1, `reads overlapped: ${most} were waiting at once`);
  assert.ok(calls >= 3 && calls <= 4, `expected a read about every 300 ms, made ${calls}`);
  assert.equal(states.at(-1), "connecting");
}

// 2. The first read is slow and comes back verified. On a timer that does not wait,
//    a second read starts meanwhile, reaches the Identity Agent after the sign-in
//    was settled and is told it is not waiting (404). That must not show an error.
{
  let calls = 0;
  const states = await run(async () => {
    const n = ++calls;
    if (n === 1) { await sleep(300); return answer(200, { state: "verified", appSessionToken: "app-tok" }); }
    await sleep(250);
    return answer(404, { error: "this sign-in is not waiting" });
  }, 900, 100);
  const settled = states.indexOf("verified");
  assert.notEqual(settled, -1, "never verified: " + states.join(","));
  assert.deepEqual(states.slice(settled).filter((s) => s !== "verified"), [], "a settled sign-in changed: " + states.join(","));
  assert.equal(calls, 1, `read ${calls} times; nothing should be read once verified`);
}

// 3. A read still out when the page moves on sets nothing and starts no other.
{
  let calls = 0;
  const states = await run(async () => {
    calls++;
    await sleep(300);
    return answer(200, { state: "verified" });
  }, 100, 50);
  const after = states.length;
  await sleep(400);
  assert.equal(states.length, after, "the hook rendered after it was gone");
  assert.equal(calls, 1);
}

// 4. A page that hands over a new fetch on every render: the reads go on as one
//    chain, and once verified the sign-in is not read again and stays verified.
{
  let calls = 0;
  const states = await run(async () => {
    const n = ++calls;
    await sleep(20);
    if (n === 1) return answer(200, { state: "scanned" });
    if (n === 2) return answer(200, { state: "verified" });
    return answer(404, { error: "this sign-in is not waiting" });
  }, 600, 100, true);
  assert.equal(states.at(-1), "verified", "a settled sign-in changed: " + states.join(","));
  assert.ok(!states.includes("error"), "an error was shown: " + states.join(","));
  assert.equal(calls, 2, `read ${calls} times; nothing should be read once verified`);
}

console.log("a slow read never overlaps, and a settled sign-in stays settled: ok");
