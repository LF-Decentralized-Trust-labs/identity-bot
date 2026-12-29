// The sign-in button of a page that requires a score calls onSuccess only for a
// sign-in that met it. Any other goes to onError with the reason, and the
// button can be pressed again. Without `required` the button does as before.
//
// The button runs under React itself. There is no DOM here, so the few parts
// of one that React touches are stubbed.
import assert from "node:assert";
import React from "react";
import { createRoot } from "react-dom/client";

class Node {
  constructor(name, doc) {
    Object.assign(this, { nodeType: 1, nodeName: name, tagName: name, namespaceURI: "http://www.w3.org/1999/xhtml", ownerDocument: doc, style: {}, children: [], text: "" });
  }
  get firstChild() { return this.children[0] ?? null; }
  get lastChild() { return this.children.at(-1) ?? null; }
  get textContent() { return this.text + this.children.map((c) => c.textContent).join(""); }
  set textContent(t) { this.children = []; this.text = t; }
  get nodeValue() { return this.text; }
  set nodeValue(t) { this.text = t; }
  appendChild(c) { this.children.push(c); return c; }
  insertBefore(c, at) { this.children.splice(this.children.indexOf(at), 0, c); return c; }
  removeChild(c) { this.children.splice(this.children.indexOf(c), 1); return c; }
  setAttribute() {} removeAttribute() {} addEventListener() {} removeEventListener() {}
}
const doc = new Node("#document");
Object.assign(doc, {
  nodeType: 9, activeElement: null,
  createElement: (n) => new Node(n.toUpperCase(), doc),
  createElementNS: (_ns, n) => new Node(n, doc),
  createTextNode: (t) => Object.assign(new Node("#text", doc), { nodeType: 3, text: t }),
});
globalThis.window = globalThis;
globalThis.document = doc;
globalThis.HTMLIFrameElement = class {};
globalThis.location = { origin: "https://site.example" };
globalThis.matchMedia = () => ({ matches: false });
const { SignInButton } = await import("../dist/SignInButton.js");
const { startPageSession } = await import("../dist/pageSession.js");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const find = (n, name) => (n.nodeName === name ? n : n.children.map((c) => find(c, name)).find(Boolean));
const propsOf = (n) => n[Object.keys(n).find((k) => k.startsWith("__reactProps"))];

const assertion = (statement) => JSON.stringify({
  v: "IALOGIN10JSON", t: "login-assertion", d: "E", i: "B", relationship_aid_oobi: "o", audience: "https://site.example",
  nonce: "n", dt: "2026-01-01T00:00:00Z", disclosures: {}, presented_acdcs: [], p_kel: "log", site_aid: "ESite",
  ...(statement ? { custom_data: { score_attestation: statement } } : {}), sig: "0B",
});

// Presses the button of a page asking for `requestScore`, answers its read with
// `read`, and says what the page was told.
async function press(requestScore, read) {
  const container = new Node("DIV", doc);
  const told = { success: 0, errors: new Set(), asked: undefined };
  const fetchFn = async (_url, init) => {
    const body = init?.method === "POST"
      ? (told.asked = JSON.parse(init.body).requestScore, { session_token: "tok", relay_or_qr_url: "https://ia.example/i/tok", collector_secret: "s" })
      : { state: "verified", app_session_token: "app", ...read };
    return { ok: true, status: 200, json: async () => body };
  };
  const onSuccess = () => { told.success++; };
  const onError = (e) => { told.errors.add(e.message); };
  const root = createRoot(container);
  root.render(React.createElement(SignInButton, {
    sessionEndpoint: "https://ia.example/api/login/session/the-site", requestDisclosures: [], requestScore,
    qrFallback: false, sameDeviceProbe: false, fetchFn, onSuccess, onError,
  }));
  await sleep(30);
  await propsOf(find(container, "BUTTON")).onClick();
  await sleep(80);
  const button = find(container, "BUTTON");
  told.label = button.textContent;
  told.disabled = Boolean(propsOf(button).disabled);
  root.unmount();
  await sleep(10);
  return told;
}

const required = { minScore: 50, required: true };
const cases = [
  ["nothing was measured", required, { assertion: assertion({ band: "red", method: "not_measured" }) }, /at least 50, and none was measured\. Trying again will not help until your Identity Agent has a score\.$/],
  ["the assertion says nothing of a score", required, { assertion: assertion() }, /none was measured/],
  ["the score is lower", required, { assertion: assertion({ band: "red", score: 20 }) }, /at least 50, and this sign-in has 20\. Trying again will not help until your Identity Agent has a score that meets this\.$/],
  ["the assertion cannot be read", required, { assertion: "{" }, /cannot be read/],
  ["the answer does not say", required, {}, /does not say that it was met/],
  ["the assertion decides, where there is one", required, { assertion: assertion(), score_met: true }, /none was measured/],
  ["the score is met", required, { assertion: assertion({ band: "green", score: 80 }) }, undefined],
  ["the site's back end says it was met", required, { score_met: true }, undefined],
  ["a score is asked for, not required", { minScore: 50 }, { assertion: assertion({ band: "red", method: "not_measured" }) }, undefined],
  ["no score is asked for", undefined, {}, undefined],
];
for (const [what, requestScore, read, refusal] of cases) {
  const told = await press(requestScore, read);
  if (requestScore) assert.equal(told.asked.min_score, 50, `${what}: the request was not passed on`);
  if (refusal) {
    assert.equal(told.success, 0, `${what}: the page was told the person is signed in`);
    assert.equal(told.errors.size, 1, `${what}: ${[...told.errors]}`);
    assert.match([...told.errors][0], refusal, what);
    assert.equal(told.disabled, false, `${what}: the button cannot be pressed again`);
    assert.notEqual(told.label, "Signed in", what);
  } else {
    assert.equal(told.success, 1, `${what}: ${[...told.errors]}`);
    assert.equal(told.errors.size, 0, `${what}: ${[...told.errors]}`);
    assert.equal(told.label, "Signed in", what);
  }
}
// Pressed again after a refusal, the button says nothing of the new sign-in until
// that one is answered. Each press starts a sign-in of its own, as a real one does.
for (const [what, first, reason] of [
  ["the score was not met", { state: "verified", app_session_token: "app-1", assertion: assertion() }, /none was measured/],
  ["the person declined", { state: "declined", reason: "not today" }, /not today/],
]) {
  const answers = { "tok-1": first, "tok-2": { state: "connecting" } };
  const successes = [];
  const errors = [];
  let presses = 0;
  const fetchFn = async (url, init) => ({
    ok: true, status: 200,
    json: async () => (init?.method === "POST"
      ? { session_token: `tok-${++presses}`, relay_or_qr_url: "https://ia.example/i/tok", collector_secret: "s" }
      : answers[url.split("/").at(-1)]),
  });
  const container = new Node("DIV", doc);
  const root = createRoot(container);
  root.render(React.createElement(SignInButton, {
    sessionEndpoint: "https://ia.example/api/login/session/the-site", requestDisclosures: [], requestScore: required,
    qrFallback: false, sameDeviceProbe: false, fetchFn,
    onSuccess: (s) => successes.push(s), onError: (e) => errors.push(e.message),
  }));
  await sleep(30);
  await propsOf(find(container, "BUTTON")).onClick();
  await sleep(80);
  assert.equal(errors.length, 1, `${what}: ${errors}`);
  assert.match(errors[0], reason, what);
  await propsOf(find(container, "BUTTON")).onClick();
  await sleep(80);
  assert.equal(presses, 2);
  assert.equal(errors.length, 1, `${what}: the old refusal was said of the new sign-in`);
  answers["tok-2"] = { state: "verified", assertion: assertion({ band: "green", score: 80 }) };
  await sleep(1700); // the next read
  assert.equal(errors.length, 1, `${what}: ${errors}`);
  assert.equal(successes.length, 1, `${what}: the second sign-in was not told of once`);
  assert.equal(successes[0].sessionToken, "tok-2");
  assert.equal(successes[0].appSessionToken, undefined, `${what}: handed the first sign-in's session`);
  root.unmount();
}

// A sign-in that is refused at the start is told with the reason it was given.
{
  const start = (status, body) => startPageSession({
    sessionEndpoint: "https://ia.example/api/login/session/the-site",
    fetchFn: async () => ({ ok: false, status, text: async () => body }),
  });
  const why = "this website requires a score, and its Identity Agent cannot ask for one yet";
  await assert.rejects(start(400, why + "\n"), { message: `session create failed: 400: ${why}` });
  await assert.rejects(start(400, JSON.stringify({ error: why })), { message: `session create failed: 400: ${why}` });
  for (const none of ["", "<html>Bad gateway</html>", "null", "{}", "x".repeat(301)]) {
    await assert.rejects(start(502, none), { message: "session create failed: 502" });
  }
}
console.log(`a button that requires a score: ${cases.length} answers`);
