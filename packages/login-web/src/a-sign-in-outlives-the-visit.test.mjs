// A sign-in lasts as long as its owner set, not only until the tab is closed: a page
// that says nothing about storage keeps its session in the browser's lasting storage.
// Every tab shares that, so each row below asks what every open page holds, and what
// its next call does. The rule they follow is written in `appSession`.
import assert from "node:assert";
import { webcrypto } from "node:crypto";
import { ANSWER_LOG, ANSWER_SIG, SessionEnded, answerText, appSession, browserKeyThumbprint, readAppLink } from "../dist/app.js";
import { b64u, enc, identity, logMemory, relayChain, sealing, nowSeconds } from "./app-test-support.mjs";

const app = identity();
const relay = relayChain("relay");
const sl = await sealing(relay);
const L = readAppLink(`#aid=${app.aid}&kel=${app.log()}&rid=${relay.aid}&api=https://tasks.example&seal=${sl.statement}&min=${sl.min}&iat=${nowSeconds()}`);
const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
const jwk = { kty: "EC", crv: "P-256", x: b64u(new Uint8Array(32).fill(1)), y: b64u(new Uint8Array(32).fill(2)) };
const mine = { privateKey: pair.privateKey, jwk, thumbprint: browserKeyThumbprint(jwk) };

/** A browser's storage; `full` refuses every write. */
class Store {
  kept = new Map();
  full = false;
  getItem(k) { return this.kept.get(k) ?? null; }
  setItem(k, v) { if (this.full) throw new Error("QuotaExceededError"); this.kept.set(k, v); }
  removeItem(k) { this.kept.delete(k); }
}

let b; // the browser and the back end of the row that runs
const newWorld = () => ({ lasting: () => b.disk, disk: new Store(), tab: null, pages: {}, ended: new Set(), calls: [], away: false, during: null });
Object.defineProperty(globalThis, "localStorage", { configurable: true, get: () => b.lasting() });
Object.defineProperty(globalThis, "sessionStorage", { configurable: true, get: () => b.tab });

const backEnd = sl.wrap(async (url, init) => {
  if (b.away) throw new TypeError("network");
  const path = new URL(String(url)).pathname;
  const token = init.headers.Authorization.slice("Bearer ".length);
  b.calls.push({ path, token });
  const during = b.during;
  b.during = null;
  during?.();
  const code = b.ended.has(token) ? 401 : 200;
  if (path === "/session/signout") b.ended.add(token);
  const body = enc.encode(JSON.stringify({ pairwise_aid: "EP", browser_key: mine.thumbprint, server_time: new Date().toISOString().replace(/\.\d{3}Z$/, "Z") }));
  const sig = b64u(relay.sign(enc.encode(await answerText(relay.aid, init.headers["X-Browser-Answer-Nonce"], code, "application/json", body))));
  return new Response(body, { status: code, headers: { "content-type": "application/json", [ANSWER_LOG]: relay.log(), [ANSWER_SIG]: sig } });
});

/** The page called `name`, with its own tab in front. */
const at = (name) => { const p = b.pages[name]; b.tab = p.tab; return p.session; };
function open(name, tab, opts = {}) {
  b.tab = tab;
  b.pages[name] = { tab, opts, session: appSession(L, { fetchFn: backEnd, browserKey: async () => mine, logs: logMemory(), ...opts }) };
  return b.pages[name].session.held(); // a page looks at once whether somebody is signed in
}
/** What a page's next call does: whose it was sent as and how it ended. */
async function call(name) {
  const s = at(name);
  const sent = b.calls.length;
  let how = "answered";
  try {
    await s.call("POST", "/draft", "{}");
  } catch (e) {
    how = e instanceof SessionEnded ? "ended" : b.away ? "not reached" : assert.fail(e);
  }
  const as = new Set(b.calls.slice(sent).map((c) => c.token));
  assert.ok(as.size < 2, "a call is one person's");
  return as.size ? `${how} as ${[...as][0]}` : how === "ended" ? "nothing sent" : how;
}

const STEPS = [
  [/^(\w+) opens$/, (p) => open(p, new Store())],
  [/^(\w+) opens for the tab only$/, (p) => { const tab = new Store(); open(p, tab, { storage: tab }); }],
  [/^(\w+) opens in the tab of (\w+)$/, (p, q) => open(p, b.pages[q].tab)],
  [/^(\w+) loads again$/, (p) => open(p, b.pages[p].tab, b.pages[p].opts)],
  [/^(\w+) signs in (\w+)$/, (p, who) => at(p).keep(who)],
  [/^(\w+) signs out$/, (p) => at(p).signOut()],
  [/^(\w+) signs out, meanwhile signs in (\w+)$/, (p, who) => { b.during = () => at(p).keep(who); return at(p).signOut(); }],
  [/^(\w+) calls$/, (p) => call(p)],
  [/^(\w+) is refused, meanwhile signs in (\w+)$/, async (p, who) => {
    const s = at(p);
    await s.whoami();
    b.ended.add(s.held());
    b.during = () => s.keep(who);
    await call(p);
  }],
  [/^the app ends (\w+)$/, (who) => b.ended.add(who)],
  [/^offline$/, () => (b.away = true)],
  [/^online$/, () => (b.away = false)],
  [/^storage is full$/, () => (b.disk.full = true)],
  [/^storage has room$/, () => (b.disk.full = false)],
  [/^the tab of (\w+) is full$/, (p) => (b.pages[p].tab.full = true)],
  [/^storage is (refused|undefined|null)$/, (how) => (b.lasting = () => { if (how === "refused") throw new Error("SecurityError"); return how === "null" ? null : undefined; })],
  [/^the browser's data is cleared$/, () => b.disk.kept.clear()],
];
async function run(steps) {
  b = newWorld();
  for (const step of steps.split("; ")) {
    const [re, act] = STEPS.find(([r]) => r.test(step)) ?? assert.fail("no such step: " + step);
    await act(...re.exec(step).slice(1));
  }
}

const yes = (who) => [who, `answered as ${who}`];
const refused = (who) => [who, `ended as ${who}`];
const none = [null, "nothing sent"];
// What happened; then each open page: [the session it holds, what its next call does].
// `next` is a page opened afterwards in a new tab; `ended` is what the back end has ended.
const ROWS = [
  // one tab
  ["A opens", { A: none, next: none }],
  ["A opens; A signs in ann", { A: yes("ann"), next: yes("ann") }],
  ["A opens; A signs in ann; A loads again", { A: yes("ann") }],
  ["A opens; A signs in ann; A signs out", { A: none, next: none, ended: ["ann"] }],
  ["A opens; A signs in ann; the app ends ann", { A: refused("ann"), next: refused("ann") }],
  ["A opens; A signs in ann; the app ends ann; A calls", { A: none, next: none }],
  ["A opens; A signs in ann; A signs out; A signs in ann2", { A: yes("ann2"), next: yes("ann2") }],
  ["A opens; A signs in ann; A is refused, meanwhile signs in ann2", { A: yes("ann2"), next: yes("ann2") }],
  ["A opens; A signs in ann; A signs out, meanwhile signs in ben", { A: yes("ben"), next: yes("ben"), ended: ["ann"] }],
  ["A opens; A signs in ann; offline", { A: ["ann", "not reached"], next: ["ann", "not reached"] }],
  ["A opens; A signs in ann; offline; A signs out; online", { A: none, next: none, ended: [] }],
  ["A opens; A signs in ann; the browser's data is cleared", { A: yes("ann"), next: none }],

  // two tabs, one session
  ["A opens; A signs in ann; B opens", { A: yes("ann"), B: yes("ann") }],
  ["A opens; B opens; A signs in ann", { A: yes("ann"), B: yes("ann") }],
  ["A opens; A signs in ann; B opens; B signs out", { A: none, B: none, next: none, ended: ["ann"] }],
  ["A opens; A signs in ann; B opens; the app ends ann; B calls", { A: none, B: none, next: none }],
  ["A opens; A signs in ann; B opens; offline; B signs out; online", { A: none, B: none, next: none, ended: [] }],
  ["A opens; A signs in ann; B opens; B signs out; B signs in ben", { A: none, B: yes("ben"), next: yes("ben") }],

  // two tabs, two people
  ["A opens; A signs in ann; B opens; B signs in ben", { A: yes("ann"), B: yes("ben"), next: yes("ben") }],
  ["A opens; A signs in ann; B opens; B signs in ben; A loads again", { A: yes("ben"), B: yes("ben") }],
  ["A opens; A signs in ann; B opens; B signs in ben; B signs out", { A: yes("ann"), B: none, next: none, ended: ["ben"] }],
  ["A opens; A signs in ann; B opens; B signs in ben; the app ends ben; B calls", { A: yes("ann"), B: none, next: none }],
  ["A opens; A signs in ann; B opens; B signs in ben; B signs out; A signs out", { A: none, B: none, ended: ["ben", "ann"] }],
  ["A opens; A signs in ann; B opens; B signs in ben; offline; B signs out; online", { A: yes("ann"), B: none, next: none, ended: [] }],
  ["A opens; A signs in ann; B opens; B signs in ben; A signs out", { A: none, B: yes("ben"), next: yes("ben"), ended: ["ann"] }],
  ["A opens; A signs in ann; B opens; B signs in ben; the app ends ann; A calls", { A: none, B: yes("ben"), next: yes("ben") }],
  ["A opens; A signs in ann; B opens; B signs in ben; A signs out; A signs in ann2; A signs out", { A: none, B: yes("ben"), next: none, ended: ["ann", "ann2"] }],

  // three tabs
  ["A opens; A signs in ann; B opens; B signs in ben; C opens; C signs in cat", { A: yes("ann"), B: yes("ben"), C: yes("cat") }],
  ["A opens; A signs in ann; B opens; B signs in ben; B signs out; C opens; C signs in cat", { A: yes("ann"), B: none, C: yes("cat") }],
  ["A opens; A signs in ann; B opens; C opens; C signs in cat; A signs out", { A: none, B: none, C: yes("cat"), next: yes("cat") }],
  ["A opens; A signs in ann; B opens; C opens; C signs in cat; offline; A signs out; online", { A: none, B: none, C: yes("cat"), ended: [] }],
  // only the last end is marked: a page that looks after a second one hears it from the back end
  ["A opens; A signs in ann; B opens; C opens; C signs in cat; A signs out; C signs out", { A: none, B: refused("ann"), C: none }],
  ["A opens; A signs in ann; B opens; C opens; C signs in cat; offline; A signs out; C signs out; online", { A: none, B: yes("ann"), C: none }],

  // the lasting storage is full: the session is kept for the tab, and a mark may not be left
  ["A opens; storage is full; A signs in ann", { A: yes("ann"), next: none }],
  ["A opens; storage is full; A signs in ann; A loads again", { A: yes("ann") }],
  ["A opens; storage is full; A signs in ann; A signs out; A loads again", { A: none, next: none }],
  ["A opens; storage is full; A signs in ann; storage has room; A signs in ann2; A loads again", { A: yes("ann2"), next: yes("ann2") }],
  ["A opens; storage is full; A signs in ann; storage has room; B opens; B signs in ben; A loads again", { A: yes("ann"), B: yes("ben"), next: yes("ben") }],
  ["A opens; storage is full; A signs in ann; storage has room; B opens; B signs in ben; B signs out", { A: yes("ann"), B: none, next: none }],
  ["A opens; A signs in ann; B opens; storage is full; B signs in ben; B signs out", { A: yes("ann"), B: none, next: yes("ann") }],
  ["A opens; A signs in ann; B opens; storage is full; B signs out", { A: refused("ann"), B: none, next: none }],
  // a mark that found no room is not left in the tab, where it would hide a later one
  ["A opens; A signs in ann; storage is full; A signs out; storage has room; A signs in cat; B opens; B signs out", { A: none, B: none }],
  // nor is a session kept for the tab taken for a mark: two pages in one tab, a third beside them
  ["A opens; A signs in ann; B opens in the tab of A; C opens; storage is full; B signs in ben; storage has room; C signs out", { A: none, B: yes("ben"), C: none }],
  // where the tab refuses it too, the page holds it as long as it is open
  ["A opens; storage is full; the tab of A is full; A signs in ann", { A: yes("ann"), next: none }],
  ["A opens; A signs in ann; storage is full; the tab of A is full; A signs out; A signs in ben", { A: yes("ben"), next: none }],

  // no lasting storage at all
  ["storage is refused; A opens; A signs in ann; A loads again", { A: yes("ann"), next: none }],
  ["storage is undefined; A opens; A signs in ann; A loads again", { A: yes("ann"), next: none }],
  ["storage is null; A opens; A signs in ann; A loads again", { A: yes("ann"), next: none }],

  // a page that should forget its person with the tab says so
  ["A opens for the tab only; A signs in ann", { A: yes("ann"), next: none }],
  ["A opens for the tab only; A signs in ann; A loads again", { A: yes("ann") }],
  ["A opens for the tab only; A signs in ann; B opens; B signs in ben; B signs out", { A: yes("ann"), B: none }],
  // what an earlier version left in the tab is removed, and only by the default
  ["A opens for the tab only; A signs in ann; B opens in the tab of A; A loads again", { A: none, B: none }],
];

for (const [steps, { ended, ...pages }] of ROWS) {
  if (ended) {
    await run(steps);
    assert.deepEqual([...b.ended], ended, `${steps}: what the back end has ended`);
  }
  // Each page's next call is asked from the start again, so that no page's call changes another's.
  for (const [name, [holds, next]] of Object.entries(pages)) {
    await run(steps);
    if (name === "next") open(name, new Store());
    assert.equal(at(name).held(), holds, `${steps}: what ${name} holds`);
    assert.equal(await call(name), next, `${steps}: what the next call of ${name} does`);
    const after = next.startsWith("ended") ? null : holds;
    assert.equal(at(name).held(), after, `${steps}: what ${name} holds after it`);
    if (after === null) {
      const sent = b.calls.length;
      await at(name).signOut();
      assert.equal(b.calls.length, sent, `${steps}: a sign-out of ${name} ends nobody's session`);
    }
  }
}

// A page with nobody signed in says what to do, and the token itself is in no mark.
await run("A opens; A signs in ann; A signs out");
assert.deepEqual(b.calls.map((c) => c.path), ["/session/whoami", "/session/signout"], "a page that has not heard the app's clock asks it first");
await assert.rejects(at("A").call("GET", "/session/x"), (e) => e instanceof SessionEnded && /Sign in again/.test(e.message));
assert.equal(b.disk.kept.size, 1);
assert.ok(![...b.disk.kept].flat().some((v) => v.includes("ann")), "a mark is a hash, never the session");

console.log("a sign-in outlives the visit, and each open page holds one session only");
