/**
 * What a page that signs a person in to a UTILITY APP checks and holds
 * (`@identity-agent/login-web/app`), ADR-072 section 2.
 *
 * A utility app has no open port: its page is loaded from a fixed address and
 * reaches the app's back end through a relay that is not trusted. So the page
 * does three things a website's page does not, and this module does them once:
 *
 *  - reads the link it was opened from (the app's identifier and key log, the
 *    relay identifier its answers are signed for, the back end's address) and
 *    checks the key log derives that identifier;
 *  - makes a key it cannot export and signs each later request with it;
 *  - believes an answer only if the app signed it, and a challenge only if it
 *    is the app's, for this page's own key, not lapsed.
 *
 * `appFetch` bundles all of that into a `fetch` the SDK's `SignInButton`
 * (`fetchFn`) uses, so the page is the button and this module, and nothing else.
 * It reads no framework and touches only what a browser has.
 */
import { deriveIdentifier, logExtends, readAnswerLog } from "./keylog.js";
export { logExtends };
import type { CheckedLog, LogEvent } from "./keylog.js";
export type { CheckedLog, LogEvent };
import { askWitnesses, judgeLinkLog } from "./witnessed.js";
import { isSealingKeyAnswer, SEAL_PATH, SEAL_STATEMENT_PATH, SealError, sealKeyStatementText, sealRequest, unb64u } from "./seal.js";
import {
  blake3Qb64,
  decodeBase64UrlStrict,
  decodeMatterRaw,
  thumbprintP256,
  verifyEd25519,
} from "@identity-agent/login-verify/browser";

const utf8 = new TextEncoder();

function lowerCase(h: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
}

function b64uEncode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---- the link ------------------------------------------------------------

export interface AppLink {
  /** The app's identifier. */
  aid: string;
  /** The app's key log, as the link carries it. */
  kel: string;
  /** The relay identifier whose key signs every answer the back end gives. */
  rid: string;
  /** The back end's address. */
  api: string;
  /** The back end's sealing key, vouched for by the relay identifier (`checkSealKey`). */
  seal: string;
  /** The latest event of the relay identifier's key log the owner's Identity Agent has
   *  seen, as `<sequence number>.<SAID>`: a log the page is shown must hold that event at
   *  that number (`checkSealKey`), so a page that has seen nothing before is not handed an
   *  earlier log. */
  min: string;
  /** Where to ask the relay identifier's witnesses for its key log, each the address a witness's
   *  routes are under (`<address>/witness/kel/<rid>`), as the owner's Identity Agent wrote them. Empty
   *  when the identifier has none. Nothing vouches for an address: what a witness answers is checked
   *  against the identifier's own inception (`readWitnessedLog`), and an address that is wrong is only
   *  a witness that cannot be reached. */
  wit: string[];
  /** A second minimum, the page's pinned one (`pinAppLink`): a sealing key statement's log must
   *  reach it as well as `min`. Never read from a link. */
  floor?: string;
}

/** The most witnesses a link names. */
export const MAX_LINK_WITNESSES = 8;

/** `<sequence number>.<SAID>`, or null when `min` is not that. */
export function readMinimum(min: unknown): { sn: number; said: string } | null {
  const m = typeof min === "string" ? /^(0|[1-9][0-9]{0,2})\.([A-Za-z0-9_-]{20,100})$/.exec(min) : null;
  return m ? { sn: Number(m[1]), said: m[2] } : null;
}

/** The witness addresses a link's `wit` names, comma separated; throws unless each is an https address (or a local one), none is
 *  named twice, and there are no more than `MAX_LINK_WITNESSES`. No `wit` is no addresses. */
function readWitnessAddresses(text: string | null): string[] {
  if (text === null || text === "") return [];
  const list = text.split(",").map((a) => a.replace(/\/+$/, ""));
  if (list.length > MAX_LINK_WITNESSES || list.some((a) => !/^https:\/\/[^\s,]+$/.test(a) && !/^http:\/\/(127\.0\.0\.1|localhost)[:/][^\s,]*$/.test(a)) || new Set(list).size !== list.length) {
    throw new Error("the link names a witness address that is not one this page asks");
  }
  return list;
}

/** How long after it was made a sign-in link is still taken, in seconds. A link carries `iat`, the
 *  time the owner's Identity Agent made it (whole seconds since 1970): a link is made each time the
 *  owner asks for one, so a link older than this is one nobody has just been given. It bounds how
 *  stale the key log inside it may be. */
export const LINK_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
/** How far ahead of this device's clock a link may be dated, in seconds, before the clock is blamed. */
export const LINK_MAX_AHEAD_SECONDS = 24 * 60 * 60;

/** Reads `#aid=…&kel=…&rid=…&api=…&seal=…&min=…&iat=…`, the fragment a link to the page carries.
 *  A fragment is sent to no server. Throws, saying why, when the link is not
 *  one a page can act on, or was made longer ago than `LINK_MAX_AGE_SECONDS` (as of `now`, ms). */
export function readAppLink(hash: string, now = Date.now()): AppLink {
  const p = new URLSearchParams(hash.replace(/^#/, ""));
  const link = { aid: p.get("aid") ?? "", kel: p.get("kel") ?? "", rid: p.get("rid") ?? "", api: readLinkBackEnd(p.get("api") ?? "") ?? "", seal: p.get("seal") ?? "", min: p.get("min") ?? "" };
  if (!link.aid || !link.kel) throw new Error("the link names no utility app and key log");
  if (!link.rid) throw new Error("the link names no relay identifier to check the utility app's answers against");
  if (!link.seal) throw new Error("the link names no sealing key to seal calls to the utility app with");
  const wit = readWitnessAddresses(p.get("wit"));
  if (!readMinimum(link.min)) throw new Error("the link names no latest key log event the utility app's relay identifier must have reached");
  if (!link.api) throw new Error("the link names no back end to sign in at");
  const iat = /^[1-9][0-9]{9,10}$/.test(p.get("iat") ?? "") ? Number(p.get("iat")) : null;
  if (iat === null) throw new Error("the link names no time it was made");
  const age = now / 1000 - iat;
  if (age > LINK_MAX_AGE_SECONDS) throw new Error("this link was made more than 7 days ago and is no longer taken: ask the utility app's owner for a new one");
  if (age < -LINK_MAX_AHEAD_SECONDS) throw new Error("this link is dated later than this device's clock says it is now: set the date and time on this device, or ask the utility app's owner for a new link");
  return { ...link, wit };
}

// ---- the page's own pin --------------------------------------------------

/** The one utility app a hosted page signs in to, as the page's own published configuration
 *  names it. A link is only a way in to that app: one that names another identifier, relay
 *  identifier or back end is refused (`pinAppLink`), so a crafted link opened on the real page
 *  cannot run the sign-in against somebody else's back end; and one that would check the relay
 *  identifier's key log less than the pin does (fewer witnesses, an earlier minimum) is refused
 *  too. Everything here is public: a pin is an address book, not a secret. */
export interface PinnedApp {
  /** The app's identifier. */
  aid: string;
  /** The app's key log: one inception, so it does not change while the identifier lives
   *  (`checkAppKeyLog` reads no other). Taken only once it derives `aid`. */
  kel: string;
  /** The relay identifier whose key signs every answer. */
  rid: string;
  /** The back end's address: lower case up to the path, no trailing slash. A link must name it
   *  exactly; it is not case-folded, so one spelling is taken and every other refused. */
  api: string;
  /** The relay identifier's latest key log event when the page was published (`readMinimum`):
   *  a floor no link may go below, and the log every sealing key statement must reach. */
  min: string;
  /** Where to ask the relay identifier's witnesses; a link must name every one of them. */
  wit: string[];
}

const IDENTIFIER = /^[A-Za-z0-9_-]{20,100}$/;

const RESERVED_SUFFIXES = [".local", ".localhost", ".internal", ".lan", ".home.arpa", ".corp", ".intranet", ".localdomain"];

/** A lower-case DNS name of at least two labels, whose last label is not all digits (so not an IPv4
 *  address) and which no suffix reserved for a private network ends. */
function aPublicName(host: string): boolean {
  if (!host || host.length > 253 || !host.includes(".")) return false;
  const labels = host.split(".");
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return false;
  // No real top-level name starts with a digit; a last label that does (all digits, or 0x and hex
  // digits) is read as an IPv4 address by browsers and system resolvers.
  if (!/^[a-z]/.test(labels[labels.length - 1])) return false;
  return !RESERVED_SUFFIXES.some((s) => host.endsWith(s) || host === s.slice(1));
}

function aPort(p: string): boolean {
  return /^[1-9][0-9]{0,4}$/.test(p) && Number(p) <= 65535;
}

/** The address of a utility app's back end, as the Identity Agent core accepts it
 *  (identity-agent-core/backendaddr; the cases both agree on are in
 *  packages/login-verify/test-vectors/back-end-addresses.json): https and a public name in lower
 *  case (no IP address, no name with no dot, none under a private suffix), a port that is one,
 *  and an optional path with no dot or empty segment, no query, fragment, user name or trailing
 *  slash. A page has no build mode, so it also accepts http on this machine, for development. */
export function backEndAddress(api: string): boolean {
  if (typeof api !== "string" || api.length === 0 || api.length > 2048) return false;
  const m = /^(https|http):\/\/([^/]*)(\/.*)?$/s.exec(api);
  if (!m) return false;
  const [, scheme, hostport, path = ""] = m;
  const i = hostport.indexOf(":");
  const host = i < 0 ? hostport : hostport.slice(0, i);
  if (i >= 0 && !aPort(hostport.slice(i + 1))) return false;
  if (scheme === "http" ? host !== "127.0.0.1" && host !== "localhost" : !aPublicName(host)) return false;
  if (path === "") return true;
  if (path.endsWith("/") || !/^(\/([A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})*)+$/.test(path)) return false;
  return path.slice(1).split("/").every((seg) => {
    const s = seg.replace(/%2e/gi, ".");
    return seg !== "" && s !== "." && s !== "..";
  });
}

/** What a link's `api` is read as: trailing slashes dropped, then the address rule applied.
 *  Null for a link that names none, or none a back end may be named by. */
export function readLinkBackEnd(api: string): string | null {
  const stripped = api.replace(/\/+$/, "");
  return backEndAddress(stripped) ? stripped : null;
}

/** The pin a page's configuration (its parsed `config.json`) carries under `app`:
 *  `{ "app": { "aid", "kel", "rid", "api", "min", "wit" } }`, `wit` comma separated or the word
 *  `none`. Throws, saying why, when there is none or any part is missing or not one a page reads,
 *  so a page with no pin, or half a pin, signs nobody in. */
export function readPinnedApp(config: unknown): PinnedApp {
  const fail = (why: string): never => {
    throw new Error("this page is not set up to sign anybody in: " + why);
  };
  const app = (config && typeof config === "object" ? (config as { app?: unknown }).app : undefined) as Record<string, unknown> | undefined;
  if (!app || typeof app !== "object") return fail("its configuration names no utility app");
  const { aid, kel, rid, api, min, wit } = app;
  if (typeof aid !== "string" || !IDENTIFIER.test(aid)) fail("its configuration names no utility app identifier");
  if (typeof kel !== "string" || !/^[A-Za-z0-9_-]{40,}$/.test(kel)) fail("its configuration carries no key log for the utility app");
  if (typeof rid !== "string" || !IDENTIFIER.test(rid)) fail("its configuration names no relay identifier");
  if (typeof api !== "string" || !backEndAddress(api)) fail("its configuration names no back end, written in lower case with no trailing slash");
  if (!readMinimum(min)) fail("its configuration names no latest key log event of the relay identifier");
  if (typeof wit !== "string" || !wit) fail("its configuration does not say where the relay identifier's witnesses are (or none)");
  let witnesses: string[] = [];
  try {
    witnesses = wit === "none" ? [] : readWitnessAddresses(wit as string);
  } catch {
    fail("its configuration names a witness address that is not one this page asks");
  }
  if (wit !== "none" && !witnesses.length) fail("its configuration names no witness address");
  return { aid: aid as string, kel: kel as string, rid: rid as string, api: api as string, min: min as string, wit: witnesses };
}

/** The pin from the page's own `config.json`, served beside it from the same origin. Throws,
 *  saying why, when the file is missing or carries no pin: no pin, no sign-in. */
export async function loadPinnedApp(fetchFn: typeof fetch = (...a) => fetch(...a), url = "config.json"): Promise<PinnedApp> {
  let r: Response;
  try {
    r = await fetchFn(url, { cache: "no-store", credentials: "omit" });
  } catch {
    throw new Error("this page is not set up to sign anybody in: its configuration could not be read");
  }
  if (!r.ok) throw new Error(`this page is not set up to sign anybody in: it has no configuration beside it (HTTP ${r.status})`);
  let config: unknown;
  try {
    config = await r.json();
  } catch {
    throw new Error("this page is not set up to sign anybody in: its configuration is not JSON");
  }
  return readPinnedApp(config);
}

/** A pin handed in as an object is read again, the same way, before it is trusted. */
function checkedPin(pin: PinnedApp | null | undefined): PinnedApp {
  if (!pin) throw new Error("this page is not set up to sign anybody in: it is pinned to no utility app");
  const wit = Array.isArray(pin.wit) ? (pin.wit.length ? pin.wit.join(",") : "none") : pin.wit;
  return readPinnedApp({ app: { ...pin, wit } });
}

/** `link`, when it names exactly the app `pin` names (the same identifier, relay identifier and
 *  back end, the last compared byte for byte) and checks the relay identifier's key log at least as
 *  hard as the pin does: it names every pinned witness, and its minimum is at or past the pinned
 *  one. Throws, in a sentence a person can act on, otherwise. What it returns carries the pinned
 *  minimum as `floor`, which every sealing key statement must reach as well as the link's own. The
 *  key log the link carries is not compared: it is taken only once it derives the pinned identifier
 *  (`checkAppKeyLog`, which `appFetch` runs before anything). */
export function pinAppLink(link: AppLink, pin: PinnedApp | null | undefined): AppLink {
  const p = checkedPin(pin);
  const refuse = (what: string): never => {
    throw new Error(`this link ${what} than the one this page belongs to, so it is not taken: open the utility app again from your Identity Agent`);
  };
  if (link.aid !== p.aid) refuse("names a different utility app");
  if (link.rid !== p.rid) refuse("names a different relay identifier");
  if (link.api !== p.api) refuse("names a different back end");
  const missing = p.wit.filter((w) => !link.wit.includes(w));
  if (missing.length) refuse("leaves out a witness of the utility app's relay identifier, so it checks less");
  const mine = readMinimum(link.min);
  const floor = readMinimum(p.min)!;
  if (!mine || mine.sn < floor.sn || (mine.sn === floor.sn && mine.said !== floor.said)) refuse("names an earlier key log for the utility app's relay identifier");
  return { ...link, floor: p.min };
}

/** `readAppLink`, held to the page's pin (`pinAppLink`). With no pin it refuses: a hosted page
 *  that does not know which app it belongs to signs nobody in. */
export function readPinnedAppLink(hash: string, pin: PinnedApp | null | undefined, now = Date.now()): AppLink {
  const p = checkedPin(pin);
  return pinAppLink(readAppLink(hash, now), p);
}

/** A link made from the pin alone, for a page opened with no sign-in link of its own (a link to one
 *  conversation, say). Nothing in it has a lifetime: the sealing key statement now in force is
 *  fetched from the pinned back end (`SEAL_STATEMENT_PATH`, as a rotation fetches it) and is
 *  checked as a link's is, before any call, against the pinned minimum, the longest log this page
 *  already knows and the pinned witnesses. A back end that cannot be reached is `AppUnreachable`. */
export async function pinnedAppLink(pin: PinnedApp | null | undefined, fetchFn: typeof fetch = (...a) => fetch(...a)): Promise<AppLink> {
  const p = checkedPin(pin);
  let r: Response;
  let seal: string;
  try {
    r = await fetchFn(p.api + SEAL_STATEMENT_PATH, { method: "GET", cache: "no-store" });
    seal = await r.text();
  } catch {
    throw new AppUnreachable(0);
  }
  if (r.status !== 200) throw new AppUnreachable(r.status);
  return { aid: p.aid, kel: p.kel, rid: p.rid, api: p.api, seal, min: p.min, wit: p.wit, floor: p.min };
}

// ---- the app's key log ---------------------------------------------------

/** The key the link's key log puts in force for `aid`; throws, saying why, when
 *  it is not one this page reads. */
export async function checkAppKeyLog(aid: string, encoded: string): Promise<Uint8Array> {
  const fail = (why: string): never => {
    throw new Error("the link's key log is refused: " + why);
  };
  if (typeof aid !== "string" || !aid || typeof encoded !== "string" || !encoded) fail("the link names no utility app key log");
  const json = decodeBase64UrlStrict(encoded);
  if (!json) fail("it is not readable");
  let kl: { raw_events_b64?: string[]; cesr_signatures?: string[] };
  try {
    kl = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(json!));
  } catch {
    return fail("it is not JSON");
  }
  const names = Object.keys(kl ?? {}).sort().join(",");
  if (names !== "cesr_signatures,raw_events_b64") fail("it has fields it should not, or lacks some");
  if (kl.raw_events_b64!.length !== 1 || kl.cesr_signatures!.length !== 1) {
    fail("this page reads an unrotated key log of one event only");
  }
  let raw: Uint8Array;
  try {
    raw = Uint8Array.from(atob(kl.raw_events_b64![0]), (c) => c.charCodeAt(0));
  } catch {
    return fail("its event is not readable");
  }
  let text: string;
  let ev: { t?: string; d?: string; i?: string; kt?: string; k?: string[] };
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    ev = JSON.parse(text);
  } catch {
    return fail("its event is not JSON");
  }
  if (ev.t !== "icp" && ev.t !== "dip") fail("it does not open with an inception");
  if (ev.d !== aid || ev.i !== aid) fail("its inception is not the utility app's identifier");
  deriveIdentifier(text, aid, fail);
  if (ev.kt !== "1" || !Array.isArray(ev.k) || ev.k.length !== 1) fail("only a single-key identity is read");
  const key = decodeMatterRaw(ev.k![0], "D", 32);
  const sig = decodeMatterRaw(kl.cesr_signatures![0], "0B", 64);
  if (!key || !sig) fail("its key or signature is not spelled one way");
  if (!(await verifyEd25519(sig!, raw, key!))) fail("its inception is not signed by the key it declares");
  return key!;
}

// ---- the challenge -------------------------------------------------------

export interface ChallengeCheck {
  aid: string;
  /** The app's key, from `checkAppKeyLog`. */
  key: Uint8Array;
  /** The exact text the signature covers; read only after the signature holds. */
  body: string;
  sig: string;
  /** The relay identifier the link this page was opened with names (`link.rid`): the
   *  challenge must be signed for that one (ADR-072 Amendment 7). */
  rid: string;
  /** The back-end address the link names (`link.api`, its trailing slash already
   *  dropped): the challenge must be signed for that one too (ADR-072 Amendment 8). */
  api: string;
  /** The code to show the person. */
  pointer: string;
  /** This page's own browser-key thumbprint. */
  ownThumbprint: string;
  /** The time to judge lapse by (the app's, see `serverSkew`), ms. */
  now?: number;
}

export interface CheckedChallenge {
  session_token: string;
  expiry: string;
  front_end?: string;
}

/** The challenge the signed text says, or an Error: signed by the app's key, for
 *  the app, naming this page's own key and the browser kind, not lapsed, and
 *  with a code that is this challenge's. */
export async function checkAppChallenge(c: ChallengeCheck): Promise<CheckedChallenge> {
  const fail = (why: string): never => {
    throw new Error("the sign-in is refused: " + why);
  };
  const raw = decodeMatterRaw(c.sig, "0B", 64);
  if (typeof c.body !== "string" || !raw) fail("the challenge carries no signature it can read");
  if (!(await verifyEd25519(raw!, utf8.encode(c.body), c.key))) fail("the challenge is not signed by the utility app");
  let ch: Record<string, unknown>;
  try {
    ch = JSON.parse(c.body);
  } catch {
    return fail("the signed text is not a challenge");
  }
  if (ch.v !== "ASK1" || ch.t !== 1) fail("the signed text is not a login challenge");
  if (ch.site_aid !== c.aid) fail("the challenge is signed for another utility app");
  if (ch.browser_key !== c.ownThumbprint) fail("the challenge does not name this page's own key");
  // The relay identifier is in the signed body (ADR-072 Amendment 7). A link that names
  // another relay identifier, and so another back end, is not the one the app's
  // Identity Agent signed this for, and a challenge that names none is refused the same.
  if (typeof c.rid !== "string" || c.rid === "" || ch.rid !== c.rid) fail("the challenge is signed for another relay identifier than the link names");
  // The back end the link names is signed beside it (Amendment 8), for the same reason:
  // a link that carries the real relay identifier but another address would otherwise
  // send every call there. A challenge that names none is refused the same.
  if (typeof c.api !== "string" || c.api === "" || ch.api !== c.api) fail("the challenge is signed for another back end than the link names");
  // The kind is in the signed body when the Identity Agent names one (ADR-072
  // Amendment 2). A page is a browser; a challenge naming another is not its own.
  if (ch.front_end !== undefined && ch.front_end !== "browser") fail("the challenge is for another kind of front end");
  if (!(Date.parse(String(ch.expiry)) > (c.now ?? Date.now()))) fail("the challenge has lapsed");
  if (typeof ch.session_token !== "string" || !ch.session_token) fail("the challenge names no sign-in");
  let u: URL;
  try {
    u = new URL(c.pointer);
  } catch {
    return fail("the code to open is not an address");
  }
  if (u.protocol !== "https:" || !u.pathname.endsWith("/i/" + ch.session_token)) fail("the code to open is not this challenge's");
  return { session_token: ch.session_token as string, expiry: String(ch.expiry), front_end: ch.front_end as string | undefined };
}

// ---- the app's answers ---------------------------------------------------

export const ANSWER_LOG = "x-keri-app-answer-log";
export const ANSWER_SIG = "x-keri-app-answer-sig";
const BROWSER_HOST = "browser";

async function sha256hex(bytes: Uint8Array): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** What the app signed an answer over. */
export async function answerText(rid: string, nonce: string, status: number, contentType: string, body: Uint8Array): Promise<string> {
  return ["APP-ANSWER-V1", rid, BROWSER_HOST, nonce, String(status), contentType, await sha256hex(body)].join("\n");
}

// ---- the relay identifier's key log --------------------------------------

/** The key the relay identifier `rid`'s key log (`encoded`, base64url, as the
 *  X-Keri-App-Answer-Log header carries it) names now; throws, saying why,
 *  when it is not the identifier's own valid log. */
export async function checkAnswerKeyLog(rid: string, encoded: string): Promise<CheckedLog> {
  return readAnswerLog(rid, encoded, (why: string): never => {
    throw new Error("the answer's key log is refused: " + why);
  });
}

/** What a page remembers of an app's key log between answers, per relay
 *  identifier: the longest it has been shown. Without it a key the log has since
 *  left would be believed again by showing its own shorter log. */
export interface LogMemory {
  get(rid: string): string | null;
  set(rid: string, log: string): void;
}

const memoryOnly = new Map<string, string>();

/** The page's memory: this browser's local storage, and in the page alone when
 *  there is none (a private window, a test). */
export function browserLogMemory(): LogMemory {
  const slot = (rid: string) => "app-answer-log:" + rid;
  const store = (): Pick<Storage, "getItem" | "setItem"> | undefined => {
    try {
      return typeof localStorage === "undefined" ? undefined : localStorage;
    } catch {
      return undefined;
    }
  };
  return {
    get(rid) {
      try {
        return store()?.getItem(slot(rid)) ?? memoryOnly.get(rid) ?? null;
      } catch {
        return memoryOnly.get(rid) ?? null;
      }
    },
    set(rid, log) {
      memoryOnly.set(rid, log);
      try {
        store()?.setItem(slot(rid), log);
      } catch {
        // The page's own copy still holds for this load.
      }
    },
  };
}

export interface AnswerCheck {
  rid: string;
  nonce: string;
  status: number;
  contentType: string;
  body: Uint8Array;
  /** The X-Keri-App-Answer-Log header: the identifier's signed key log. */
  log: string | null;
  /** The longest log this page already holds for `rid` (`LogMemory`), if any. */
  known?: string | null;
  sig: string | null;
}

/** The log to remember once `got` (read from `text`) has been shown: the longer of it and
 *  `known`, the longest this page already holds for `rid`. Refuses (through `fail`) a log
 *  that does not carry on from the one held, which is how a key the log has since left is
 *  kept from being believed again. The one rule for an answer and a sealing key alike. */
async function holdLog(rid: string, got: CheckedLog, text: string, known: string | null | undefined, fail: (why: string) => never, floored = false): Promise<string> {
  if (!known) return text;
  let held: CheckedLog | undefined;
  try {
    held = await readAnswerLog(rid, known, (why): never => {
      throw new Error(why);
    });
  } catch {
    // What was kept is unreadable. Where the link gave a minimum (`floored`) the log shown
    // is held to that, and replaces it; with none, refusing is the only way not to take the
    // first log offered as if this page had never seen one.
    if (floored) return text;
    return fail("what this page kept of the utility app's key log cannot be read, and the link gives nothing to hold the log to");
  }
  if (!logExtends(got.events, held.events)) fail("its key log is behind or apart from the one this page already knows for the utility app: the key that signed it may have been rotated away");
  return held.events.length === got.events.length ? known : text;
}

/** Throws unless this answer is the app's: signed with the CURRENT key of the
 *  relay identifier `rid` the link named, as its key log names it, a log that
 *  carries on from the longest one this page already holds; for the call made
 *  with `nonce`, carrying exactly this status, content type and body. Gives the
 *  log to remember: the longer of the two. */
export async function checkAppAnswer(a: AnswerCheck): Promise<{ log: string }> {
  const fail = (why: string): never => {
    throw new Error("the answer is not the utility app's: " + why);
  };
  if (typeof a.rid !== "string" || !a.rid) fail("the link names no relay identifier to check it against");
  const sigRaw = decodeBase64UrlStrict(a.sig ?? "");
  if (!sigRaw || !sigRaw.length) fail("it is not signed");
  const got = await readAnswerLog(a.rid, a.log, fail);
  const keep = await holdLog(a.rid, got, a.log as string, a.known, fail);
  const signed = utf8.encode(await answerText(a.rid, a.nonce, a.status, a.contentType, a.body));
  if (!(await verifyEd25519(sigRaw!, signed, got.key))) fail("its signature does not hold for this call");
  return { log: keep };
}

// ---- sealed traffic ------------------------------------------------------

/** The back end's sealing key the link carries, 65 bytes, with the relay identifier's key
 *  log to remember, or an Error saying why not. The statement is the identifier's whole
 *  signed key log, the key, the log's last sequence number `sn`, and a signature over
 *  `sealKeyStatementText(rid, key, sn)`. It is read as an answer's log is: the log is the
 *  identifier `rid`'s own, from its inception, and carries on from the longest this page
 *  already holds (`known`); and the signature is the key that log names NOW, at its last
 *  event. So a key the identifier has rotated away from vouches for nothing, and a
 *  statement made at an earlier event is not taken for a later one. `min` is the link's
 *  latest event the Identity Agent has seen (`readMinimum`): the log must hold it, at that
 *  sequence number, so a page with no memory still takes no log shorter than it. `pinnedMin` is
 *  the page's own pinned minimum (`pinAppLink`), held the same way. */
export async function checkSealKey(rid: string, encoded: string, known?: string | null, min?: string | null, pinnedMin?: string | null): Promise<{ key: Uint8Array; log: string }> {
  const fail = (why: string): never => {
    throw new Error("the link's sealing key is refused: " + why);
  };
  const json = decodeBase64UrlStrict(typeof encoded === "string" ? encoded : "");
  if (!json) fail("it is not readable");
  let st: { log?: unknown; key?: unknown; sn?: unknown; sig?: unknown };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(json!);
    st = JSON.parse(text);
  } catch {
    return fail("it is not JSON");
  }
  if (Object.keys(st ?? {}).sort().join(",") !== "key,log,sig,sn") fail("it has fields it should not, or lacks some");
  const key = unb64u(st.key);
  const sig = unb64u(st.sig);
  if (typeof st.log !== "string" || !key || !sig) fail("a part of it is not spelled one way");
  // The text must be the one the SDK writes: the four fields in this order, with no space and no
  // escape, and the sequence number a whole number written as one. JSON.parse reads 0.0 and 1e0 as
  // the integers 0 and 1, an escaped field name as its plain one, and the last of two of one name,
  // so the text itself is held to the one spelling, as Go and Dart do.
  if (typeof st.sn !== "number" || text !== JSON.stringify({ log: st.log, key: st.key, sn: st.sn, sig: st.sig })) fail("it is not written the one way a statement is");
  if (key!.length !== 65 || key![0] !== 4) fail("the key is not an uncompressed P-256 point");
  const got = await readAnswerLog(rid, st.log as string, (why): never => fail("its key log is refused: " + why));
  if (st.sn !== got.events.length - 1) fail("it is made at a sequence number other than its key log's last");
  const floor = min == null ? null : readMinimum(min);
  if (min != null && !floor) fail("the link's latest key log event is not spelled one way");
  if (floor && got.events[floor.sn]?.said !== floor.said) fail("its key log does not reach the latest event your Identity Agent has seen for the utility app's relay identifier: it may be an earlier log, from before a key was rotated away");
  // The page's own pinned minimum (`pinAppLink`), held the same way: a link cannot go below it.
  const pinned = pinnedMin == null ? null : readMinimum(pinnedMin);
  if (pinnedMin != null && !pinned) fail("this page's pinned key log event is not spelled one way");
  if (pinned && got.events[pinned.sn]?.said !== pinned.said) fail("its key log does not reach the event this page is pinned to for the utility app's relay identifier: it may be an earlier log, from before a key was rotated away");
  const keep = await holdLog(rid, got, st.log as string, known, fail, !!floor || !!pinned);
  if (!(await verifyEd25519(sig!, sealKeyStatementText(rid, key!, st.sn as number), got.key))) fail("the relay identifier's current key did not sign this key");
  return { key: key!, log: keep };
}

/** The link's sealing key, checked against the log this page holds, which is then the longer. Where the relay
 *  identifier names witnesses (and the link says where to ask them) the page also asks them for the log
 *  (`askWitnesses`), because what a link carries is only as new as the link: a log the witnesses vouch for that
 *  goes on past the link's means the key the link vouched the sealing key for has been rotated away, and that is
 *  refused, with the witnessed log kept so that a stale link stays refused. A log that carries on from what the
 *  witnesses vouch for (they may not have been told yet, a removal does not wait for them) is taken as before,
 *  held to the link's minimum. Witnesses that cannot be reached, or have receipted nothing, change nothing. */
export async function checkedSealKey(link: Pick<AppLink, "rid" | "seal" | "min" | "floor"> & { wit?: string[] }, logs: LogMemory, ask: typeof fetch, statement: string = link.seal): Promise<{ key: Uint8Array; log: string }> {
  const r = await checkSealKey(link.rid, statement, logs.get(link.rid), link.min, link.floor);
  if (link.wit?.length) {
    const mine = await readAnswerLog(link.rid, r.log, (why): never => {
      throw new Error(why);
    });
    const j = await judgeLinkLog(link.rid, r.log, await askWitnesses(link.rid, mine.inception, link.wit, ask));
    if (j.verdict === "refused") throw new Error("the link's sealing key is refused: the witnesses of the utility app's relay identifier hold a key log that cannot be right (two histories each receipted, or a rotation that cut every witness)");
    if (j.verdict === "moved_on" || j.verdict === "apart") {
      if (j.verdict === "moved_on") logs.set(link.rid, j.log as string);
      throw new Error(
        j.verdict === "moved_on"
          ? "the link's sealing key is refused: the utility app's relay identifier has moved on since this link was made, as its witnesses show: ask the utility app's owner for a new link"
          : "the link's sealing key is refused: the utility app's relay identifier has a different key log at the witnesses than the link carries",
      );
    }
  }
  logs.set(link.rid, r.log);
  return r;
}

/** A call was sealed to a sealing key that is not the one in force, and the back end said so
 *  (`isSealingKeyAnswer`). Nothing was believed or refused yet: `renewedSealKey` fetches the statement now in
 *  force and the call is sealed again. */
export class SealingKeyMoved extends Error {
  constructor() {
    super("The utility app's sealing key has moved on.");
    this.name = "SealingKeyMoved";
  }
}

/** The link this page was opened with names a sealing key that is out of date and the page could not get the
 *  one now in force: the person is to open the utility app again. */
export class LinkOutOfDate extends Error {
  constructor() {
    super("This link is out of date. Open this utility app again from your Identity Agent.");
    this.name = "LinkOutOfDate";
  }
}

/** The sealing key now in force, got after a call did not open (a rotation moved it): the statement
 *  is fetched from the back end's own address (`SEAL_STATEMENT_PATH`, the one a new link would carry) and checked
 *  as a link's is, held to the link's `min` and to the longest log this page already knows, so it must carry on
 *  from both and be signed by the relay identifier's current key; the witnesses a link names are asked as
 *  for a link. `held` is the key the failed call was sealed to. A statement that fails a check is `LinkOutOfDate`; a
 *  statement that cannot be fetched is the relay failing (`AppUnreachable`); one that names the key already held
 *  is not a rotation, so it is `AppUnreachable` too (trying again can still work). */
export async function renewedSealKey(link: Pick<AppLink, "rid" | "api" | "min" | "floor"> & { wit?: string[] }, logs: LogMemory, ask: typeof fetch, held: Uint8Array): Promise<{ key: Uint8Array; log: string }> {
  let r: Response;
  let text: string;
  try {
    r = await ask(link.api + SEAL_STATEMENT_PATH, { method: "GET", cache: "no-store" });
    text = await r.text();
  } catch {
    throw new AppUnreachable(0);
  }
  if (r.status !== 200) throw new AppUnreachable(r.status);
  let now: { key: Uint8Array; log: string };
  try {
    now = await checkedSealKey({ ...link, seal: text }, logs, ask, text);
  } catch {
    throw new LinkOutOfDate();
  }
  if (now.key.length === held.length && now.key.every((b, i) => b === held[i])) throw new AppUnreachable(r.status);
  return now;
}

/** `sealedCall`, and when the back end says the key it was sealed to has moved on, once the key now in force
 *  (`renewedSealKey`) and the same call sealed to that; a second such answer is `LinkOutOfDate`. The call's text is
 *  not touched, so what a person was sending is sent. `renew` is given the key that failed and keeps what it returns. */
async function sealedCallRenewing(
  link: Pick<AppLink, "rid" | "api">,
  key: () => Promise<Uint8Array>,
  renew: (held: Uint8Array) => Promise<Uint8Array>,
  call: SealedCall,
  nonce: string,
  underlying: typeof fetch,
  logs: LogMemory,
  now: number,
): Promise<SealedAnswer> {
  const held = await key();
  try {
    return await sealedCall(link, held, call, nonce, underlying, logs, now);
  } catch (e) {
    if (!(e instanceof SealingKeyMoved)) throw e;
  }
  const fresh = await renew(held);
  try {
    return await sealedCall(link, fresh, call, nonce, underlying, logs, now);
  } catch (e) {
    throw e instanceof SealingKeyMoved ? new LinkOutOfDate() : e;
  }
}

/** The relay that carries a call to the app's back end did not carry it (it answered with
 *  something other than the one sealed answer), as in a restart. Nothing was believed or
 *  refused: the call can be made again. Not a refusal to trust. */
export class AppUnreachable extends Error {
  constructor(public readonly status: number) {
    super(`The utility app could not be reached just now. Try again in a moment.`);
    this.name = "AppUnreachable";
  }
}

/** The answer the back end signs to a call that opened but was dated by a clock the
 *  back end does not share: 409, `{"error":"clock","server_time":…}` (ADR-072 Amendment 4; login-go's
 *  `ClockAnswer`, the `clock_answer` case in seal.json).
 *  Gives the back end's clock less this device's, in ms, or null when the answer is
 *  not that. It is read only from an answer `sealedCall` has already shown to be the app's. */
export function clockAnswerSkew(r: SealedAnswer, now = Date.now()): number | null {
  if (r.status !== 409) return null;
  try {
    const j = JSON.parse(new TextDecoder().decode(r.bytes)) as { error?: unknown; server_time?: unknown };
    return j && j.error === "clock" ? serverSkew(j.server_time, now) : null;
  } catch {
    return null;
  }
}

export interface SealedCall {
  method: string;
  /** Path and query, as the back end's routes see them. */
  target: string;
  headers: Record<string, string>;
  body: string;
}

export interface SealedAnswer {
  status: number;
  contentType: string;
  bytes: Uint8Array;
}

/** Makes a call to the back end that the relay reads none of: one fixed POST
 *  whose body is the call sealed for the back end, and whose answer is read
 *  only once opened and shown to be the app's for this call (`checkAppAnswer`).
 *  The proof and session headers are part of what is sealed. A refusal to open
 *  or to believe is an Error; the relay's own failure is an Error that says so. */
export async function sealedCall(
  link: Pick<AppLink, "rid" | "api">,
  sealKey: Uint8Array,
  call: SealedCall,
  nonce: string,
  underlying: typeof fetch,
  logs: LogMemory,
  now = Date.now(),
): Promise<SealedAnswer> {
  const content = utf8.encode(JSON.stringify({
    method: call.method,
    target: call.target,
    headers: { ...call.headers, "x-browser-answer-nonce": nonce },
    body: call.body,
    ts: new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z"),
  }));
  const { outer, reply } = await sealRequest(link.rid, sealKey, content);
  const r = await underlying(link.api + SEAL_PATH, { method: "POST", cache: "no-store", headers: { "content-type": "application/json" }, body: outer });
  const text = await r.text();
  // The relay is only the road: it failing (a restart, a busy moment) is not the
  // answer being wrong, so the person is told to try again, not warned off.
  if (isSealingKeyAnswer(r.status, text)) throw new SealingKeyMoved();
  if (r.status !== 200) throw new AppUnreachable(r.status);
  let inner: { status?: unknown; content_type?: unknown; body?: unknown; log?: unknown; sig?: unknown };
  try {
    inner = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await reply.open(text)));
  } catch (e) {
    throw e instanceof SealError ? new Error("the answer is not the utility app's: it does not open") : new Error("the answer is not the utility app's: it is not readable");
  }
  const bytes = unb64u(inner?.body);
  if (!Number.isInteger(inner?.status) || typeof inner?.content_type !== "string" || !bytes) throw new Error("the answer is not the utility app's: it is not readable");
  logs.set(link.rid, (await checkAppAnswer({ rid: link.rid, nonce, status: inner.status as number, contentType: inner.content_type as string, body: bytes,
    log: typeof inner.log === "string" ? inner.log : null, known: logs.get(link.rid), sig: typeof inner.sig === "string" ? inner.sig : null })).log);
  return { status: inner.status as number, contentType: inner.content_type as string, bytes };
}

// ---- the browser's key ---------------------------------------------------

export interface BrowserKey {
  privateKey: CryptoKey;
  jwk: { kty: string; crv: string; x: string; y: string };
  /** The RFC 7638 thumbprint, which names this key in a challenge (ADR-066). */
  thumbprint: string;
}

/** RFC 7638 thumbprint of a P-256 public JWK. */
export function browserKeyThumbprint(jwk: { x?: string; y?: string }): string {
  const t = thumbprintP256(jwk.x, jwk.y);
  if (!t) throw new Error("the browser key is not a P-256 key");
  return t;
}

// The key pair lives in IndexedDB as the CryptoKey objects themselves: the
// private key was made non-extractable, so not even this script can read it out.
function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open("app-sign-in", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
function idb<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return db().then(
    (d) =>
      new Promise<T>((res, rej) => {
        const t = d.transaction("keys", mode);
        const q = f(t.objectStore("keys"));
        t.oncomplete = () => res(q.result);
        t.onerror = () => rej(t.error);
      }),
  );
}

/** What this browser keeps a link's session and key under: the app, the relay
 *  that carries its calls and the address they go to, all three. A link that
 *  names the same app with another relay or address is another place, so a
 *  crafted one never reaches what was kept for the real one. */
export function linkSlot(link: Pick<AppLink, "aid" | "rid" | "api">): string {
  return JSON.stringify([link.aid, link.rid, link.api]);
}

/** This browser's key for a link (`linkSlot`): the one it already holds, else a
 *  new one it cannot export. */
export async function appBrowserKey(slot: string): Promise<BrowserKey> {
  const held = await idb<{ privateKey: CryptoKey; jwk: BrowserKey["jwk"] } | undefined>("readonly", (s) => s.get(slot));
  if (held) return { ...held, thumbprint: browserKeyThumbprint(held.jwk) };
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const j = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwk = { kty: j.kty!, crv: j.crv!, x: j.x!, y: j.y! };
  await idb("readwrite", (s) => s.put({ privateKey: pair.privateKey, jwk }, slot));
  return { privateKey: pair.privateKey, jwk, thumbprint: browserKeyThumbprint(jwk) };
}

// ---- proofs --------------------------------------------------------------

/** The string a browser signs to show it holds its key. */
export async function proofText(method: string, target: string, ts: string, nonce: string, binding: string, body = ""): Promise<string> {
  const h = b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(body))));
  return ["IABK1", method, target, ts, nonce, binding, h].join("\n");
}

/** Headers proving this browser holds its key, for a request to `target` (path
 *  and query as sent) with exactly `body`. `skewMs` is the app's clock less this
 *  one's, so a page on a wrong clock dates its proofs as the app counts. */
export async function proofHeaders(
  privateKey: CryptoKey,
  method: string,
  target: string,
  binding: string,
  body = "",
  skewMs = 0,
): Promise<Record<string, string>> {
  const ts = new Date(Date.now() + skewMs).toISOString().replace(/\.\d{3}Z$/, "Z");
  const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, utf8.encode(await proofText(method, target, ts, nonce, binding, body)));
  return { "X-Browser-Proof-Time": ts, "X-Browser-Proof-Nonce": nonce, "X-Browser-Proof": b64uEncode(new Uint8Array(sig)) };
}

/** The app's clock less this device's, in ms, from the time the app's signed
 *  answer gave; an Error if it gave none. */
export function serverSkew(serverTime: unknown, now = Date.now()): number {
  const t = typeof serverTime === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(serverTime) ? Date.parse(serverTime) : NaN;
  if (Number.isNaN(t)) throw new Error("the utility app gave no time to go by");
  return t - now;
}

// ---- the fetch the sign-in button uses -----------------------------------

export interface AppFetch {
  /** Pass as `fetchFn` to `SignInButton`, and `sessionEndpoint` below as its
   *  `sessionEndpoint`; `browserKey` is the thumbprint it names in the challenge. */
  fetchFn: typeof fetch;
  sessionEndpoint: string;
  browserKey: string;
  link: AppLink;
}

/** The sign-in button's `fetch` for one app, from the link the page was opened
 *  with. Every call goes to the app's back end with a nonce, and its answer is
 *  read only after it is shown to be the app's for that call. The call that
 *  starts a sign-in also carries this browser's public key and is refused unless
 *  the challenge it returns is the app's, for this key. Every later call carries
 *  a proof made with the key. A refusal is an Error the button shows. */
export async function appFetch(
  link: AppLink,
  opts: { fetchFn?: typeof fetch; browserKey?: (slot: string) => Promise<BrowserKey>; logs?: LogMemory; witnessFetch?: typeof fetch } = {},
): Promise<AppFetch> {
  const logs = opts.logs ?? browserLogMemory();
  const underlying = opts.fetchFn ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  const appKey = await checkAppKeyLog(link.aid, link.kel);
  let sealKey = (await checkedSealKey(link, logs, opts.witnessFetch ?? underlying)).key;
  const mine = await (opts.browserKey ?? appBrowserKey)(linkSlot(link));
  const sessionEndpoint = `${link.api}/signin/session`;
  let skew = 0;
  let started: { token: string; expiry: number } | undefined;
  const fetchFn = (async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    const method = (init.method ?? "GET").toUpperCase();
    const isStart = method === "POST" && url === sessionEndpoint;
    let body = init.body as string | undefined;
    if (isStart) body = JSON.stringify({ ...JSON.parse(body ?? "{}"), jwk: mine.jwk });
    const u = new URL(url);
    if (url !== link.api && !url.startsWith(link.api + "/")) throw new Error("this page speaks only to its own utility app's back end");
    // A device whose clock is off by more than the back end takes is told the time
    // in a signed answer, and dates the call by it, once.
    let r: SealedAnswer;
    for (let again = false; ; again = true) {
      const headers: Record<string, string> = { ...(init.headers as Record<string, string> | undefined) };
      if (!isStart && started) {
        if (Date.parse(String(started.expiry)) < Date.now() + skew) throw new Error("the sign-in lapsed; start again");
        Object.assign(headers, await proofHeaders(mine.privateKey, method, new URL(url).pathname + new URL(url).search, started.token, body ?? "", skew));
      }
      const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(12)));
      r = await sealedCallRenewing(link, async () => sealKey, async (held) => (sealKey = (await renewedSealKey(link, logs, opts.witnessFetch ?? underlying, held)).key),
        { method, target: u.pathname + u.search, headers: lowerCase(headers), body: body ?? "" }, nonce, underlying, logs, Date.now() + skew);
      const off = clockAnswerSkew(r);
      if (off === null) break;
      if (again) throw new Error("This device's clock is too far from the utility app's to sign in. Set the date and time on this device, then try again.");
      skew = off;
    }
    const bytes = r.bytes;
    if (isStart && r.status >= 200 && r.status < 300) {
      const s = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, string>;
      skew = serverSkew(s.server_time);
      const c = await checkAppChallenge({ aid: link.aid, key: appKey, body: s.canonical_body, sig: s.sig, rid: link.rid, api: link.api, pointer: s.relay_or_qr_url, ownThumbprint: mine.thumbprint, now: Date.now() + skew });
      // The app's own name for this sign-in is what each later proof is bound to.
      started = { token: s.session_token, expiry: Date.parse(c.expiry) };
    }
    return new Response(bytes as BufferSource, { status: r.status, headers: { "content-type": r.contentType || "application/json" } });
  }) as typeof fetch;
  return { fetchFn, sessionEndpoint, browserKey: mine.thumbprint, link };
}

// ---- the signed-in page --------------------------------------------------

/** The app ended the session (or never knew it): the person has to sign in
 *  again. The message is a sentence a person can read and act on. */
export class SessionEnded extends Error {
  constructor() {
    super("Your session with this app has ended, so you have been signed out. Sign in again to carry on.");
    this.name = "SessionEnded";
  }
}

/** One answer from the app, already shown to be the app's. */
export interface AppCall {
  status: number;
  bytes: Uint8Array;
  /** The body read as JSON; `{}` when it has none. */
  json<T = Record<string, unknown>>(): T;
}

export interface AppSession {
  link: AppLink;
  /** The session this page holds for the app, if it holds one, never another tab's in
   *  its place; the rule is written once, in `appSession`. */
  held(): string | null;
  /** Holds the session a sign-in handed over, and keeps it where the browser lets it. */
  keep(token: string): void;
  /** A call to the app's back end as the person signed in: carries the session
   *  and a proof made with the browser's key, and is believed only if the
   *  app's signed answer holds for it. Throws `SessionEnded` on a 401, after
   *  forgetting the session. */
  call(method: string, path: string, body?: string): Promise<AppCall>;
  /** Who the app says is signed in (`GET /session/whoami`). */
  whoami(): Promise<{ pairwise_aid: string; browser_key: string; server_time: string }>;
  /** Ends the session at the app, as far as the app can be reached, and forgets it here. */
  signOut(): Promise<void>;
  /** The browser's key, for a page that must sign more with it (never exportable). */
  key(): Promise<BrowserKey>;
  /** The app's clock less this device's, ms; known after the first call. */
  skewMs(): number;
  /** Asks the signed-in person to sign `text` with their own Identity Agent, on their own device
   *  (ADR-080), and resolves with `{signature, signer_aid, kel_sn}` once they approve. The person
   *  is shown a pointer and every state of the wait (`statementWords`); no page draws its own.
   *  Rejects with `StatementNotSigned` (declined, expired, cancelled, refused or failed, in a sentence)
   *  and with `SessionEnded` when the session has ended. `title` is a decision's sentence, which a
   *  decision-approval statement carries only the hash of, so the person's device can show it checked. */
  signStatement(text: string, opts?: SignStatementOptions): Promise<SignedStatement>;
}

/** What a person's Identity Agent signed, as the page hands it to the app to check. `kel_sn` is the
 *  KERI sequence number of the latest establishment event of the signer's key log. */
export interface SignedStatement {
  signature: string;
  signer_aid: string;
  kel_sn: number;
}

/** The screen a statement's wait is shown on. `show` is told every change; `close` ends it. The default
 *  screen is the one `IdentityAgentApp` draws (`bundle.tsx`). */
export interface StatementPresenter {
  show(view: StatementView, actions: { cancel(): void; again(): void }): void;
  close(): void;
}

export interface SignStatementOptions {
  title?: string;
  /** Overrides the session's screen, for a page that must draw its own. It shows the same views. */
  presenter?: StatementPresenter;
}

/** A statement that was not signed, and why: the person said no (`declined`), it ran out of time
 *  (`expired`), the person closed the screen (`cancelled`), the app or the Identity Agent would not ask
 *  (`refused`), or something failed (`error`). `message` is a sentence a person can act on. */
export class StatementNotSigned extends Error {
  constructor(public readonly reason: "declined" | "expired" | "cancelled" | "refused" | "error", message: string) {
    super(message);
    this.name = "StatementNotSigned";
  }
}

type SessionStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/** Where a page that names no storage keeps its session: the browser's lasting
 *  storage, so that a sign-in lasts as long as the utility app's owner set and not
 *  only until the tab is closed (ADR-072). The tab's own where there is no other,
 *  or where the lasting one refuses the session (it is full). */
function defaultStorage(slot: string): SessionStorage {
  let lasting: SessionStorage | null = null;
  try {
    if (typeof localStorage !== "undefined") lasting = localStorage;
  } catch {
    // The browser refuses this page lasting storage.
  }
  if (!lasting) return sessionStorage;
  const kept = lasting;
  const inTab = "tab-" + slot;
  const tab = <T,>(use: (s: Storage) => T): T | null => {
    try {
      return use(sessionStorage);
    } catch {
      return null; // The browser refuses this page the tab's storage: nothing is there.
    }
  };
  // An earlier version kept its session here, where nothing reads it now.
  tab((s) => s.removeItem(slot));
  return {
    // Only the session falls back to the tab; a mark is for the other tabs.
    getItem: (k) => (k === slot ? tab((s) => s.getItem(inTab)) : null) ?? kept.getItem(k),
    setItem(k, token) {
      if (k !== slot) return kept.setItem(k, token);
      try {
        kept.setItem(k, token);
      } catch {
        sessionStorage.setItem(inTab, token);
        return;
      }
      tab((s) => s.removeItem(inTab));
    },
    removeItem(k) {
      if (tab((s) => s.getItem(inTab)) === null) kept.removeItem(k);
      else tab((s) => s.removeItem(inTab));
    },
  };
}

/** The signed-in half of a utility app's page, from the link it was opened
 *  with: the one place a page makes signed calls, checks each answer is the
 *  app's, keeps its session and ends it. A page has no copy of any of it. */
export function appSession(
  link: AppLink,
  opts: {
    /** Where the session is kept: the browser's lasting storage unless set. A page
     *  that should forget its person with the tab passes `sessionStorage`. */
    storage?: SessionStorage;
    fetchFn?: typeof fetch;
    browserKey?: (slot: string) => Promise<BrowserKey>;
    logs?: LogMemory;
    witnessFetch?: typeof fetch;
    /** The screen a statement's wait is shown on; `IdentityAgentApp.appSession` sets its own. */
    statementPresenter?: StatementPresenter;
    /** How long between looks at a statement's answer, ms (2000). */
    statementPollMs?: number;
    sleep?: (ms: number) => Promise<void>;
  } = {},
): AppSession {
  const logs = opts.logs ?? browserLogMemory();
  const underlying = opts.fetchFn ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  const slot = "session:" + linkSlot(link);
  const storage = opts.storage ?? defaultStorage(slot);
  // Every tab shares the lasting storage. An open page holds at most one session,
  // the first it finds kept or the last signed in on it, until it signs out, the
  // back end refuses that session, or it finds the mark another tab left when that
  // session ended there; then it holds none until somebody signs in on it.
  // The mark is a hash of the session, never the session.
  const endedSlot = slot + ":ended";
  const markOf = (token: string) => blake3Qb64(utf8.encode(token));
  let own: string | null | undefined; // undefined: none found yet; null: ended on this page
  const held = (): string | null => {
    if (own === undefined) own = storage.getItem(slot) || undefined;
    if (own && storage.getItem(endedSlot) === markOf(own)) own = null;
    return own ?? null;
  };
  const forget = (token: string) => {
    if (storage.getItem(slot) === token) storage.removeItem(slot);
    if (own === token) own = null;
    try {
      storage.setItem(endedSlot, markOf(token));
    } catch {
      // No room for the mark: another tab on this session hears it from the back end.
    }
  };
  let sealKey: Promise<{ key: Uint8Array; log: string }> | undefined;
  let skew = 0;
  let synced = false;
  let mine: Promise<BrowserKey> | undefined;
  const key = () => (mine ??= (opts.browserKey ?? appBrowserKey)(linkSlot(link)));
  const sha256b64u = async (t: string) => b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(t))));

  async function raw(method: string, path: string, body: string, token = held()): Promise<AppCall> {
    if (!token) throw new SessionEnded();
    const k = await key();
    let r: SealedAnswer;
    for (let again = false; ; again = true) {
      const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(12)));
      const proof = await proofHeaders(k.privateKey, method, path, await sha256b64u(token), body, skew);
      const headers: Record<string, string> = lowerCase({ Authorization: "Bearer " + token, ...proof });
      if (method !== "GET") headers["content-type"] = "application/json";
      r = await sealedCallRenewing(link, async () => (await (sealKey ??= checkedSealKey(link, logs, opts.witnessFetch ?? underlying))).key,
        async (held) => {
          const fresh = await renewedSealKey(link, logs, opts.witnessFetch ?? underlying, held);
          sealKey = Promise.resolve(fresh);
          return fresh.key;
        },
        { method, target: path, headers, body: method === "GET" ? "" : body }, nonce, underlying, logs, Date.now() + skew);
      const off = clockAnswerSkew(r);
      if (off === null) break;
      if (again) throw new Error("This device's clock is too far from the utility app's. Set the date and time on this device, then try again.");
      skew = off;
    }
    const bytes = r.bytes;
    if (r.status === 401) {
      forget(token);
      throw new SessionEnded();
    }
    return { status: r.status, bytes, json: <T,>() => JSON.parse(new TextDecoder().decode(bytes) || "{}") as T };
  }

  const session: AppSession = {
    link,
    held,
    keep(token) {
      own = token;
      try {
        storage.setItem(slot, token);
      } catch {
        // Nowhere to keep it: the page holds it until it is closed or loaded again.
      }
    },
    key,
    skewMs: () => skew,
    async whoami() {
      const r = await raw("GET", "/session/whoami", "");
      if (r.status !== 200) throw new Error("The utility app would not say who is signed in.");
      const w = r.json<{ pairwise_aid: string; browser_key: string; server_time: string }>();
      skew = serverSkew(w.server_time);
      synced = true;
      return w;
    },
    async call(method, path, body = "") {
      // A reload has lost the app's clock: ask for it first, so the proof is dated as the app counts.
      if (!synced) await session.whoami();
      return raw(method.toUpperCase(), path, body);
    },
    async signStatement(text, o = {}) {
      return askStatement(session, text, o, {
        presenter: o.presenter ?? opts.statementPresenter,
        pollMs: opts.statementPollMs ?? 2000,
        sleep: opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
      });
    },
    async signOut() {
      const token = held();
      try {
        if (token && !synced) await session.whoami();
        // This session, also when somebody has signed in on the page meanwhile.
        if (token) await raw("POST", "/session/signout", "{}", token);
      } catch {
        // The app could not be reached or had already ended it: either way this browser forgets it.
      } finally {
        if (token) forget(token);
      }
    },
  };
  return session;
}

/** How long a statement may wait for the person, as the app holds it to: a little over its window. */
const STATEMENT_GIVE_UP_MS = 11 * 60 * 1000;

async function askStatement(
  session: AppSession,
  text: string,
  o: SignStatementOptions,
  env: { presenter?: StatementPresenter; pollMs: number; sleep: (ms: number) => Promise<void> },
): Promise<SignedStatement> {
  const say = (view: StatementView, actions = { cancel() {}, again() {} }) => env.presenter?.show(view, actions);
  let action: "cancel" | "again" | null = null;
  const actions = { cancel: () => void (action = "cancel"), again: () => void (action = "again") };
  // The request has ended: the screen says why, and its Close closes it, since nothing is waiting on it now.
  const fail = (reason: StatementNotSigned["reason"], message: string, view: StatementView): never => {
    say(view, { cancel: () => env.presenter?.close(), again() {} });
    throw new StatementNotSigned(reason, message);
  };
  const start = async (): Promise<{ id: string; pointer: string }> => {
    let r: AppCall;
    try {
      r = await session.call("POST", "/session/statement", JSON.stringify(o.title ? { statement: text, title: o.title } : { statement: text }));
    } catch (e) {
      if (e instanceof SessionEnded) {
        env.presenter?.close();
        throw e;
      }
      const why = (e as Error).message || "The app could not be reached.";
      return fail("error", why, { state: "error", reason: why });
    }
    const body = r.json<{ id?: string; pointer?: string; error?: string }>();
    if (r.status !== 200 || !body.id || !body.pointer) {
      const why = statementProblem(r.status, body.error);
      return fail("refused", why, { state: "error", reason: why });
    }
    return { id: body.id, pointer: body.pointer };
  };

  for (;;) {
    let ask = await start();
    action = null;
    say({ state: "pointer", pointer: ask.pointer, statement: text }, actions);
    const until = Date.now() + STATEMENT_GIVE_UP_MS;
    let shown = "pointer";
    for (let first = true; ; first = false) {
      if (!first) await env.sleep(env.pollMs);
      if (action === "cancel") {
        env.presenter?.close();
        throw new StatementNotSigned("cancelled", "You closed the request. Nothing was signed.");
      }
      if (action === "again") {
        action = null;
        // After a no, Try again asks for a new code: the old one would only be declined again.
        if (shown === "declined") break;
        say({ state: "waiting", pointer: ask.pointer, statement: text }, actions);
        shown = "waiting";
      }
      let r: AppCall;
      try {
        r = await session.call("GET", "/session/statement/" + encodeURIComponent(ask.id));
      } catch (e) {
        if (e instanceof SessionEnded) {
          env.presenter?.close();
          throw e;
        }
        if (Date.now() > until) return fail("expired", "This request expired before it was signed.", { state: "expired" });
        continue; // a poll that fails is tried again, until the request would have expired anyway
      }
      if (r.status === 404) {
        // The Identity Agent that asked has forgotten it (a restart): it is gone, as an expired one is.
        say({ state: "expired" }, actions);
        shown = "expired";
      } else if (r.status !== 200) {
        if (Date.now() > until) return fail("expired", "This request expired before it was signed.", { state: "expired" });
        continue;
      } else {
        const b = r.json<Record<string, unknown>>();
        switch (b.state) {
          case "verified": {
            const sig = b.signature, aid = b.signer_aid, sn = b.kel_sn;
            if (typeof sig !== "string" || !sig || typeof aid !== "string" || !aid || typeof sn !== "number" || !Number.isInteger(sn) || sn < 0) {
              const why = "Your device signed, but the answer was not whole, so nothing was sent. Try again.";
              return fail("error", why, { state: "error", reason: why });
            }
            say({ state: "signed" }, actions);
            env.presenter?.close();
            return { signature: sig, signer_aid: aid, kel_sn: sn };
          }
          case "scanned":
            if (shown !== "scanned") say({ state: "scanned", pointer: ask.pointer, statement: text }, actions);
            shown = "scanned";
            break;
          case "declined":
            if (shown !== "declined") say({ state: "declined" }, actions);
            shown = "declined";
            break;
          case "expired":
            if (shown !== "expired") say({ state: "expired" }, actions);
            shown = "expired";
            break;
          default:
            if (shown === "pointer" || shown === "scanned") say({ state: "waiting", pointer: ask.pointer, statement: text }, actions);
            if (shown === "pointer") shown = "waiting";
        }
      }
      if (shown === "expired") {
        // Only the person asking for a new code starts one; closing the screen ends it.
        for (;;) {
          await env.sleep(env.pollMs);
          if (action === "cancel") {
            env.presenter?.close();
            throw new StatementNotSigned("expired", "This request expired before it was signed.");
          }
          if (action === "again") break;
        }
        break;
      }
    }
  }
}

export { pollProblem, refusalInWords, refusalNextStep, refusalProblem, signInProblem, type RefusalNextStep } from "./signInProblem.js";
import { statementProblem, type StatementView } from "./statementWords.js";
export { statementWords, type StatementView, type StatementWords } from "./statementWords.js";

export { signPersonStatement, personStatementBytes, personFingerprint, personSigner, personVerkey, lowSSignature, LIST_CONVERSATION } from "./personStatement.js";
export type { PersonKind, PersonProof, PersonStatement, PersonStatementRequest, SignedPersonStatement } from "./personStatement.js";
