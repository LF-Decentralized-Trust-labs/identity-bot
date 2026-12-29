import { useEffect, useRef, useState } from "react";
import { readPageSession, type PageSessionRead } from "./pageSession.js";

export type PollState =
  | "idle"
  | "connecting"
  | "awaiting_approval"
  | "verified"
  | "declined"
  | "expired"
  | "error";

export interface SessionPollOptions {
  intervalMs?: number;
  /** Handed back when this browser created the session. Without it the Identity
   *  Agent reports the state but withholds who signed in, so a bystander who
   *  photographed the QR code learns nothing about the person. */
  collectorSecret?: string | null;
  /** The fetch to read the session with; a utility app's page passes the one `appFetch` makes. */
  fetchFn?: typeof fetch;
}

export function useSessionPoll(
  sessionEndpoint: string,
  sessionToken: string | null,
  opts: number | SessionPollOptions = 1500,
): { state: PollState; appSessionToken?: string; result?: PageSessionRead; error?: string; lastRefusal?: string; reason?: string } {
  const { intervalMs = 1500, collectorSecret = null, fetchFn } =
    typeof opts === "number" ? { intervalMs: opts } : opts;
  const [state, setState] = useState<PollState>("idle");
  // The sign-in the rest of this state was read for.
  const [readFor, setReadFor] = useState<string | null>(null);
  const [appSessionToken, setAppSessionToken] = useState<string | undefined>();
  const [result, setResult] = useState<PageSessionRead | undefined>();
  const [lastRefusal, setLastRefusal] = useState<string | undefined>();
  const [reason, setReason] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  // Read at each poll rather than restarting it: a page that passes a new fetch on
  // every render must not start the sign-in's reads over.
  const latest = useRef({ collectorSecret, fetchFn });
  latest.current = { collectorSecret, fetchFn };
  // The sign-in that has settled. It is not read again, so a read the Identity
  // Agent no longer answers cannot turn its outcome into an error.
  const settled = useRef<string | null>(null);
  useEffect(() => {
    if (!sessionToken || settled.current === sessionToken) return;
    // One read at a time: the next starts only after the last has answered, an
    // interval after the last one started (at once if it took longer), so a slow
    // read never has another started beside it and a quick network keeps its pace.
    // Nothing is read or set once the sign-in has settled or the page has moved on.
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      const started = Date.now();
      try {
        const { collectorSecret, fetchFn } = latest.current;
        const data = await readPageSession({ sessionEndpoint, sessionToken, collectorSecret, fetchFn });
        const s = data.state;
        // Recorded even when these reads were stopped, so reads started in their
        // place do not ask after a sign-in that has already settled.
        if (s === "verified" || s === "declined" || s === "expired") settled.current = sessionToken;
        if (stopped) return;
        setLastRefusal(data.lastRefusal);
        setReason(data.reason);
        if (s === "verified") {
          setState("verified");
          setResult(data);
          if (data.appSessionToken) setAppSessionToken(data.appSessionToken);
          return;
        } else if (s === "declined") {
          setState("declined");
          return;
        } else if (s === "expired") {
          setState("expired");
          return;
        } else if (s === "connected" || s === "scanned") {
          setState("awaiting_approval");
        } else {
          setState("connecting");
        }
      } catch (e) {
        if (stopped) return;
        setState("error");
        setError((e as Error).message);
      }
      if (!stopped) timer = setTimeout(poll, Math.max(0, intervalMs - (Date.now() - started)));
    };
    setReadFor(sessionToken);
    setState("connecting");
    setAppSessionToken(undefined);
    setResult(undefined);
    setLastRefusal(undefined);
    setReason(undefined);
    setError(undefined);
    poll();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
    };
  }, [sessionEndpoint, sessionToken, intervalMs]);

  // What the last sign-in came to is never said of the one just started.
  if (sessionToken !== readFor) return { state: sessionToken ? "connecting" : "idle" };
  return { state, appSessionToken, result, error, lastRefusal, reason };
}