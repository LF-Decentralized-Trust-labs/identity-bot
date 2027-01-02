import React, { useCallback, useState } from "react";
import { detectLocalAgent, openDesktopLoginDeepLink, triggerLocalLogin } from "./agentDetect.js";
import { useSessionPoll } from "./useSessionPoll.js";
import { startPageSession, type PageSessionRead } from "./pageSession.js";
import { LoginQrCode } from "./LoginQrCode.js";
import { requiredScoreRefusal } from "@identity-agent/login-verify/browser";
import { pollProblem, refusalProblem, signInProblem } from "./signInProblem.js";

export interface SignInButtonProps {
  sessionEndpoint: string;
  requestDisclosures: string[];
  requestCredentials?: Array<{ schemaSaid: string; required?: boolean }>;
  /** Thumbprint of a key this browser holds and cannot export (ADR-066). The
   *  challenge names it and the person's approval is for that key. */
  browserKey?: string;
  /** The kind of front end this page is. A utility app's page passes "browser"
   *  (ADR-072); a website asset needs none. */
  frontEnd?: "browser" | "installed_app";
  /** The code of an invite the person was given (`getInviteTokenFromUrl`).
   *  When the asset's own member list does not hold them, signing in with it
   *  adds the identity that signs. */
  invite?: string;
  /** The fetch every call goes through. A utility app's page passes the one
   *  `appFetch` (`@identity-agent/login-web/app`) makes, which checks each answer
   *  is the app's and signs each request with the browser's key. */
  fetchFn?: typeof fetch;
  /** An identity level to ask for. With `required`, every sign-in goes to
   *  `onError`, because no identity level service provider is connected. */
  requestScore?: { minBand?: "red" | "amber" | "green"; minScore?: number; required?: boolean };
  theme?: "light" | "dark" | "auto";
  size?: "small" | "medium" | "large";
  qrFallback?: boolean;
  /** Whether to look for an Identity Agent on this device (at a fixed loopback address) and hand it
   *  the sign-in. A website's page may; a utility app's page (`frontEnd` "browser") never does: its
   *  sign-in goes through the app's own back end, and a hosted page reaches nothing on the
   *  visitor's own machine. Defaults to true except for a utility app's page. */
  sameDeviceProbe?: boolean;
  /** With a back end: forward `collectorSecret` to it and have it call
   *  confirmLoginSession — the Identity Agent will not name the person without it.
   *  With no back end: `signIn` is what the Identity Agent handed this page, and
   *  `checkSignInInPage` (`@identity-agent/login-verify/browser`) checks it. */
  onSuccess?: (session: {
    sessionToken: string;
    appSessionToken?: string;
    collectorSecret?: string | null;
    signIn?: PageSessionRead;
  }) => void;
  onError?: (err: Error) => void;
}

/** Whether a sign-in button looks for an Identity Agent on this device: as `sameDeviceProbe` says when
 *  it is given, and otherwise yes for a website and no for a utility app's page (`frontEnd` "browser"). */
export function probesSameDevice(frontEnd: SignInButtonProps["frontEnd"], sameDeviceProbe?: boolean): boolean {
  return sameDeviceProbe ?? frontEnd !== "browser";
}

const SIZES = {
  small: { height: 32, font: 13, logo: 20 },
  medium: { height: 40, font: 15, logo: 24 },
  large: { height: 48, font: 17, logo: 28 },
};

function IALogo({ size }: { size: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="10" fill="#1a56db" />
      <path d="M8 12l3 3 5-6" stroke="#fff" strokeWidth="2" fill="none" strokeLinecap="round" />
    </svg>
  );
}

export function SignInButton({
  sessionEndpoint,
  requestDisclosures,
  requestCredentials = [],
  requestScore,
  browserKey,
  frontEnd,
  invite,
  fetchFn,
  theme = "auto",
  size = "medium",
  qrFallback = true,
  sameDeviceProbe,
  onSuccess,
  onError,
}: SignInButtonProps) {
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [collectorSecret, setCollectorSecret] = useState<string | null>(null);
  const [relayUrl, setRelayUrl] = useState<string | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showQr, setShowQr] = useState(false);
  const dims = SIZES[size];
  const poll = useSessionPoll(sessionEndpoint, sessionToken, { collectorSecret, fetchFn });

  const askedScore = requestScore
    ? { min_band: requestScore.minBand, min_score: requestScore.minScore, required: requestScore.required }
    : undefined;
  const scoreRefusal = poll.state === "verified" ? requiredScoreRefusal(askedScore) : undefined;
  const signedIn = poll.state === "verified" && !scoreRefusal;

  React.useEffect(() => {
    if (scoreRefusal) {
      onError?.(new Error(pollProblem({ state: "declined", reason: scoreRefusal })));
    } else if (poll.state === "verified" && sessionToken) {
      onSuccess?.({ sessionToken, appSessionToken: poll.appSessionToken, collectorSecret, signIn: poll.result });
    }
    if (poll.state === "declined" || poll.state === "expired" || poll.state === "error") {
      onError?.(new Error(pollProblem({ state: poll.state, reason: poll.reason, error: poll.error })));
    }
  }, [poll.state, poll.appSessionToken, poll.result, poll.error, poll.reason, scoreRefusal, sessionToken, collectorSecret, onSuccess, onError]);

  const startLogin = useCallback(async () => {
    setBusy(true);
    try {
      const data = await startPageSession({
        sessionEndpoint,
        fetchFn,
        body: {
          requestDisclosures,
          requestCredentials: requestCredentials.map((c) => ({
            schema_said: c.schemaSaid,
            required: c.required ?? false,
          })),
          browserKey,
          frontEnd,
          ...(invite ? { invite } : {}),
          requestScore: askedScore,
        },
      });
      setSessionToken(data.sessionToken);
      setCollectorSecret(data.collectorSecret);
      setRelayUrl(data.pointerUrl);
      setQrUrl(data.qrUrl);

      if (qrFallback) {
        setShowQr(true);
      }

      const hasAgent = probesSameDevice(frontEnd, sameDeviceProbe) && (await detectLocalAgent());
      const rpBase = window.location.origin;
      if (hasAgent) {
        const ok = await triggerLocalLogin({
          sessionToken: data.sessionToken,
          rpBaseUrl: rpBase,
        });
        if (!ok) {
          openDesktopLoginDeepLink({
            siteAid: "",
            sessionToken: data.sessionToken,
            serverOobiUrl: data.pointerUrl,
            rpSessionUrl: rpBase,
          });
        }
      }
    } catch (e) {
      onError?.(new Error(signInProblem("error", (e as Error).message)));
    } finally {
      setBusy(false);
    }
  }, [sessionEndpoint, requestDisclosures, requestCredentials, requestScore, browserKey, frontEnd, invite, fetchFn, qrFallback, sameDeviceProbe, onError]);

  const isDark =
    theme === "dark" ||
    (theme === "auto" && typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches);

  const label =
    poll.state === "awaiting_approval"
      ? "Approve in your Identity Agent"
      : busy || poll.state === "connecting"
        ? "Connecting…"
        : signedIn
          ? "Signed in"
          : "Sign in with Identity Agent";

  return (
    <div className="ia-login-widget" data-theme={isDark ? "dark" : "light"}>
      <button
        type="button"
        onClick={startLogin}
        disabled={busy || signedIn}
        style={{
          display: "inline-flex",
          alignItems: "center",
          gap: 8,
          height: dims.height,
          padding: "0 16px",
          fontSize: dims.font,
          fontWeight: 500,
          borderRadius: 6,
          border: isDark ? "1px solid #444" : "1px solid #d1d5db",
          background: isDark ? "#1f2937" : "#fff",
          color: isDark ? "#f9fafb" : "#111827",
          cursor: busy ? "wait" : "pointer",
        }}
      >
        <IALogo size={dims.logo} />
        {label}
      </button>

      {poll.lastRefusal && poll.state !== "verified" && (
        <p role="alert" style={{ fontSize: dims.font, margin: "8px 0 0" }}>
          {refusalProblem(poll.lastRefusal)}
        </p>
      )}

      {showQr && (qrUrl ?? relayUrl) && (
        <LoginQrCode
          url={qrUrl ?? relayUrl!}
          copyUrl={qrUrl ?? relayUrl ?? undefined}
          hint={
            poll.state === "awaiting_approval"
              ? "Approve the login request in Identity Agent"
              : "Open Identity Agent on your phone → Scan → point at this code"
          }
        />
      )}
    </div>
  );
}