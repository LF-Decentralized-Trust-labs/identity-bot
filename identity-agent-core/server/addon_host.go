package server

import (
	"errors"
	"fmt"
	"identity-agent-core/limits"
	"sync"

	"context"
	"identity-agent-core/asset"
	"identity-agent-core/authprovider"
	"identity-agent-core/didcomm"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/internal/hostlink"
	"identity-agent-core/login"
	"identity-agent-core/permission"
	"identity-agent-core/schemas"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"net/http"
	"time"
)

// AddonHost is the server's side of the handle an add-on has on s (package
// addon); s may be nil for the helpers that need no server. It asks for a
// token only package addon makes (hostlink.Token), so every use of the handle
// goes through that package; it keeps nothing from code an app chooses to
// link. Each method of what it returns calls the server's own; none is a
// second copy.
//
// It is a function an add-on calls, rather than something the server
// registers when it starts, so that a program that includes no add-on (the
// phone core, the core's own desktop program) links none of it, nor the test fixtures
// it hands to the add-ons' tests.
func AddonHost(s *CoreServer, t hostlink.Token) any {
	hostlink.Refuse(t, "server.AddonHost")
	return hostWrapper{s}
}

type hostWrapper struct{ s *CoreServer }

// addonStates is what each add-on keeps for one server
// (addon.Host.AddonState).
type addonStates struct{ m sync.Map }

func (h hostWrapper) AddonState(key any, make func() any) any {
	if v, ok := h.s.addonStates.m.Load(key); ok {
		return v
	}
	v, _ := h.s.addonStates.m.LoadOrStore(key, make())
	return v
}

func (h hostWrapper) AnchorRecord() (bool, error)  { return h.s.anchorRecord() }
func (h hostWrapper) AssetHandler() *asset.Handler { return h.s.assetHandler }
func (h hostWrapper) AuthorityOf(r *http.Request) (coretypes.Authority, func(), error) {
	return h.s.authorityOf(r)
}
func (h hostWrapper) AwaitingFor(holder string, pending bool) string {
	return h.s.awaitingFor(holder, pending)
}
func (h hostWrapper) BindSigner(aid string, signer string) (ControllerGrant, error) {
	return h.s.bindSigner(aid, signer)
}
func (h hostWrapper) EndBrowserKeys(r *http.Request, thumbprint, person string) (int, error) {
	return h.s.endBrowserKeys(r, thumbprint, person)
}
func (h hostWrapper) AppKeyStillSpeaks(callerAsset, thumbprint, person string) bool {
	return h.s.appKeyStillSpeaks(callerAsset, thumbprint, person)
}
func (h hostWrapper) EndAppKey(r *http.Request, callerAsset, thumbprint string) (int, error) {
	return h.s.endAppKey(r, callerAsset, thumbprint)
}
func (h hostWrapper) CredentialLog(registrySAID string, acdcSAID string) ([]string, string, error) {
	return h.s.credentialLog(registrySAID, acdcSAID)
}
func (h hostWrapper) DelegatedFromHere(aid string, e coretypes.OwnEvidence) error {
	return h.s.delegatedFromHere(aid, e)
}
func (h hostWrapper) EngineSigns() { h.s.engineSigns() }
func (h hostWrapper) EnrichProvenCaller(caller *permission.CallerContext) {
	h.s.enrichProvenCaller(caller)
}
func (h hostWrapper) FindAgentAssetByAID(aid string) *coretypes.AgentRef {
	return h.s.findAgentAssetByAID(aid)
}
func (h hostWrapper) FindCapabilityGrant(aid string) *coretypes.GrantRef {
	return h.s.findCapabilityGrant(aid)
}
func (h hostWrapper) GetPublicURL(r *http.Request) string { return h.s.getPublicURL(r) }
func (h hostWrapper) StartBrowserKeySignIn(assetID, audience, browserKey, publicURL string) (BrowserKeySignIn, error) {
	return h.s.startBrowserKeySignIn(assetID, audience, browserKey, publicURL)
}
func (h hostWrapper) StartFrontEndKeySignIn(r *http.Request, callerAsset, assetID, audience, key, frontEnd, publicURL string, proof *InstalledAppKeyProof) (BrowserKeySignIn, error) {
	return h.s.startFrontEndKeySignIn(r, callerAsset, assetID, audience, key, frontEnd, publicURL, proof)
}
func (h hostWrapper) BeginInstalledAppKey(r *http.Request, callerAsset, assetID string) (InstalledAppKeyAsk, error) {
	return h.s.beginInstalledAppKey(r, callerAsset, assetID)
}
func (h hostWrapper) MakeInstalledAppKeyCredential(r *http.Request, callerAsset, assetID, ask string, req TPMCredentialRequest) (*secureenclave.TPMCredential, error) {
	return h.s.makeInstalledAppKeyCredential(r, callerAsset, assetID, ask, req)
}
func (h hostWrapper) AssetStillAdmits(assetID, pairwiseAID string) (bool, error) {
	return h.s.assetStillAdmits(assetID, pairwiseAID)
}
func (h hostWrapper) BrowserKeySpeaksUntil(assetID, pairwiseAID, thumbprint string) (time.Time, bool, error) {
	return h.s.browserKeySpeaksUntil(assetID, pairwiseAID, thumbprint)
}
func (h hostWrapper) BrowserKeySignInResult(siteAID, session, collector string) (BrowserKeySignInResult, error) {
	return h.s.browserKeySignInResult(siteAID, session, collector)
}
func (h hostWrapper) GrantController(g ControllerGrant, now time.Time, by coretypes.Authority) (ControllerGrant, error) {
	return h.s.grantController(g, now, by)
}
func (h hostWrapper) GrantsHeldBy(agentAID string, usableOnly bool) []store.CredentialRecord {
	return h.s.grantsHeldBy(agentAID, usableOnly)
}
func (h hostWrapper) GrantsHeldByEach(agentAIDs []string, usableOnly bool) (map[string][]store.CredentialRecord, error) {
	return h.s.grantsHeldByEach(agentAIDs, usableOnly)
}
func (h hostWrapper) HoldTheRecord() (string, bool, bool, func(), error) {
	return h.s.holdTheRecord()
}
func (h hostWrapper) SignerForAsset(aid string) (coretypes.KeySigner, error) {
	return h.s.assetSigner(aid)
}
func (h hostWrapper) LogSigner() (coretypes.KeySigner, string, coretypes.LogSignerRecord, error) {
	return h.s.logSigner()
}
func (h hostWrapper) SignAsTheIdentity(message []byte) (string, error) {
	seed, err := h.s.identitySigningSeed()
	if err != nil {
		return "", err
	}
	return login.SignString(string(message), seed)
}
func (h hostWrapper) InBackground(fn func(ctx context.Context)) { h.s.inBackground(fn) }
func (h hostWrapper) InitAssetHandler() error                   { return h.s.initAssetHandler() }
func (h hostWrapper) IsVaultEntry(name string) bool             { return h.s.isVaultEntry(name) }
func (h hostWrapper) IssueAssetCredential(kind *schemas.AssetGrant, holder string, issuer string, claims map[string]interface{}, expiry string, by coretypes.Authority) (string, error) {
	return h.s.issueAssetCredential(kind, holder, issuer, claims, expiry, by)
}
func (h hostWrapper) IssueCapabilityGrant(agent *asset.Asset, by coretypes.Authority) (string, error) {
	return h.s.issueCapabilityGrant(agent, by)
}
func (h hostWrapper) IssuedUnderFirstVersionTooLate(rec *store.CredentialRecord) bool {
	return h.s.issuedUnderFirstVersionTooLate(rec)
}
func (h hostWrapper) BackupSealKeyOf(appAID string, epoch uint32) ([]byte, error) {
	return h.s.backupSealKeyOf(appAID, epoch)
}
func (h hostWrapper) BackupSlotOpens(appAID string, maxEpoch uint32, fileID []byte, slots [][]byte) (int, bool, error) {
	return h.s.backupSlotOpens(appAID, maxEpoch, fileID, slots)
}
func (h hostWrapper) ResealBackupSlot(appAID string, maxEpoch uint32, fileID []byte, slots [][]byte, toAppAID string, toEpoch uint32) ([]byte, error) {
	return h.s.resealBackupSlot(appAID, maxEpoch, fileID, slots, toAppAID, toEpoch)
}
func (h hostWrapper) SealBackupOpenReply(appAID string, maxEpoch uint32, fileID []byte, slots [][]byte, restoreKey, digest []byte) ([]byte, int, error) {
	return h.s.sealBackupOpenReply(appAID, maxEpoch, fileID, slots, restoreKey, digest)
}
func (h hostWrapper) IsOwnBackupSealKey(pub []byte, epochs map[string]uint32) bool {
	return h.s.isOwnBackupSealKey(pub, epochs)
}
func (h hostWrapper) KeepOpen(r *http.Request) (*KeptOpen, error) { return h.s.keepOpen(r) }
func (h hostWrapper) KeyCanSign() error                           { return h.s.keyCanSign() }
func (h hostWrapper) KeyIsElsewhere() bool                        { return h.s.keyIsElsewhere() }
func (h hostWrapper) MessagingKeysOf(aid string) (*didcomm.DID, error) {
	return h.s.messagingKeysOf(aid)
}
func (h hostWrapper) PackSignedAs(aid string, m *didcomm.JWM) (*didcomm.Envelope, error) {
	return h.s.packSignedAs(aid, m)
}
func (h hostWrapper) OpenSealedTo(aid string, sender *didcomm.DID, env *didcomm.Envelope) (*didcomm.JWM, error) {
	return h.s.openSealedTo(aid, sender, env)
}
func (h hostWrapper) NoteRecorded() { h.s.noteRecorded() }
func (h hostWrapper) OwnAgentAtArrival(aid string, did *didcomm.DID) (string, error) {
	return h.s.ownAgentAtArrival(aid, did)
}
func (h hostWrapper) AppLimits() limits.Limits                 { return h.s.AppLimits() }
func (h hostWrapper) OwnerAuthority() (*OwnerAuthority, error) { return h.s.ownerAuthority() }
func (h hostWrapper) PartyConversation(convID string, party string) string {
	return h.s.partyConversation(convID, party)
}
func (h hostWrapper) PersonStillStands(p coretypes.Signer) bool { return h.s.personStillStands(p) }
func (h hostWrapper) ProvedSender(n store.Notification) (*didcomm.JWM, string, error) {
	return h.s.provedSender(n)
}
func (h hostWrapper) RecordDeliveryOnce(cc permission.CallerContext, messageID string, host string) {
	h.s.recordDeliveryOnce(cc, messageID, host)
}
func (h hostWrapper) RequireOwner(w http.ResponseWriter, r *http.Request) bool {
	return h.s.requireOwner(w, r)
}
func (h hostWrapper) ResolveCaller(r *http.Request) permission.CallerContext {
	return h.s.resolveCaller(r)
}
func (h hostWrapper) KeyLogIsLevel() error                  { return h.s.theLogKeptHereIsLevel() }
func (h hostWrapper) RevokeController(aid string) error     { return h.s.revokeController(aid) }
func (h hostWrapper) RowIsItsGrant(g ControllerGrant) error { return h.s.rowIsItsGrant(g) }
func (h hostWrapper) StoredKelForVerifying(aid string) ([]map[string]interface{}, error) {
	return h.s.storedKelForVerifying(aid)
}
func (h hostWrapper) TheOwner() (string, bool) { return h.s.theOwner() }
func (h hostWrapper) StartOwnerControlAsk(r *http.Request, owner, conversation, kind, words, parties string) (OwnerControlAsk, error) {
	return h.s.startOwnerControlAskFor(r, owner, conversation, kind, words, parties)
}
func (h hostWrapper) RegisterOwnerConsentAct(pattern string, act OwnerConsentAct) error {
	return h.s.RegisterOwnerConsentAct(pattern, act)
}
func (hostWrapper) TheOwnerConsentedTo(r *http.Request) (string, bool) { return TheOwnerConsentedTo(r) }
func (h hostWrapper) OwnerControlAskResultFor(session, collector string) (OwnerControlAskResult, error) {
	return h.s.OwnerControlAskResultFor(session, collector)
}
func (h hostWrapper) ThePersonAsking(r *http.Request) (coretypes.Signer, *coretypes.ControllerProof, error) {
	return h.s.thePersonAsking(r)
}
func (h hostWrapper) TheAppThatAsked(r *http.Request) (AppCaller, bool) { return TheAppThatAsked(r) }
func (h hostWrapper) ThisIdentityAgentsIdentifier() string              { return h.s.thisIdentityAgentsIdentifier() }
func (h hostWrapper) VerifyOwnerSignature(r *http.Request) error        { return h.s.verifyOwnerSignature(r) }
func (h hostWrapper) VerifyRequestEnvelope(r *http.Request, method string, params []byte, caller *permission.CallerContext) error {
	return h.s.verifyRequestEnvelope(r, method, params, caller)
}
func (h hostWrapper) WhoThisIdentityAgentIs() (string, error) { return h.s.whoThisIdentityAgentIs() }
func (h hostWrapper) WithdrawControllerGrant(said string) error {
	return h.s.withdrawControllerGrant(said)
}
func (h hostWrapper) WithdrawCredential(rec *store.CredentialRecord) (bool, string, error) {
	return h.s.withdrawCredential(rec)
}
func (hostWrapper) ApplyCallerWhy(r *http.Request, cc *permission.CallerContext) {
	applyCallerWhy(r, cc)
}
func (hostWrapper) AwaitingPhrase(pending bool) string { return awaitingPhrase(pending) }
func (hostWrapper) BearerToken(r *http.Request) string { return bearerToken(r) }
func (hostWrapper) CanonicalControllerRequest(controllerAID string, target string, method string, path string, timestamp string, authenticated authprovider.Result, body []byte) string {
	return canonicalControllerRequest(controllerAID, target, method, path, timestamp, authenticated, body)
}
func (hostWrapper) CanonicalOwnerRequest(target string, method string, path string, timestamp string, body []byte) string {
	return canonicalOwnerRequest(target, method, path, timestamp, body)
}
func (hostWrapper) CanonicalRequestString(method string, path string, timestamp string, body []byte) string {
	return canonicalRequestString(method, path, timestamp, body)
}
func (hostWrapper) CapabilityGrantSchemaSAID() string      { return capabilityGrantSchemaSAID }
func (hostWrapper) CapabilityGrantSchemaSAIDs() []string   { return capabilityGrantSchemaSAIDs }
func (hostWrapper) ClampWhy(v string) string               { return clampWhy(v) }
func (hostWrapper) ControllerLearnsWhoItActsFor() string   { return controllerLearnsWhoItActsFor }
func (hostWrapper) ControllerMinimumScore() map[string]int { return everyControllerMinimumScore() }
func (hostWrapper) ControllerOwnerOnly() map[string]string { return everyControllerOwnerOnly() }
func (hostWrapper) CredentialStatusWithdrawing() string    { return credentialStatusWithdrawing }
func (hostWrapper) DenyAuthorization(w http.ResponseWriter, detail string) {
	denyAuthorization(w, detail)
}
func (hostWrapper) ErrKeyElsewhere() error                      { return errKeyElsewhere }
func (hostWrapper) ErrKeyUnavailable() error                    { return errKeyUnavailable }
func (hostWrapper) HeaderControllerFor() string                 { return headerControllerFor }
func (hostWrapper) HeaderOwnerFor() string                      { return headerOwnerFor }
func (hostWrapper) HeaderOwnerSig() string                      { return headerOwnerSig }
func (hostWrapper) HeaderOwnerTimestamp() string                { return headerOwnerTimestamp }
func (hostWrapper) HeaderSealedFrom() string                    { return headerSealedFrom }
func (hostWrapper) IsUsableStatus(status string) bool           { return isUsableStatus(status) }
func (hostWrapper) IssuedAt(c store.CredentialRecord) time.Time { return issuedAt(c) }
func (hostWrapper) JSONError(w http.ResponseWriter, message string, status int) {
	jsonError(w, message, status)
}
func (hostWrapper) JSONResponse(w http.ResponseWriter, data interface{}) { jsonResponse(w, data) }
func (hostWrapper) KeysOwn() string                                      { return keysOwn }
func (hostWrapper) MadeByController(r *http.Request) string              { return madeByController(r) }
func (hostWrapper) NonNilConstraints(c map[string]interface{}) map[string]interface{} {
	return nonNilConstraints(c)
}
func (hostWrapper) OwnerAuthorityFile() string { return ownerAuthorityFile }
func (hostWrapper) OwnerSigned() string        { return ownerSigned }
func (hostWrapper) ReadInvocationSignerRecord(dataDir string) (coretypes.LogSignerRecord, bool, error) {
	return readInvocationSignerRecord(dataDir)
}
func (hostWrapper) ReadSignedBody(r *http.Request) ([]byte, error) { return readSignedBody(r) }
func (hostWrapper) RememberSignature(sig string, now time.Time) bool {
	return rememberSignature(sig, now)
}
func (hostWrapper) RequestCorrelationID(r *http.Request) string     { return requestCorrelationID(r) }
func (hostWrapper) SameJSONValue(a interface{}, b interface{}) bool { return sameJSONValue(a, b) }
func (hostWrapper) SealedRemoteAddr() string                        { return sealedRemoteAddr }
func (hostWrapper) TheGateAdmittedTheOwner(r *http.Request) bool    { return theGateAdmittedTheOwner(r) }
func (hostWrapper) UnknownRouteRefusal() string                     { return unknownRouteRefusal }
func (hostWrapper) WriteError(w http.ResponseWriter, status int, errMsg string, details string) {
	writeError(w, status, errMsg, details)
}
func (hostWrapper) WriteJSON(w http.ResponseWriter, v interface{}) { writeJSON(w, v) }
func (hostWrapper) WriteJSONStatus(w http.ResponseWriter, status int, v interface{}) {
	writeJSONStatus(w, status, v)
}
func (hostWrapper) AnchorTick() time.Duration { return anchorTick() }
func (h hostWrapper) ResolveBearerToken(r *http.Request, token string, cc permission.CallerContext) (permission.CallerContext, bool) {
	return h.s.resolveBearerToken(r, token, cc)
}
func (hostWrapper) BearerFrom(r *http.Request) string { return bearerFrom(r) }

// ReviveAssetIdentity revives the stored asset's identity, read from the store so
// an add-on cannot revive one under a name or state the store does not hold.
func (h hostWrapper) ReviveAssetIdentity(assetID string) error {
	if h.s.assetHandler == nil {
		return errors.New("assets are unavailable")
	}
	a, ok, err := h.s.assetHandler.Store.GetAsset(assetID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no asset %s", assetID)
	}
	return h.s.reviveAssetIdentity(a)
}
