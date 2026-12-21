package witness

// Store persists witness pool state, KEL replicas, and finalization.
type Store interface {
	GetConfig(key string) (string, error)
	SetConfig(key, value string) error

	GetContactMeta(aid string) (*ContactMeta, error)
	SaveContactMeta(m ContactMeta) error
	ListContactMeta() ([]ContactMeta, error)
	// DeleteContactMeta removes the record, as if none had been made.
	DeleteContactMeta(aid string) error

	// StoreKelEvent stores an event at a place the log does not hold yet,
	// and fails if it already holds one there.
	StoreKelEvent(ev KelEvent) error
	GetKelEvents(signerAID string) ([]KelEvent, error)
	LastKelSeq(signerAID string) (int, error)

	// StoreTELEvent keeps one event of an issuer's registry log. Storing an
	// event already held is not an error and changes nothing.
	StoreTELEvent(ev TELEvent) error
	// GetTELEvents is every registry event held for an issuer, in the order of
	// the key-log events that anchor them.
	GetTELEvents(issuerAID string) ([]TELEvent, error)
	CountKelEvents(signerAID string) (int, error)
	// SetKelSignatures replaces the signatures held for the event at seq.
	SetKelSignatures(signerAID string, seq int, signatures []string) error
	// SupersedeKelEvents moves every event at or after by's place to the
	// superseded record and stores by in their stead, in one transaction,
	// only while the log still ends at tip: the events it judged by.
	SupersedeKelEvents(signerAID string, by KelEvent, tip int) error
	GetSupersededKelEvents(signerAID string) ([]KelEvent, error)
	// SaveKelConflict keeps a conflicting event, once.
	SaveKelConflict(c KelConflict) error
	GetKelConflicts(signerAID string) ([]KelConflict, error)
	// StandingKelConflicts is at most limit of the conflicting events kept
	// whose held event is still in the log: not those a recovery rotation has
	// settled by replacing the event held at their place. The lowest place
	// comes first, and the smallest event at a place.
	StandingKelConflicts(signerAID string, limit int) ([]KelConflict, error)

	SaveIssuedReceipt(r IssuedReceipt) error
	// GetIssuedReceipt is the receipt this agent issued for an event, or nil.
	GetIssuedReceipt(signerAID, eventSAID string) (*IssuedReceipt, error)
	GetFinalization(eventSAID string) (*FinalizationState, error)
	SaveFinalization(f FinalizationState) error
	// ListUnfinalized is every finalization not in the finalized state:
	// pending, partial or timed out.
	ListUnfinalized() ([]FinalizationState, error)

	CountWitnessingFor() (int, error)
	RecordSelfHealAttempt(contactAID string, at string) error
	LastSelfHealAttempt(contactAID string) (string, error)
	CountSelfHealAttemptsSince(since string) (int, error)
}
