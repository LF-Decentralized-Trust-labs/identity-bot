package agentmessage

// standingOrderRefusals is every way an entry under a standing order differs
// from the form it is accepted in, each by one change. The published vectors
// and the tests are made from it.
func standingOrderRefusals() map[string]func(*Record) {
	all := standingOrderRefusalsOfEither()
	all["second in its conversation"] = func(r *Record) { r.Seq = 2 }
	all["following another entry"] = func(r *Record) { r.PrevHash = HashBody([]byte("before")) }
	all["with no task"] = func(r *Record) { r.BodyHash = HashBody(nil) }
	all["with words where their digest belongs"] = func(r *Record) { r.BodyHash = "words" }
	return all
}

// standingOrderCloseRefusals is the same for the Identity Agent's close.
func standingOrderCloseRefusals() map[string]func(*Record) {
	all := standingOrderRefusalsOfEither()
	all["first in its conversation"] = func(r *Record) { r.Seq = 1 }
	all["following nothing"] = func(r *Record) { r.PrevHash = "" }
	all["with words"] = func(r *Record) { r.BodyHash = HashBody([]byte("Done.")) }
	all["of the kind reopen"] = func(r *Record) { r.Kind = KindReopen }
	all["of the kind limit"] = func(r *Record) { r.Kind = KindLimit }
	return all
}

// standingOrderRefusalsOfEither is the changes that refuse both forms.
func standingOrderRefusalsOfEither() map[string]func(*Record) {
	order := func(change func(*StandingOrder)) func(*Record) {
		return func(r *Record) {
			o := *r.StandingOrder
			change(&o)
			r.StandingOrder = &o
		}
	}
	return map[string]func(*Record){
		"with no standing order":                    func(r *Record) { r.StandingOrder = nil },
		"from an AI agent":                          func(r *Record) { r.From = "EAGENT_A" },
		"opened by another":                         func(r *Record) { r.OpenedBy = "EAGENT_A" },
		"to nobody":                                 func(r *Record) { r.To = "" },
		"to the Identity Agent itself":              func(r *Record) { r.To = r.From },
		"to a person":                               func(r *Record) { r.To = Person("EPERSON") },
		"to a peer":                                 func(r *Record) { r.To = Peer("EBETA", "EREVIEWER") },
		"to a peer with no AI agent named":          func(r *Record) { r.To = PeerPrefix + "EBETA" },
		"to a peer of too many parts":               func(r *Record) { r.To = PeerPrefix + "EBETA/EREVIEWER/EMORE" },
		"to a person not named":                     func(r *Record) { r.To = PersonPrefix },
		"of the kind reply":                         func(r *Record) { r.Kind = KindReply },
		"at the depth of an AI agent's ask":         func(r *Record) { r.Depth = 1 },
		"answering a message":                       func(r *Record) { r.InReplyTo = "m0" },
		"in no conversation":                        func(r *Record) { r.Conversation = "" },
		"with no digest of the words":               func(r *Record) { r.BodyHash = "" },
		"with a computer's statement":               func(r *Record) { r.Statement = &Statement{} },
		"with a computer's signature":               func(r *Record) { r.HostSignature = "sig" },
		"with a computer's key":                     func(r *Record) { r.HostVerkey = "key" },
		"with a controller's request":               func(r *Record) { r.ControllerProof = &ControllerProof{} },
		"with a person's statement":                 func(r *Record) { r.PersonProof = &PersonProof{} },
		"with a peer's proof":                       func(r *Record) { r.PeerProof = &PeerProof{} },
		"under a grant":                             func(r *Record) { r.GrantSAID = "EGRANT" },
		"with a computer's grade":                   func(r *Record) { r.BodyGrade = "software" },
		"with a computer's credential":              func(r *Record) { r.BodyCredential = "EBODYCRED" },
		"with a person":                             func(r *Record) { r.Person = &PersonRef{} },
		"with a refusal":                            func(r *Record) { r.Refusal = "no" },
		"with a ciphertext digest":                  func(r *Record) { r.CiphertextHash = HashBody(nil) },
		"with an outcome":                           func(r *Record) { r.Outcome = &Outcome{} },
		"with a notice":                             func(r *Record) { r.Notice = &Notice{} },
		"with no order identifier":                  order(func(o *StandingOrder) { o.OrderID = "" }),
		"with a line break in its order identifier": order(func(o *StandingOrder) { o.OrderID = "o\n1" }),
		"with an order identifier too long":         order(func(o *StandingOrder) { o.OrderID = string(make([]byte, MaxOrderID+1)) }),
		"with no order version":                     order(func(o *StandingOrder) { o.OrderVersion = 0 }),
		"with no order digest":                      order(func(o *StandingOrder) { o.OrderDigest = "" }),
		"with an order digest that is none":         order(func(o *StandingOrder) { o.OrderDigest = "Enot-a-digest" }),
		"with no due time":                          order(func(o *StandingOrder) { o.Due = "" }),
		"with a due time not in UTC":                order(func(o *StandingOrder) { o.Due = "2026-10-20T11:00:00+02:00" }),
		"with a due time in fractions":              order(func(o *StandingOrder) { o.Due = "2026-10-20T09:00:00.5Z" }),
		"with a due time in the year 0000":          order(func(o *StandingOrder) { o.Due = "0000-01-01T00:00:00Z" }),
		"with no approval":                          order(func(o *StandingOrder) { o.ApprovedBy = "" }),
		"with an approval that is no digest":        order(func(o *StandingOrder) { o.ApprovedBy = "approved" }),
	}
}
