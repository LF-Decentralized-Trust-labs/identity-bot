package provider

import (
	_ "embed"
	"encoding/json"
	"log"

	"identity-agent-core/iacrypto"
)

// developmentWitnesses lists three test witnesses, which a development build
// finds without being told and never chooses (CapabilityWitnessLookup). Load
// reads it only in a development build. Tests found identities that name these
// witnesses, and what they hold may be emptied at any time, so no identity that
// is to be kept may come to name one by itself.
//
// The file is the one source of their keys. A witness whose key is missing or
// not valid is not used; TestEveryTestWitnessHasItsKey fails until all three
// are filled in.
//
//go:embed development/witnesses.json
var developmentWitnesses []byte

// developmentWitnessesSource is where Load says these entries came from.
const developmentWitnessesSource = "shipped:development/witnesses.json"

// loadDevelopmentWitnesses merges the test witnesses that have a key to be found
// by. An operator with none is left out whole, so it is never listed as offering
// what it cannot do.
func (r *Registry) loadDevelopmentWitnesses() {
	var doc Document
	if err := json.Unmarshal(developmentWitnesses, &doc); err != nil {
		log.Printf("[provider] %s is not a readable registry: %v", developmentWitnessesSource, err)
		return
	}
	var kept []Provider
	for _, p := range doc.Providers {
		var usable []Endpoint
		for _, e := range p.Endpoints {
			if _, err := iacrypto.KeyFromNonTransferableAID(e.AID); err != nil {
				log.Printf("[provider] the test witness at %s is not used: its key in %s is missing or not a witness key",
					e.URL, developmentWitnessesSource)
				continue
			}
			usable = append(usable, e)
		}
		if len(usable) == 0 {
			continue
		}
		p.Endpoints = usable
		kept = append(kept, p)
	}
	doc.Providers = kept
	r.merge(developmentWitnessesSource, doc)
}
