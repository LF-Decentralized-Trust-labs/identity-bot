package watcher

// openAlertFor says whether a duplicity alert about this exact log (aid, seq,
// digest) is stored and open. A store that cannot be read is a broken test.
func (s *Service) openAlertFor(aid string, seq int, digest string) bool {
	alerts, err := s.Store.listDuplicityAlerts(aid)
	if err != nil {
		panic(err)
	}
	for _, a := range alerts {
		if a.SequenceNum == seq && a.OurDigest == digest && !a.Resolved && isDuplicity(a) {
			return true
		}
	}
	return false
}
