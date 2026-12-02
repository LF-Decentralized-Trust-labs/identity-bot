package secureenclave

// thisMachinesSeedForATest is the seed stored in dataDir, made as a machine
// makes its own (act 2) where there is none: what a test about something else
// uses to stand a machine that has started.
func thisMachinesSeedForATest(dataDir string) ([]byte, error) {
	if _, err := MakeThisMachinesOwnSeed(dataDir); err != nil {
		return nil, err
	}
	return LoadRootSeed(dataDir)
}
