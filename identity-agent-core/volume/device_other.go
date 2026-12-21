//go:build !linux

package volume

import "errors"

var errNotLinux = errors.New("a sealed volume is opened only on Linux")

func isMemoryBacked(string) error         { return errNotLinux }
func deviceNumber(string) (string, error) { return "", errNotLinux }
func deviceSize(string) (int64, error)    { return 0, errNotLinux }
func mountedFrom(string, string) error    { return errNotLinux }

// lockDevice locks nothing where there is no sealed volume to change.
func lockDevice(string) (func(), error) { return func() {}, nil }
