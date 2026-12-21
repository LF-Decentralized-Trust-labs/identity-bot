//go:build !linux

package storage

import "errors"

var errNotHere = errors.New("a reserve file is kept only on a black box's own data volume (Linux)")

func space(string) (Space, error)              { return Space{}, errNotHere }
func allocated(string) (int64, error)          { return 0, errNotHere }
func resizeReserve(string, int64, int64) error { return errNotHere }
