//go:build !windows && !(darwin && !ios) && !(linux && !android)

package computerform

func look() string { return "" }
