//go:build linux

package secureenclave

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// askFirmwareForKeyHere sends one MSG_KEY_REQ through the guest device and
// returns the MSG_KEY_RSP payload the driver copied back (snp_guest_messages.go
// for both layouts).
func askFirmwareForKeyHere(req *snpKeyRequest) ([]byte, error) {
	f, err := os.OpenFile(snpGuestDevice, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("no SEV-SNP guest device, so no key can be derived: %w", err)
	}
	defer f.Close()

	var resp [keyRspSize]byte
	arg := snpGuestRequestIoctl{
		MsgVersion: snpMessageVersion,
		ReqData:    uint64(uintptr(unsafe.Pointer(req))),
		RespData:   uint64(uintptr(unsafe.Pointer(&resp))),
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(),
		uintptr(snpGetDerivedKeyIoctl), uintptr(unsafe.Pointer(&arg))); errno != 0 {
		wipe(resp[:])
		return nil, fmt.Errorf("SNP_GET_DERIVED_KEY failed: %v (firmware error 0x%x, hypervisor error 0x%x)",
			errno, arg.FWError, arg.VMMError)
	}
	if arg.FWError != 0 || arg.VMMError != 0 {
		wipe(resp[:])
		return nil, fmt.Errorf("the key request was refused (firmware error 0x%x, hypervisor error 0x%x)",
			arg.FWError, arg.VMMError)
	}
	out := append([]byte(nil), resp[:]...)
	wipe(resp[:])
	return out, nil
}
