//go:build linux

package secureenclave

import "fmt"

// askFirmwareForKeyHere sends one MSG_KEY_REQ through the guest device and
// returns the MSG_KEY_RSP payload the driver copied back (snp_guest_messages.go
// for both layouts).
//
// It takes the request by value and sends that copy as it is: nothing here
// reads or changes a field.
func askFirmwareForKeyHere(req snpKeyRequest) ([]byte, error) {
	resp := new([keyRspSize]byte)
	defer wipe(resp[:])
	fwErr, vmmErr, errno, err := sendGuestRequest(snpGetDerivedKeyIoctl, &req, resp)
	if err != nil {
		return nil, fmt.Errorf("no SEV-SNP guest device, so no key can be derived: %w", err)
	}
	if errno != nil {
		return nil, fmt.Errorf("SNP_GET_DERIVED_KEY failed: %v (firmware error 0x%x, hypervisor error 0x%x)",
			errno, fwErr, vmmErr)
	}
	if fwErr != 0 || vmmErr != 0 {
		return nil, fmt.Errorf("the key request was refused (firmware error 0x%x, hypervisor error 0x%x)",
			fwErr, vmmErr)
	}
	return append([]byte(nil), resp[:]...), nil
}
