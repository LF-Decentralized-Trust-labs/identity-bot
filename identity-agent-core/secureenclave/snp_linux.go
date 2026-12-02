//go:build linux

package secureenclave

import (
	"fmt"
	"os"
)

// The guest side of SEV-SNP attestation. The request, the response and the
// envelope they travel in are defined in snp_guest_messages.go, each field
// citing the specification's table.

func snpAvailable() bool {
	_, err := os.Stat(snpGuestDevice)
	return err == nil
}

func getSNPReport(reportData []byte) ([]byte, error) {
	if len(reportData) != ReportDataSize {
		return nil, fmt.Errorf("report data must be %d bytes", ReportDataSize)
	}
	req := new(snpReportReq)
	copy(req.UserData[:], reportData)
	resp := new(snpReportResp)

	fwErr, vmmErr, errno, err := sendGuestRequest(snpGetReportIoctl, req, resp)
	if err != nil {
		// Not an SNP guest, or the guest driver is missing. Either way this
		// process cannot prove anything about itself, and saying so is the
		// honest answer.
		return nil, fmt.Errorf("no SEV-SNP guest device: %w", err)
	}
	if errno != nil {
		return nil, fmt.Errorf("SNP_GET_REPORT failed: %v (firmware error 0x%x, hypervisor error 0x%x)",
			errno, fwErr, vmmErr)
	}
	if fwErr != 0 || vmmErr != 0 {
		return nil, fmt.Errorf("the report request was refused (firmware error 0x%x, hypervisor error 0x%x)",
			fwErr, vmmErr)
	}
	return reportFrom(resp.Data[:])
}
