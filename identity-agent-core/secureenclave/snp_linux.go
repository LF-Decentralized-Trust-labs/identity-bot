//go:build linux

package secureenclave

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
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
	f, err := os.OpenFile(snpGuestDevice, os.O_RDWR, 0)
	if err != nil {
		// Not an SNP guest, or the guest driver is missing. Either way this
		// process cannot prove anything about itself, and saying so is the
		// honest answer.
		return nil, fmt.Errorf("no SEV-SNP guest device: %w", err)
	}
	defer f.Close()

	var req snpReportReq
	copy(req.UserData[:], reportData)
	var resp snpReportResp

	arg := snpGuestRequestIoctl{
		MsgVersion: snpMessageVersion,
		ReqData:    uint64(uintptr(unsafe.Pointer(&req))),
		RespData:   uint64(uintptr(unsafe.Pointer(&resp))),
	}

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(),
		uintptr(snpGetReportIoctl), uintptr(unsafe.Pointer(&arg))); errno != 0 {
		return nil, fmt.Errorf("SNP_GET_REPORT failed: %v (firmware error 0x%x, hypervisor error 0x%x)",
			errno, arg.FWError, arg.VMMError)
	}
	if arg.FWError != 0 || arg.VMMError != 0 {
		return nil, fmt.Errorf("the report request was refused (firmware error 0x%x, hypervisor error 0x%x)",
			arg.FWError, arg.VMMError)
	}
	return reportFrom(resp.Data[:])
}
