//go:build linux

package secureenclave

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sendGuestRequest sends one request through the guest device: the kernel
// reads *req and writes the firmware's answer into *rsp.
//
// The kernel is handed addresses, and nothing may move or free what they point
// to until it has answered. So the descriptor is taken before any address is,
// the envelope, the request and the response are each pinned (runtime.Pinner,
// which also moves them off the goroutine's stack, whose memory can move), the
// envelope holds its two addresses as pointers the collector traces, and all
// of them are kept alive past the call. The envelope's own address is
// converted to an integer only inside the call's argument list, the form the
// unsafe package's rules keep valid for the duration of a system call.
//
// fwError and vmmError are the halves of exitinfo2; errno is the ioctl's.
func sendGuestRequest[Req, Rsp any](ioctl uintptr, req *Req, rsp *Rsp) (fwError, vmmError uint32, errno error, err error) {
	f, err := os.OpenFile(snpGuestDevice, os.O_RDWR, 0)
	if err != nil {
		return 0, 0, nil, err
	}
	defer f.Close()
	fd := f.Fd()

	env := new(snpGuestRequestIoctl)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(env)
	pin.Pin(req)
	pin.Pin(rsp)
	env.MsgVersion = snpMessageVersion
	env.ReqData = unsafe.Pointer(req)
	env.RespData = unsafe.Pointer(rsp)

	_, _, e := unix.Syscall(unix.SYS_IOCTL, fd, ioctl, uintptr(unsafe.Pointer(env)))
	runtime.KeepAlive(env)
	runtime.KeepAlive(req)
	runtime.KeepAlive(rsp)
	runtime.KeepAlive(f)
	if e != 0 {
		errno = e
	}
	return env.FWError, env.VMMError, errno, nil
}
