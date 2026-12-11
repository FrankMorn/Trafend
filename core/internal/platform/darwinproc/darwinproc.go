//go:build darwin && cgo

// Package darwinproc reads processes on macOS for proctree: parent and
// start time from sysctl, path and working folder from libproc, arguments
// from kern.procargs2. The core runs as root in the system extension, so
// it can read every process; elsewhere only the user's own.
package darwinproc

/*
#include <libproc.h>
#include <string.h>
#include <sys/proc_info.h>

static int trafend_cwd(int pid, char *buf, int n) {
	struct proc_vnodepathinfo vpi;
	if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof vpi) != (int)sizeof vpi) return -1;
	strlcpy(buf, vpi.pvi_cdir.vip_path, n);
	return 0;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
	"trafend.local/core/internal/platform"
)

// OS implements proctree.OS. Describe is the platform's own description
// (the system extension's, with the code signature); nil without one.
type OS struct {
	Describer func(pid int) *platform.Process
}

func kinfo(pid int) *unix.KinfoProc {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || k.Proc.P_pid != int32(pid) {
		return nil
	}
	return k
}

func (OS) Parent(pid int) int {
	if k := kinfo(pid); k != nil {
		return int(k.Eproc.Ppid)
	}
	return 0
}

// StartTime is in microseconds since 1970, as the extension's Swift side
// reports it (proc_bsdinfo).
func (OS) StartTime(pid int) int64 {
	if k := kinfo(pid); k != nil {
		return k.Proc.P_starttime.Sec*1_000_000 + int64(k.Proc.P_starttime.Usec)
	}
	return 0
}

func (OS) Path(pid int) string {
	buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	n := C.proc_pidpath(C.int(pid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

func (OS) Dir(pid int) string {
	buf := make([]byte, C.MAXPATHLEN)
	if C.trafend_cwd(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))) != 0 {
		return ""
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf)
}

// Cmdline is the arguments joined by spaces. kern.procargs2 holds argc,
// the executable path, padding, then the arguments and the environment.
func (OS) Cmdline(pid int) string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return ""
	}
	argc := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	i := bytes.IndexByte(b, 0) // the executable path
	if i < 0 {
		return ""
	}
	b = bytes.TrimLeft(b[i:], "\x00")
	args := make([]string, 0, argc)
	for len(args) < argc && len(b) > 0 {
		j := bytes.IndexByte(b, 0)
		if j < 0 {
			j = len(b)
		}
		args = append(args, string(b[:j]))
		b = b[min(j+1, len(b)):]
	}
	return strings.Join(args, " ")
}

func (o OS) Describe(pid int) *platform.Process {
	if o.Describer == nil {
		return nil
	}
	return o.Describer(pid)
}
