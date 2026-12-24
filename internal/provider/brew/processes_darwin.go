package brew

import (
	"bytes"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// runningExecutables returns the path of the file each process of any account
// runs. ps can't tell: it prints the name that the process was started with.
func runningExecutables() ([]string, error) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	var paths []string
	for _, proc := range procs {
		if proc.Proc.P_pid == 0 {
			continue // the kernel
		}
		// libproc's proc_pidpath: PROC_INFO_CALL_PIDINFO (2) with
		// PROC_PIDPATHINFO (11), which answers for every account.
		buf := make([]byte, 4096)
		_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, 2, uintptr(proc.Proc.P_pid), 11, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		switch {
		case errno == unix.EPERM || errno == unix.EACCES:
			return nil, fmt.Errorf("read the path of process %d: %w", proc.Proc.P_pid, errno)
		case errno != 0:
			continue // it ended, or its file is gone
		}
		if end := bytes.IndexByte(buf, 0); end > 0 {
			paths = append(paths, string(buf[:end]))
		}
	}
	if len(paths) == 0 {
		return nil, errors.New("no process path could be read")
	}
	return paths, nil
}
