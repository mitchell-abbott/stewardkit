//go:build windows

package skills

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// ReadSkillTextBounded safely opens a canonical regular SKILL.md on Windows
// without following reparse points or blocking on named pipes/devices, reads at
// most MaxSkillReadBytes (+1 to detect truncation), and validates strict UTF-8
// with RFC 3629-safe truncation. Returns (text, warning).
func ReadSkillTextBounded(skillMD string) (string, string) {
	linfo, err := os.Lstat(skillMD)
	if err != nil {
		return "", fmt.Sprintf("%s: unable to inspect file (%v)", skillMD, err)
	}
	if !linfo.Mode().IsRegular() {
		return "", fmt.Sprintf("%s: skipping non-regular file", skillMD)
	}

	pathPtr, err := syscall.UTF16PtrFromString(skillMD)
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}

	shareMode := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	attrs := uint32(syscall.FILE_ATTRIBUTE_NORMAL | syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	h, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ,
		shareMode,
		nil,
		syscall.OPEN_EXISTING,
		attrs,
		0,
	)
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}

	var byHandle syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &byHandle); err != nil {
		_ = syscall.CloseHandle(h)
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}
	if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return "", fmt.Sprintf("%s: skipping non-regular file", skillMD)
	}

	fileType, err := syscall.GetFileType(h)
	if err != nil {
		_ = syscall.CloseHandle(h)
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}
	if fileType != syscall.FILE_TYPE_DISK {
		_ = syscall.CloseHandle(h)
		return "", fmt.Sprintf("%s: skipping non-regular file", skillMD)
	}

	f := os.NewFile(uintptr(h), skillMD)
	defer f.Close()

	fst, err := f.Stat()
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}
	if !fst.Mode().IsRegular() {
		return "", fmt.Sprintf("%s: skipping non-regular file", skillMD)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxSkillReadBytes+1))
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}

	return decodeBoundedSkillUTF8(skillMD, raw)
}
