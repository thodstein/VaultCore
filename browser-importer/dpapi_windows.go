//go:build windows

package main

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiUnprotect расшифровывает blob, зашифрованный Windows DPAPI (CryptProtectData).
func dpapiUnprotect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("dpapi: пустые данные")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	// flags = CRYPTPROTECT_UI_FORBIDDEN (0x1)
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0x1, &out); err != nil {
		return nil, err
	}
	defer func() {
		_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(out.Data)))
	}()
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	return res, nil
}

var (
	modkernel32   = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree = modkernel32.NewProc("LocalFree")
)
