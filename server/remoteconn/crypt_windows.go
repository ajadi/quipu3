//go:build windows

package remoteconn

import (
	"runtime"
	"syscall"
	"unsafe"
)

type dataBlob struct {
	Size uint32
	Data *byte
}

func crypt(value []byte, protect bool) ([]byte, error) {
	if len(value) == 0 {
		return nil, failure("E_CREDENTIAL")
	}
	in := dataBlob{uint32(len(value)), &value[0]}
	var out dataBlob
	name := "CryptProtectData"
	if !protect {
		name = "CryptUnprotectData"
	}
	r, _, _ := syscall.NewLazyDLL("crypt32.dll").NewProc(name).Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(value)
	if r == 0 || out.Data == nil || out.Size == 0 {
		return nil, failure("E_DPAPI")
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(out.Data))))
	if out.Size > 16384 {
		return nil, failure("E_DPAPI_BOUND")
	}
	return append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...), nil
}
