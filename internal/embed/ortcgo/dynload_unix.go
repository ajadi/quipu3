//go:build unix

package ortcgo

/*
#cgo linux LDFLAGS: -ldl
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>

// q_dl_image_path reports the path of the image that actually provided a
// symbol. dli_fname points into loader-owned memory and stays valid while the
// library is loaded, so the caller must copy it before any dlclose.
static const char *q_dl_image_path(void *sym) {
	Dl_info info;
	if (dladdr(sym, &info) == 0 || info.dli_fname == NULL) {
		return NULL;
	}
	return info.dli_fname;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// libHandle is a loaded shared object. It is deliberately not exported: a
// native handle must not be reachable from outside this package.
type libHandle struct{ h unsafe.Pointer }

// loadLibrary opens exactly the file it is given. RTLD_LOCAL keeps ORT's
// symbols out of the global namespace, and because the path is absolute the
// dynamic loader never searches, so a system-wide ONNX Runtime cannot shadow
// the pinned one.
func loadLibrary(path string) (libHandle, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	h := C.dlopen(cpath, C.RTLD_NOW|C.RTLD_LOCAL)
	if h == nil {
		return libHandle{}, fmt.Errorf("dlopen failed: %s", dlError())
	}
	return libHandle{h: h}, nil
}

func (l libHandle) symbol(name string) (unsafe.Pointer, error) {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	C.dlerror() // clear any stale error; a NULL symbol is legal in principle
	sym := C.dlsym(l.h, cname)
	if sym == nil {
		return nil, fmt.Errorf("dlsym %s failed: %s", name, dlError())
	}
	return sym, nil
}

// imagePath answers which file the process actually mapped, which is the only
// trustworthy form of that answer: the requested path can be a symlink and a
// preloaded copy can win.
func (l libHandle) imagePath(sym unsafe.Pointer) string {
	p := C.q_dl_image_path(sym)
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

func (l libHandle) close() {
	if l.h != nil {
		C.dlclose(l.h)
	}
}

func dlError() string {
	e := C.dlerror()
	if e == nil {
		return "unknown error"
	}
	return C.GoString(e)
}
