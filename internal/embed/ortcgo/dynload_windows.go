//go:build windows

package ortcgo

/*
#include <stdlib.h>
#include <windows.h>

// The path arrives as UTF-8 and is widened here, so a model or library under a
// non-ASCII directory loads on a machine whose ANSI code page cannot spell it.
static void *q_win_load(const char *utf8_path, unsigned long *out_err) {
	// MB_ERR_INVALID_CHARS is what makes the failure below reachable: without
	// it invalid UTF-8 is silently replaced with U+FFFD and the loader is asked
	// for a different path than the caller named.
	int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8_path, -1, NULL, 0);
	if (wlen <= 0) {
		*out_err = (unsigned long)GetLastError();
		return NULL;
	}
	wchar_t *wpath = (wchar_t *)calloc((size_t)wlen, sizeof(wchar_t));
	if (wpath == NULL) {
		*out_err = (unsigned long)ERROR_OUTOFMEMORY;
		return NULL;
	}
	MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, wpath, wlen);
	// LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR makes the library's own directory the
	// base for its dependencies, so the pinned ORT pulls in the DLLs shipped
	// beside it; SYSTEM32 covers the OS imports. Together they REPLACE the
	// standard search order rather than reorder it, so the current directory
	// and %PATH% are not consulted at all and a DLL planted in either cannot
	// be picked up as a dependency. LOAD_WITH_ALTERED_SEARCH_PATH would only
	// move the caller's directory to the front, and it cannot be combined with
	// the LOAD_LIBRARY_SEARCH_* flags.
	HMODULE h = LoadLibraryExW(wpath, NULL,
		LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
	*out_err = (h == NULL) ? (unsigned long)GetLastError() : 0;
	free(wpath);
	return (void *)h;
}

static void *q_win_symbol(void *h, const char *name, unsigned long *out_err) {
	FARPROC p = GetProcAddress((HMODULE)h, name);
	*out_err = (p == NULL) ? (unsigned long)GetLastError() : 0;
	return (void *)p;
}

// Returns a malloc'd UTF-8 path of the mapped image, or NULL. The buffer
// starts at MAX_PATH and grows on the heap only if the loader needs it: a
// truncating GetModuleFileNameW returns exactly the buffer size, which is the
// only signal that the path is longer.
static char *q_win_module_path(void *h) {
	DWORD size = MAX_PATH;
	wchar_t *wbuf = NULL;
	char *out = NULL;
	for (;;) {
		wchar_t *grown = (wchar_t *)realloc(wbuf, (size_t)size * sizeof(wchar_t));
		if (grown == NULL) {
			free(wbuf);
			return NULL;
		}
		wbuf = grown;
		DWORD n = GetModuleFileNameW((HMODULE)h, wbuf, size);
		if (n == 0) {
			free(wbuf);
			return NULL;
		}
		if (n < size) {
			break;
		}
		if (size >= 32768) {
			// Past the longest path Windows can express; report no answer
			// rather than a truncated one, which would read as a mismatch.
			free(wbuf);
			return NULL;
		}
		size *= 2;
	}
	int len = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, NULL, 0, NULL, NULL);
	if (len > 0) {
		out = (char *)calloc((size_t)len, 1);
		if (out != NULL) {
			WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, out, len, NULL, NULL);
		}
	}
	free(wbuf);
	return out;
}

static void q_win_free(void *h) { FreeLibrary((HMODULE)h); }
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// libHandle is a loaded module. It is deliberately not exported: a native
// handle must not be reachable from outside this package.
type libHandle struct{ h unsafe.Pointer }

// loadLibrary loads exactly the file it is given. The path is absolute, so the
// loader's search order never runs and a system-wide ONNX Runtime (this
// machine has a 1.17.1 one) cannot shadow the pinned library.
func loadLibrary(path string) (libHandle, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	var code C.ulong
	h := C.q_win_load(cpath, &code)
	if h == nil {
		return libHandle{}, fmt.Errorf("LoadLibraryExW failed (windows error %d)", uint32(code))
	}
	return libHandle{h: h}, nil
}

func (l libHandle) symbol(name string) (unsafe.Pointer, error) {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var code C.ulong
	sym := C.q_win_symbol(l.h, cname, &code)
	if sym == nil {
		return nil, fmt.Errorf("GetProcAddress %s failed (windows error %d)", name, uint32(code))
	}
	return sym, nil
}

// imagePath answers which file the process actually mapped; the symbol is
// unused on Windows because the module handle already identifies the image.
func (l libHandle) imagePath(unsafe.Pointer) string {
	p := C.q_win_module_path(l.h)
	if p == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p)
}

func (l libHandle) close() {
	if l.h != nil {
		C.q_win_free(l.h)
	}
}
