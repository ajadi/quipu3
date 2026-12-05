package store

/*
#include <stdatomic.h>
#include <stddef.h>

// Public ABI from pinned go-sqlite3 v1.14.52 sqlite3-binding.h. These
// declarations use its linked SQLite, never a second SQLite implementation.
typedef struct {
  void *(*xMalloc)(int);
  void (*xFree)(void*);
  void *(*xRealloc)(void*,int);
  int (*xSize)(void*);
  int (*xRoundup)(int);
  int (*xInit)(void*);
  void (*xShutdown)(void*);
  void *pAppData;
} solo_sqlite_mem_methods;
extern int sqlite3_config(int, ...);
extern void *sqlite3_malloc(int);
extern void *sqlite3_realloc(void*, int);
extern void sqlite3_free(void*);

static solo_sqlite_mem_methods solo_allocator_original;
static atomic_int solo_allocator_installed;
static atomic_int solo_allocator_failed;
// Only the private subprocess test bridge can arm this; no environment or
// worker request controls fault injection.
static atomic_int solo_allocator_inject;

static void *solo_allocator_malloc(int n) {
  void *p;
  int expected = 1;
  if (n > 0 && atomic_compare_exchange_strong(&solo_allocator_inject, &expected, 0)) {
    p = NULL;
  } else {
    p = solo_allocator_original.xMalloc(n);
  }
  if (n > 0 && p == NULL) atomic_store(&solo_allocator_failed, 1);
  return p;
}
static void solo_allocator_free(void *p) { solo_allocator_original.xFree(p); }
static void *solo_allocator_realloc(void *old, int n) {
  void *p;
  int expected = 2;
  if (n > 0 && atomic_compare_exchange_strong(&solo_allocator_inject, &expected, 0)) {
    p = NULL;
  } else {
    p = solo_allocator_original.xRealloc(old, n);
  }
  if (n > 0 && p == NULL) atomic_store(&solo_allocator_failed, 1);
  return p;
}
static int solo_allocator_size(void *p) { return solo_allocator_original.xSize(p); }
static int solo_allocator_roundup(int n) {
  int expected = 3;
  int result;
  if (n > 0 && atomic_compare_exchange_strong(&solo_allocator_inject, &expected, 0)) {
    result = 0;
  } else {
    result = solo_allocator_original.xRoundup(n);
  }
  if (n > 0 && result <= 0) atomic_store(&solo_allocator_failed, 1);
  return result;
}
static int solo_allocator_init(void *data) {
  return solo_allocator_original.xInit(data);
}
static void solo_allocator_shutdown(void *data) {
  solo_allocator_original.xShutdown(data);
}
static int solo_allocator_install(void) {
  if (atomic_load(&solo_allocator_installed)) return 1;
  // GETMALLOC/MALLOC are forbidden after initialization. Never shut down a
  // live engine to make installation succeed.
  if (sqlite3_config(5, &solo_allocator_original) != 0) return 1;
  if (!solo_allocator_original.xMalloc || !solo_allocator_original.xFree ||
      !solo_allocator_original.xRealloc || !solo_allocator_original.xSize ||
      !solo_allocator_original.xRoundup || !solo_allocator_original.xInit ||
      !solo_allocator_original.xShutdown) return 1;
  solo_sqlite_mem_methods wrapped = {
    solo_allocator_malloc, solo_allocator_free, solo_allocator_realloc,
    solo_allocator_size, solo_allocator_roundup, solo_allocator_init,
    solo_allocator_shutdown, solo_allocator_original.pAppData
  };
  if (sqlite3_config(4, &wrapped) != 0) return 1;
  // File mapping failures can be recovered by the Windows VFS without
  // passing through xMalloc. Disable both the default and hard maximum
  // before initialization, so a connection cannot re-enable that path.
  if (sqlite3_config(22, (long long)0, (long long)0) != 0) return 1;
  atomic_store(&solo_allocator_installed, 1);
  return 0;
}
static int solo_allocator_check(void) {
  return !atomic_load(&solo_allocator_installed) || atomic_load(&solo_allocator_failed);
}
static int solo_allocator_test_probe(int mode) {
  // Initialize normally before injecting so the requested failure is exactly
  // malloc/realloc/roundup rather than an initialization side effect.
  void *p = sqlite3_malloc(32);
  if (!p) return 1;
  if (mode == 0) { sqlite3_free(p); return 0; }
  atomic_store(&solo_allocator_inject, mode);
  void *denied;
  if (mode == 2) {
    denied = sqlite3_realloc(p, 128);
  } else {
    denied = sqlite3_malloc(64);
  }
  if (denied && mode != 3) {
    sqlite3_free(denied);
    if (mode != 2) sqlite3_free(p);
    return 1;
  }
  // This pinned SQLite may still call xMalloc(0) after xRoundup(positive)
  // returns zero. The underlying allocator may return a small valid block;
  // preserve that behavior while retaining the failed positive request.
  if (denied) sqlite3_free(denied);
  // A failed realloc must leave the original allocation valid.
  if (solo_allocator_original.xSize(p) < 32) return 1;
  sqlite3_free(p);
  p = sqlite3_malloc(64);
  if (!p) return 1;
  sqlite3_free(p);
  return atomic_load(&solo_allocator_inject) != 0;
}
*/
import "C"

import "errors"

// InstallSoloIntegrityAllocator is a trusted worker bootstrap operation. Call
// it once, on a single thread before any SQLite API that can initialize SQLite.
// It must never be used to retrofit an existing serving process.
func InstallSoloIntegrityAllocator() error {
	if C.solo_allocator_install() != 0 {
		return errors.New("integrity SQLite allocator installation unavailable")
	}
	return nil
}

// CheckSoloIntegrityAllocator rejects all results after any positive native
// allocation was denied, including failures SQLite subsequently recovered.
// The latch cannot be reset; check again after closing every SQLite resource.
func CheckSoloIntegrityAllocator() error {
	if C.solo_allocator_check() != 0 {
		return errors.New("integrity SQLite allocation proof unavailable")
	}
	return nil
}

// Used exclusively by the fresh-process fault tests; never by worker input.
func soloIntegrityAllocatorTestProbe(mode int) bool {
	return C.solo_allocator_test_probe(C.int(mode)) == 0
}
