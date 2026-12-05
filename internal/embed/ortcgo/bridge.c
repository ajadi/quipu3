/* ONNX Runtime is reached only through the function-pointer table returned by
 * OrtGetApiBase, which the Go side resolves at runtime from an explicit
 * absolute path. Nothing here links against ORT: this file compiles, and the
 * whole package builds and vets, on a machine with no ONNX Runtime at all.
 *
 * include/onnxruntime_c_api.h is vendored from the official ONNX Runtime
 * 1.20.1 release (MIT, source and not a binary). Its provenance and pinned
 * sha256 are recorded on vendoredHeaderSHA256 in ortcgo.go, where a test
 * verifies them rather than leaving a comment to rot.
 */
#include <stdlib.h>
#include <string.h>

#include "onnxruntime_c_api.h"

#include "bridge.h"

#ifdef _WIN32
#include <windows.h>
#endif

/* The header is pinned, so the API version it describes is a constant of this
 * build and not something to discover at runtime. If a header bump ever
 * changes it, this breaks the build instead of changing behaviour. */
_Static_assert(ORT_API_VERSION == 20,
               "vendored onnxruntime_c_api.h must be ORT_API_VERSION 20 (ONNX Runtime 1.20.x)");

/* Go compares element types against the Q_ELEM_* macros; they are only
 * meaningful if they match ORT's enum exactly. */
_Static_assert(Q_ELEM_FLOAT32 == ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT, "float32 element type drifted");
_Static_assert(Q_ELEM_INT32 == ONNX_TENSOR_ELEMENT_DATA_TYPE_INT32, "int32 element type drifted");
_Static_assert(Q_ELEM_INT64 == ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, "int64 element type drifted");

typedef const OrtApiBase *(ORT_API_CALL *q_get_api_base_fn)(void);

static OrtApi *q_api(void *api) { return (OrtApi *)api; }

/* Status accounting lives on this side, not in Go: creation happens here, and
 * a "created" counter incremented three lines from its "released" partner
 * inside one straight-line Go function measures nothing. Every non-NULL status
 * leaving this file goes through q_ret, and q_status_release counts the other
 * end, so the balance spans the boundary it is meant to police. */
/* C11 atomics are a build requirement rather than a preference: these counters
 * are statics shared by concurrent Runs, a plain c++ on them loses increments
 * under contention, and a lost increment turns Counters.Balanced() from the
 * mechanism the whole leak suite rests on into an assertion that cannot fail.
 * Degrading quietly is the one outcome that must not be available here. */
#if defined(__STDC_NO_ATOMICS__) || __STDC_VERSION__ < 201112L
#error "internal/embed/ortcgo requires a C11 compiler with <stdatomic.h>: the native handle counters are shared by concurrent Runs, and non-atomic increments would make the handle-balance invariant unfalsifiable"
#endif
#include <stdatomic.h>
#define Q_COUNTER _Atomic unsigned long long
#define Q_COUNTER_INC(c) ((void)atomic_fetch_add_explicit(&(c), 1, memory_order_relaxed))
#define Q_COUNTER_GET(c) atomic_load_explicit(&(c), memory_order_relaxed)

static Q_COUNTER q_status_create_count;
static Q_COUNTER q_status_release_count;

/* q_ret counts a status on its way out. It wraps every status return below, so
 * "created" cannot drift from what the caller was actually handed. */
static void *q_ret(void *st) {
  if (st != NULL) {
    Q_COUNTER_INC(q_status_create_count);
  }
  return st;
}

unsigned long long q_statuses_created(void) {
  return Q_COUNTER_GET(q_status_create_count);
}

unsigned long long q_statuses_released(void) {
  return Q_COUNTER_GET(q_status_release_count);
}

int q_bind(void *get_api_base_sym, void **out_api, const char **out_version) {
  q_get_api_base_fn get_base = (q_get_api_base_fn)get_api_base_sym;
  const OrtApiBase *base = get_base();
  if (base == NULL) {
    return 1;
  }
  *out_version = base->GetVersionString();
  const OrtApi *api = base->GetApi(ORT_API_VERSION);
  if (api == NULL) {
    /* The loaded runtime is older than the pinned header. */
    return 2;
  }
  *out_api = (void *)api;
  return 0;
}

const char *q_status_message(void *api, void *status) {
  return q_api(api)->GetErrorMessage((OrtStatus *)status);
}

void q_status_release(void *api, void *status) {
  q_api(api)->ReleaseStatus((OrtStatus *)status);
  Q_COUNTER_INC(q_status_release_count);
}

void *q_create_env(void *api, void **out_env) {
  const OrtApi *ort = q_api(api);
  OrtStatus *st = ort->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "quipu3",
                                 (OrtEnv **)out_env);
  if (st != NULL) {
    return q_ret(st);
  }
  /* Microsoft's official win-x64 builds emit ETW telemetry by default, and a
   * local-first tool must not open an unannounced outbound channel once per
   * session. Failing to disable it is reported as the env-creation status,
   * because an env that still reports is not the env that was asked for -- and
   * that env is released here rather than orphaned, so a failed load leaves no
   * global state behind and a retry does not accumulate one live, reporting
   * env per attempt. */
  st = ort->DisableTelemetryEvents(*(OrtEnv **)out_env);
  if (st != NULL) {
    ort->ReleaseEnv(*(OrtEnv **)out_env);
    *out_env = NULL;
  }
  return q_ret(st);
}

void *q_default_allocator(void *api, void **out_alloc) {
  /* The default allocator is owned by ORT and must never be released. */
  return q_ret(q_api(api)->GetAllocatorWithDefaultOptions((OrtAllocator **)out_alloc));
}

void *q_create_session(void *api, void *env, const char *model_utf8,
                       int intra_op_threads, int inter_op_threads,
                       void **out_session) {
  const OrtApi *ort = q_api(api);
  OrtSessionOptions *opts = NULL;
  OrtStatus *st = ort->CreateSessionOptions(&opts);
  if (st != NULL) {
    return q_ret(st);
  }
  st = ort->SetIntraOpNumThreads(opts, intra_op_threads);
  if (st == NULL) {
    st = ort->SetInterOpNumThreads(opts, inter_op_threads);
  }
  if (st == NULL) {
    st = ort->SetSessionGraphOptimizationLevel(opts, ORT_ENABLE_ALL);
  }
  if (st == NULL) {
#ifdef _WIN32
    /* MB_ERR_INVALID_CHARS is what makes the branch below reachable: without
     * it MultiByteToWideChar substitutes U+FFFD for invalid UTF-8 and a bad
     * path silently becomes a different, plausible path. */
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, model_utf8, -1, NULL, 0);
    if (wlen <= 0) {
      ort->ReleaseSessionOptions(opts);
      return q_ret(ort->CreateStatus(ORT_INVALID_ARGUMENT, "model path is not valid UTF-8"));
    }
    wchar_t *wpath = (wchar_t *)calloc((size_t)wlen, sizeof(wchar_t));
    if (wpath == NULL) {
      ort->ReleaseSessionOptions(opts);
      return q_ret(ort->CreateStatus(ORT_FAIL, "out of memory converting model path"));
    }
    MultiByteToWideChar(CP_UTF8, 0, model_utf8, -1, wpath, wlen);
    st = ort->CreateSession((const OrtEnv *)env, wpath, opts, (OrtSession **)out_session);
    free(wpath);
#else
    st = ort->CreateSession((const OrtEnv *)env, model_utf8, opts, (OrtSession **)out_session);
#endif
  }
  ort->ReleaseSessionOptions(opts);
  return q_ret(st);
}

void q_release_session(void *api, void *session) {
  q_api(api)->ReleaseSession((OrtSession *)session);
}

void *q_io_counts(void *api, void *session, size_t *n_in, size_t *n_out) {
  const OrtApi *ort = q_api(api);
  OrtStatus *st = ort->SessionGetInputCount((const OrtSession *)session, n_in);
  if (st != NULL) {
    return q_ret(st);
  }
  return q_ret(ort->SessionGetOutputCount((const OrtSession *)session, n_out));
}

void *q_io_name(void *api, void *session, void *allocator, size_t index,
                int is_output, char **out_name) {
  const OrtApi *ort = q_api(api);
  if (is_output) {
    return q_ret(ort->SessionGetOutputName((const OrtSession *)session, index,
                                           (OrtAllocator *)allocator, out_name));
  }
  return q_ret(ort->SessionGetInputName((const OrtSession *)session, index,
                                        (OrtAllocator *)allocator, out_name));
}

void *q_free_name(void *api, void *allocator, void *name) {
  /* Freed with the allocator that produced it -- ORT's allocator and the
   * process heap are not interchangeable. */
  return q_ret(q_api(api)->AllocatorFree((OrtAllocator *)allocator, name));
}

void *q_io_type(void *api, void *session, size_t index, int is_output,
                int *out_elem_type, size_t *out_ndim, int64_t *dims,
                size_t max_dims) {
  const OrtApi *ort = q_api(api);
  OrtTypeInfo *info = NULL;
  OrtStatus *st;
  if (is_output) {
    st = ort->SessionGetOutputTypeInfo((const OrtSession *)session, index, &info);
  } else {
    st = ort->SessionGetInputTypeInfo((const OrtSession *)session, index, &info);
  }
  if (st != NULL) {
    return q_ret(st);
  }
  const OrtTensorTypeAndShapeInfo *shape = NULL;
  st = ort->CastTypeInfoToTensorInfo(info, &shape);
  if (st == NULL && shape == NULL) {
    st = ort->CreateStatus(ORT_INVALID_GRAPH, "model input/output is not a tensor");
  }
  if (st == NULL) {
    ONNXTensorElementDataType elem = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
    st = ort->GetTensorElementType(shape, &elem);
    *out_elem_type = (int)elem;
  }
  if (st == NULL) {
    st = ort->GetDimensionsCount(shape, out_ndim);
  }
  if (st == NULL && *out_ndim > max_dims) {
    st = ort->CreateStatus(ORT_INVALID_GRAPH, "tensor rank exceeds the supported maximum");
  }
  if (st == NULL && *out_ndim > 0) {
    st = ort->GetDimensions(shape, dims, *out_ndim);
  }
  ort->ReleaseTypeInfo(info);
  return q_ret(st);
}

void *q_create_int64_tensor(void *api, const void *data, size_t nbytes,
                            const int64_t *shape, size_t ndim,
                            void **out_value) {
  const OrtApi *ort = q_api(api);
  OrtMemoryInfo *mem = NULL;
  OrtStatus *st = ort->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &mem);
  if (st != NULL) {
    return q_ret(st);
  }
  st = ort->CreateTensorWithDataAsOrtValue(mem, (void *)data, nbytes, shape, ndim,
                                           ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64,
                                           (OrtValue **)out_value);
  /* The memory info only describes the allocation; the value does not retain
   * it, so it is released here rather than tracked per tensor. */
  ort->ReleaseMemoryInfo(mem);
  return q_ret(st);
}

void q_release_value(void *api, void *value) {
  q_api(api)->ReleaseValue((OrtValue *)value);
}

void *q_create_run_options(void *api, void **out_run_options) {
  return q_ret(q_api(api)->CreateRunOptions((OrtRunOptions **)out_run_options));
}

void q_release_run_options(void *api, void *run_options) {
  q_api(api)->ReleaseRunOptions((OrtRunOptions *)run_options);
}

void *q_run_terminate(void *api, void *run_options) {
  return q_ret(q_api(api)->RunOptionsSetTerminate((OrtRunOptions *)run_options));
}

void *q_run(void *api, void *session, void *run_options,
            const char *const *input_names, const void *const *inputs,
            size_t n_in, const char *const *output_names, size_t n_out,
            void **outputs) {
  return q_ret(q_api(api)->Run((OrtSession *)session, (const OrtRunOptions *)run_options,
                               input_names, (const OrtValue *const *)inputs, n_in,
                               output_names, n_out, (OrtValue **)outputs));
}

void *q_value_float(void *api, void *value, int *out_elem_type,
                    size_t *out_ndim, int64_t *dims, size_t max_dims,
                    size_t *out_count, void **out_data) {
  const OrtApi *ort = q_api(api);
  OrtTensorTypeAndShapeInfo *shape = NULL;
  OrtStatus *st = ort->GetTensorTypeAndShape((const OrtValue *)value, &shape);
  if (st != NULL) {
    return q_ret(st);
  }
  ONNXTensorElementDataType elem = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
  st = ort->GetTensorElementType(shape, &elem);
  *out_elem_type = (int)elem;
  if (st == NULL) {
    st = ort->GetDimensionsCount(shape, out_ndim);
  }
  if (st == NULL && *out_ndim > max_dims) {
    st = ort->CreateStatus(ORT_INVALID_GRAPH, "output tensor rank exceeds the supported maximum");
  }
  if (st == NULL && *out_ndim > 0) {
    st = ort->GetDimensions(shape, dims, *out_ndim);
  }
  if (st == NULL) {
    st = ort->GetTensorShapeElementCount(shape, out_count);
  }
  if (st == NULL) {
    st = ort->GetTensorMutableData((OrtValue *)value, out_data);
  }
  ort->ReleaseTensorTypeAndShapeInfo(shape);
  return q_ret(st);
}
