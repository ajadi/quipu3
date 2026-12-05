/* Bridge between Go and ONNX Runtime's C API.
 *
 * Every handle crosses this boundary as an opaque void*: the Go side never
 * sees an ORT struct type, so the vendored onnxruntime_c_api.h is included by
 * bridge.c alone. That keeps the cgo surface in Go to plain pointers and
 * integers and makes "no native type escapes the package" checkable by
 * reading one file.
 *
 * Calls that can fail return the OrtStatus* as a void*: NULL means success.
 * The caller (Go) owns every returned status and must release it through
 * q_status_release on every path. Both ends of that contract are counted here
 * rather than in Go: every non-NULL status leaving this file increments the
 * created counter, and q_status_release increments the released one, so the
 * balance is measured across the boundary instead of within one Go function
 * that could not fail it.
 */
#ifndef QUIPU3_ORTCGO_BRIDGE_H
#define QUIPU3_ORTCGO_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

/* ONNX tensor element types this package understands. bridge.c static-asserts
 * each against the enum in the vendored header, so Go can compare against
 * these without importing ORT's enum. */
#define Q_ELEM_FLOAT32 1
#define Q_ELEM_INT32 6
#define Q_ELEM_INT64 7

/* q_bind resolves the API table from an already-loaded library's
 * OrtGetApiBase symbol. Returns 0 on success, 1 if OrtGetApiBase returned
 * NULL, 2 if GetApi(ORT_API_VERSION) returned NULL -- the latter is precisely
 * the shadowed-by-an-older-runtime failure. *out_version points to ORT's own
 * static version string and must not be freed. */
int q_bind(void *get_api_base_sym, void **out_api, const char **out_version);

const char *q_status_message(void *api, void *status);
void q_status_release(void *api, void *status);

/* Status accounting. Read them when no Run or Open is in flight, matching the
 * contract on Go's Counters. */
unsigned long long q_statuses_created(void);
unsigned long long q_statuses_released(void);

/* q_create_env also disables ONNX Runtime's telemetry, which the official
 * Windows builds have on by default: a local-first tool must not open an
 * unannounced outbound channel per session. A failure to disable it is
 * reported as an env-creation failure. */
void *q_create_env(void *api, void **out_env);
void *q_default_allocator(void *api, void **out_alloc);

/* q_create_session creates and releases the session options itself: ORT copies
 * the configuration into the session, so keeping the options handle alive
 * would only widen the set of things Close has to get right. model_utf8 is
 * converted to UTF-16 on Windows. */
void *q_create_session(void *api, void *env, const char *model_utf8,
                       int intra_op_threads, int inter_op_threads,
                       void **out_session);
void q_release_session(void *api, void *session);

void *q_io_counts(void *api, void *session, size_t *n_in, size_t *n_out);
/* The name is allocated by ORT's allocator and must be released with
 * q_free_name using that same allocator. */
void *q_io_name(void *api, void *session, void *allocator, size_t index,
                int is_output, char **out_name);
void *q_free_name(void *api, void *allocator, void *name);
/* q_io_type reports element type and shape; dims must have room for max_dims
 * entries and dynamic dimensions come back negative. The OrtTypeInfo is
 * released inside. */
void *q_io_type(void *api, void *session, size_t index, int is_output,
                int *out_elem_type, size_t *out_ndim, int64_t *dims,
                size_t max_dims);

/* The data pointer is retained by the OrtValue: it must be C memory that
 * outlives the value, never a Go pointer. */
void *q_create_int64_tensor(void *api, const void *data, size_t nbytes,
                            const int64_t *shape, size_t ndim,
                            void **out_value);
void q_release_value(void *api, void *value);

void *q_create_run_options(void *api, void **out_run_options);
void q_release_run_options(void *api, void *run_options);
void *q_run_terminate(void *api, void *run_options);

void *q_run(void *api, void *session, void *run_options,
            const char *const *input_names, const void *const *inputs,
            size_t n_in, const char *const *output_names, size_t n_out,
            void **outputs);

/* q_value_float exposes ORT's own output buffer; Go copies out of it and
 * releases the value in the same function, so the pointer never outlives the
 * call. */
void *q_value_float(void *api, void *value, int *out_elem_type,
                    size_t *out_ndim, int64_t *dims, size_t max_dims,
                    size_t *out_count, void **out_data);

#endif /* QUIPU3_ORTCGO_BRIDGE_H */
