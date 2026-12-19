/* Talos v1 • MIT. Synchronous UTF-8 API. See native/README.md. */
#ifndef TALOS_NATIVE_H
#define TALOS_NATIVE_H
#include <string.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct TalosReply TalosReply;
typedef struct {
    const char *server, *token, *anchor, *version, *state_dir;
} TalosClient;

/* Inputs are borrowed for the call. The caller owns exactly one reply.
 * Use NULL for optional arguments and the default private state directory.
 * The returned fields are borrowed and valid until talos_free_v1. */
TalosReply *talos_call_v1(const char *operation, const char *server,
    const char *token, const char *anchor, const char *version, const char *state_dir,
    const char *argument, const char *target);
const char *talos_read_v1(const TalosReply *result, const char *field);
void talos_free_v1(TalosReply *result);

static inline TalosReply *talos_call(TalosClient c, const char *op, const char *arg, const char *target) {
    return talos_call_v1(op, c.server, c.token, c.anchor, c.version, c.state_dir, arg, target);
}
static inline int talos_ok(const TalosReply *r) {
    return r && !*talos_read_v1(r,"error");
}
static inline int talos_flag(const TalosReply *r, const char *key) {
    return talos_ok(r) && key && strcmp(talos_read_v1(r,key),"true")==0;
}
static inline TalosReply *talos_status(TalosClient c) { return talos_call(c,"status",NULL,NULL); }
static inline TalosReply *talos_activate(TalosClient c,const char *key) { return talos_call(c,"activate",key,NULL); }
static inline TalosReply *talos_validate(TalosClient c) { return talos_call(c,"validate",NULL,NULL); }
static inline TalosReply *talos_heartbeat(TalosClient c) { return talos_call(c,"heartbeat",NULL,NULL); }
static inline TalosReply *talos_deactivate(TalosClient c) { return talos_call(c,"deactivate",NULL,NULL); }
static inline TalosReply *talos_check(TalosClient c,int public_app) {
    return talos_call(c,public_app?"public_check":"check",NULL,NULL);
}
static inline TalosReply *talos_download(TalosClient c,int public_app,const char *path,const char *target) {
    return talos_call(c,public_app?"public_download":"download",path,target);
}
#ifdef __cplusplus
}
#endif
#endif
