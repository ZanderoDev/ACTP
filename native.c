#define _GNU_SOURCE
#include <moonbit.h>
#include <unicode/unorm2.h>
#include <unicode/uchar.h>

#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#define STRINGIFY_(name) #name
#define STRINGIFY(name) STRINGIFY_(name)
// Resolve the system ABI for both consumers and native white-box test binaries.
static void *symbol(const char *lib, const char *name) {
    void *handle = dlopen(lib, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    void *sym = handle ? dlsym(handle, name) : NULL;
    if (!sym) { fprintf(stderr, "%s\n", dlerror()); abort(); }
    dlclose(handle);
    return sym;
}
#define LOAD(lib, name) ((__typeof__(&name))symbol(lib, STRINGIFY(name)))
#define ICU(name) LOAD("libicuuc.so." STRINGIFY(U_ICU_VERSION_MAJOR_NUM),name)
#define YAML(name) LOAD("libyaml-0.so.2",name)

moonbit_string_t actp_nfkc(moonbit_string_t src) {
    UErrorCode err = U_ZERO_ERROR;
    const UNormalizer2 *norm = ICU(unorm2_getNFKCInstance)(&err);
    int n = Moonbit_array_length(src);
    int len = ICU(unorm2_normalize)(norm, src, n, NULL, 0, &err);
    if (err != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(err)) abort();
    err = U_ZERO_ERROR;
    moonbit_string_t out = moonbit_make_string_raw(len);
    ICU(unorm2_normalize)(norm, src, n, out, len, &err);
    if (U_FAILURE(err)) abort();
    return out;
}
int actp_category(int c) { static __typeof__(&u_charType) fn; if (!fn) fn = ICU(u_charType); return fn(c); }

#include <yaml.h>
#include <stdlib.h>
#include <string.h>
typedef struct { yaml_parser_t parser; yaml_event_t event; } reader;
reader *actp_yaml_open(moonbit_bytes_t buf) {
    reader *r = calloc(1, sizeof(reader));
    if (!r || !YAML(yaml_parser_initialize)(&r->parser)) { free(r); return NULL; }
    moonbit_incref(buf);
    YAML(yaml_parser_set_input_string)(&r->parser, buf, Moonbit_array_length(buf));
    return r;
}
int actp_yaml_next(reader *r) {
    if (!r) return 0;
    YAML(yaml_event_delete)(&r->event);
    if (!YAML(yaml_parser_parse)(&r->parser,&r->event)) return 0;
    return r->event.type;
}
moonbit_bytes_t actp_yaml_scalar(reader *r) {
    int n = r->event.data.scalar.length;
    moonbit_bytes_t out = moonbit_make_bytes(n,0);
    memcpy(out,r->event.data.scalar.value,n);
    return out;
}
int actp_yaml_plain(reader *r) { return r->event.data.scalar.style == YAML_PLAIN_SCALAR_STYLE; }
void actp_yaml_free(reader *r) {
    if (!r) return;
    moonbit_decref((void*)r->parser.input.string.start);
    YAML(yaml_event_delete)(&r->event);
    YAML(yaml_parser_delete)(&r->parser);
    free(r);
}

#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <errno.h>
int actp_sock(void) { int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0); return fd; }
int actp_bind(int fd,const char *path) {
    struct sockaddr_un addr = {.sun_family=AF_UNIX};
    if (strlen(path)>=sizeof(addr.sun_path)) return -1;
    strcpy(addr.sun_path,path);
    return bind(fd,(struct sockaddr*)&addr,sizeof(addr));
}
int actp_accept(int fd) {
    int c = accept4(fd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
    return c>=0 ? c : (errno==EAGAIN || errno==EINTR ? -1 : -2);
}
int actp_as_fd(int fd) { return fd; }
int actp_mode(const char *path) {
    struct stat st;
    if (lstat(path,&st)) return errno==ENOENT ? -1 : -2;
    return st.st_uid==geteuid() ? st.st_mode : -3;
}
uint64_t actp_inode(const char *path) {
    struct stat st;
    return lstat(path,&st) ? 0 : st.st_ino;
}
