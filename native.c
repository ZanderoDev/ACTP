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

#include <sqlite3.h>
#define SQL(name) LOAD("libsqlite3.so.0",name)
sqlite3 *actp_open(const char *path,int write) {
    sqlite3 *db=NULL;
    int flags=(write?SQLITE_OPEN_READWRITE:SQLITE_OPEN_READONLY)|SQLITE_OPEN_NOFOLLOW;
    if (SQL(sqlite3_open_v2)(path,&db,flags,NULL)!=SQLITE_OK) {
        SQL(sqlite3_close)(db);
        return NULL;
    }
    SQL(sqlite3_busy_timeout)(db,5000);
    SQL(sqlite3_limit)(db,SQLITE_LIMIT_LENGTH,67108864);
    return db;
}
int actp_valid(void *p) {return p!=NULL;}
void actp_close(sqlite3 *db) {SQL(sqlite3_close)(db);}
sqlite3_stmt *actp_prepare(sqlite3 *db,const char *query) {
    sqlite3_stmt *s=NULL;
    if (SQL(sqlite3_prepare_v2)(db,query,-1,&s,NULL)!=SQLITE_OK) return NULL;
    return s;
}
void actp_finalize(sqlite3_stmt *s) {SQL(sqlite3_finalize)(s);}
int actp_step(sqlite3_stmt *s) {return SQL(sqlite3_step)(s);}
int actp_param(sqlite3_stmt *s,int i,moonbit_bytes_t v) {
    return SQL(sqlite3_bind_text)(s,i,(char*)v,Moonbit_array_length(v),SQLITE_TRANSIENT);
}
moonbit_bytes_t actp_column(sqlite3_stmt *s) {
    const unsigned char *v=SQL(sqlite3_column_text)(s,0);
    int n=SQL(sqlite3_column_bytes)(s,0);
    moonbit_bytes_t out=moonbit_make_bytes_raw(n);
    if(n) memcpy(out,v,n);
    return out;
}

#include <signal.h>
moonbit_bytes_t actp_hostname(void) {
    char name[256]={0};
    if(gethostname(name,sizeof(name)-1)) return moonbit_make_bytes(0,0);
    int n=strlen(name);
    moonbit_bytes_t bytes=moonbit_make_bytes_raw(n);
    memcpy(bytes,name,n);
    return bytes;
}
int actp_process_exists(int pid) {return kill(pid,0)==0 || errno!=ESRCH;}

#include <time.h>
double actp_monotonic_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1.0;
    return (double)t.tv_sec * 1000.0 + (double)t.tv_nsec / 1000000.0;
}
