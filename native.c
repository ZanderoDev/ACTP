#include <moonbit.h>
#include <unicode/unorm2.h>
#include <unicode/uchar.h>

moonbit_string_t actp_nfkc(moonbit_string_t src) {
    UErrorCode err = U_ZERO_ERROR;
    const UNormalizer2 *norm = unorm2_getNFKCInstance(&err);
    int n = Moonbit_array_length(src);
    int len = unorm2_normalize(norm, src, n, NULL, 0, &err);
    if (err != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(err)) abort();
    err = U_ZERO_ERROR;
    moonbit_string_t out = moonbit_make_string_raw(len);
    unorm2_normalize(norm, src, n, out, len, &err);
    if (U_FAILURE(err)) abort();
    return out;
}
int actp_category(int c) { return u_charType(c); }

#include <yaml.h>
#include <stdlib.h>
#include <string.h>
typedef struct { yaml_parser_t parser; yaml_event_t event; } reader;
reader *actp_yaml_open(moonbit_bytes_t buf) {
    reader *r = calloc(1, sizeof(reader));
    if (!r || !yaml_parser_initialize(&r->parser)) { free(r); return NULL; }
    moonbit_incref(buf);
    yaml_parser_set_input_string(&r->parser, buf, Moonbit_array_length(buf));
    return r;
}
int actp_yaml_next(reader *r) {
    if (!r) return 0;
    yaml_event_delete(&r->event);
    if (!yaml_parser_parse(&r->parser,&r->event)) return 0;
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
    yaml_event_delete(&r->event);
    yaml_parser_delete(&r->parser);
    free(r);
}
