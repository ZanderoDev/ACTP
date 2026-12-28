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
