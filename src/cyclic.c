#include "utrace.h"

#include <stdlib.h>
#include <string.h>

/*
 * Order-4 De Bruijn sequence over lowercase alphabet ('a'..'z', k=26, n=4).
 * Unique window length = 4 bytes (26^4 = 456,976 bytes max period).
 */
typedef struct {
    char *out;
    size_t cap;
    size_t pos;
    uint8_t a[8];
} db_ctx_t;

static void db_rec(db_ctx_t *ctx, int t, int p) {
    if (ctx->pos >= ctx->cap) {
        return;
    }
    if (t > 4) {
        if (4 % p == 0) {
            for (int j = 1; j <= p && ctx->pos < ctx->cap; j++) {
                ctx->out[ctx->pos++] = (char)('a' + ctx->a[j]);
            }
        }
    } else {
        ctx->a[t] = ctx->a[t - p];
        db_rec(ctx, t + 1, p);
        for (int j = ctx->a[t - p] + 1; j < 26 && ctx->pos < ctx->cap; j++) {
            ctx->a[t] = (uint8_t)j;
            db_rec(ctx, t + 1, t);
        }
    }
}

int cyclic_generate(char *buf, size_t len) {
    if (!buf) {
        return -1;
    }
    if (len == 0) {
        buf[0] = '\0';
        return 0;
    }
    db_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.out = buf;
    ctx.cap = len;
    ctx.pos = 0;

    db_rec(&ctx, 1, 1);
    buf[ctx.pos] = '\0';
    return 0;
}

ssize_t cyclic_find_str(const char *sub, size_t max_len) {
    if (!sub) {
        return -1;
    }
    size_t sub_len = strlen(sub);
    if (sub_len < 4 || max_len < sub_len) {
        return -1;
    }
    for (size_t i = 0; i < sub_len; i++) {
        if (sub[i] < 'a' || sub[i] > 'z') {
            return -1;
        }
    }

    char *hay = malloc(max_len + 1);
    if (!hay) {
        return -1;
    }
    cyclic_generate(hay, max_len);

    ssize_t found = -1;
    for (size_t i = 0; i + sub_len <= max_len; i++) {
        if (memcmp(hay + i, sub, sub_len) == 0) {
            found = (ssize_t)i;
            break;
        }
    }

    free(hay);
    return found;
}

ssize_t cyclic_find_u32(uint32_t needle_le, size_t max_len) {
    char sub[5];
    sub[0] = (char)(needle_le & 0xffU);
    sub[1] = (char)((needle_le >> 8) & 0xffU);
    sub[2] = (char)((needle_le >> 16) & 0xffU);
    sub[3] = (char)((needle_le >> 24) & 0xffU);
    sub[4] = '\0';
    return cyclic_find_str(sub, max_len);
}

ssize_t cyclic_find_u64(uint64_t needle_le, size_t max_len) {
    char sub8[9];
    for (int i = 0; i < 8; i++) {
        sub8[i] = (char)((needle_le >> (i * 8)) & 0xffULL);
    }
    sub8[8] = '\0';
    ssize_t off = cyclic_find_str(sub8, max_len);
    if (off >= 0) {
        return off;
    }
    return cyclic_find_u32((uint32_t)(needle_le & 0xffffffffULL), max_len);
}
