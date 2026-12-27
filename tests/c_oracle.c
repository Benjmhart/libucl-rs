/* C oracle for libucl-rs differential tests.
 *
 * Builds the unmodified upstream libucl C sources and exposes a simple
 * line-based protocol: each input line is a hex-encoded document; the oracle
 * replies with one line per document, either
 *
 *   OK <hex-config> <hex-json> <hex-json-compact> <hex-yaml> <hex-msgpack>
 * or
 *   ERR <code> <hex-message> <line> <column>
 *
 * The parser runs with UCL_PARSER_KEY_LOWERCASE | UCL_PARSER_DISABLE_MACRO
 * and registers the variable ABI=unknown, mirroring the Rust port's default
 * configuration for the differential corpus.
 */

#include "ucl.h"
#include "ucl_internal.h"
#include "ucl_chartable.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *decode(const char *text, size_t *length) {
    size_t digits = strlen(text), i;
    unsigned char *out;
    if (!strcmp(text, "-")) { digits = 0; }
    if (digits % 2) return NULL;
    *length = digits / 2;
    out = (unsigned char *)malloc(*length + 1);
    if (!out) return NULL;
    for (i = 0; i < *length; ++i) {
        int hi = hex_digit(text[i * 2]);
        int lo = hex_digit(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) { free(out); return NULL; }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    out[*length] = 0;
    return out;
}

static void hex_out(const unsigned char *data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    if (!len) { putchar('-'); return; }
    for (i = 0; i < len; ++i) {
        putchar(digits[data[i] >> 4]);
        putchar(digits[data[i] & 15]);
    }
}

static void hex_str(const char *s) {
    hex_out((const unsigned char *)s, strlen(s));
}

static void print_emit_all(const ucl_object_t *obj) {
    static const enum ucl_emitter types[] = {
        UCL_EMIT_CONFIG, UCL_EMIT_JSON, UCL_EMIT_JSON_COMPACT,
        UCL_EMIT_YAML, UCL_EMIT_MSGPACK,
    };
    for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); ++t) {
        size_t elen = 0;
        unsigned char *out = ucl_object_emit_len(obj, types[t], &elen);
        putchar(' ');
        if (out != NULL) {
            hex_out(out, elen);
            free(out);
        } else {
            putchar('-');
        }
    }
}

static void print_tree(const ucl_object_t *obj) {
    if (obj == NULL) {
        fputs("N", stdout);
        return;
    }
    switch (obj->type) {
    case UCL_NULL:
        fputs("N", stdout);
        break;
    case UCL_BOOLEAN:
        fputs(obj->value.iv ? "B1" : "B0", stdout);
        break;
    case UCL_INT:
        printf("I%lld", (long long)obj->value.iv);
        break;
    case UCL_FLOAT:
    case UCL_TIME: {
        uint64_t bits = 0;
        memcpy(&bits, &obj->value.dv, sizeof(bits));
        printf("F%016llx", (unsigned long long)bits);
        break;
    }
    case UCL_STRING: {
        char kind = 'S';
        if (obj->flags & UCL_OBJECT_BINARY) {
            kind = 'Y';
        } else if (obj->flags & UCL_OBJECT_MULTILINE) {
            kind = 'M';
        } else if (obj->flags & UCL_OBJECT_SQUOTED) {
            kind = 'Q';
        }
        putchar(kind);
        putchar(':');
        hex_out((const unsigned char *)obj->value.sv, obj->len);
        break;
    }
    case UCL_ARRAY: {
        ucl_object_iter_t it = NULL;
        const ucl_object_t *cur;
        bool first = true;
        putchar('[');
        while ((cur = ucl_object_iterate(obj, &it, true)) != NULL) {
            if (!first) putchar(',');
            first = false;
            print_tree(cur);
        }
        putchar(']');
        break;
    }
    case UCL_OBJECT: {
        ucl_object_iter_t it = NULL;
        const ucl_object_t *cur, *elt;
        bool first_key = true;
        putchar('{');
        while ((cur = ucl_object_iterate(obj, &it, true)) != NULL) {
            if (!first_key) putchar(',');
            first_key = false;
            bool first_elt = true;
            LL_FOREACH(cur, elt) {
                if (!first_elt) putchar(';');
                first_elt = false;
                hex_out((const unsigned char *)elt->key, elt->keylen);
                putchar((elt->flags & UCL_OBJECT_NEED_KEY_ESCAPE) ? '!' : '=');
                print_tree(elt);
            }
        }
        putchar('}');
        break;
    }
    default:
        printf("U%d", (int)obj->type);
        break;
    }
}

static void print_parser_result_ex(struct ucl_parser *parser, bool with_tree) {
    const char *err = ucl_parser_get_error(parser);
    if (err != NULL) {
        int code = ucl_parser_get_error_code(parser);
        unsigned line_num = ucl_parser_get_linenum(parser);
        unsigned col = ucl_parser_get_column(parser);
        printf("ERR %d ", code);
        hex_str((const char *)err);
        printf(" %u %u\n", line_num, col);
    } else {
        ucl_object_t *obj = ucl_parser_get_object(parser);
        printf("OK");
        print_emit_all(obj);
        if (with_tree) {
            putchar(' ');
            print_tree(obj);
            printf(" %u %u", ucl_parser_get_linenum(parser), ucl_parser_get_column(parser));
        }
        putchar('\n');
        ucl_object_unref(obj);
    }
}

static void print_parser_result(struct ucl_parser *parser) {
    print_parser_result_ex(parser, false);
}

static char *split_tok(char **cursor) {
    if (*cursor == NULL || **cursor == '\0') return NULL;
    char *start = *cursor;
    char *sp = strchr(start, ' ');
    if (sp != NULL) {
        *sp = '\0';
        *cursor = sp + 1;
    } else {
        *cursor = NULL;
    }
    return start;
}

static void register_vars_spec(struct ucl_parser *parser, char *vars_spec) {
    if (vars_spec == NULL || strcmp(vars_spec, "-") == 0 || *vars_spec == '\0') {
        return;
    }
    char *p = vars_spec;
    while (p != NULL && *p != '\0') {
        char *entry = p;
        char *comma = strchr(p, ',');
        if (comma != NULL) {
            *comma = '\0';
            p = comma + 1;
        } else {
            p = NULL;
        }
        char *eq = strchr(entry, '=');
        if (eq == NULL) continue;
        *eq = '\0';
        size_t klen = 0, vlen = 0;
        unsigned char *k = decode(entry, &klen);
        unsigned char *v = decode(eq + 1, &vlen);
        if (k != NULL && v != NULL) {
            ucl_parser_register_variable(parser, (const char *)k, (const char *)v);
        }
        free(k);
        free(v);
    }
}

static ucl_object_t *build_generate_object(void) {
    ucl_object_t *obj = ucl_object_typed_new(UCL_OBJECT);
    ucl_object_t *cur, *ar, *ar1;

    cur = ucl_object_fromstring_common("value1", 0, UCL_STRING_TRIM);
    ucl_object_insert_key(obj, cur, "key0", 0, false);
    cur = ucl_object_fromdouble(0.1);
    ucl_object_replace_key(obj, cur, "key0", 0, false);

    cur = ucl_object_fromstring_common("  test string    ", 0, UCL_STRING_TRIM);
    ucl_object_insert_key(obj, cur, "key1", 0, false);
    cur = ucl_object_fromstring_common("  test \nstring\n\r\n\b\t\f\\\"    ", 0,
            UCL_STRING_TRIM | UCL_STRING_ESCAPE);
    ucl_object_insert_key(obj, cur, "key2", 0, false);
    cur = ucl_object_fromstring_common("  test string    \n", 0, 0);
    ucl_object_insert_key(obj, cur, "key3", 0, false);

    ar = ucl_object_typed_new(UCL_ARRAY);
    ucl_array_append(ar, ucl_object_fromint(10));
    ucl_array_append(ar, ucl_object_fromdouble(10.1));
    ucl_array_prepend(ar, ucl_object_fromdouble(9.999));

    ar1 = ucl_object_copy(ar);
    ucl_array_prepend(ar1, ucl_object_fromstring("abc"));
    ucl_array_prepend(ar1, ucl_object_fromstring("cde"));
    ucl_array_prepend(ar1, ucl_object_fromstring("\xd0\xb0\xd0\xb1\xd0\xb2"));
    ucl_array_prepend(ar1, ucl_object_fromstring("\xd0\x95\xd0\xb1\xd0\xb2"));
    ucl_array_prepend(ar1, ucl_object_fromstring("\xf0\x9f\x98\x8e"));
    ucl_object_array_sort(ar1, ucl_object_compare_qsort);

    ucl_object_insert_key(obj, ar, "key4", 0, false);
    ucl_object_insert_key(obj, ucl_object_frombool(true), "key4", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("      ", 0, UCL_STRING_TRIM), "key5", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("", 0, UCL_STRING_ESCAPE), "key6", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("   \n", 0, UCL_STRING_ESCAPE), "key7", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("1mb", 0, UCL_STRING_ESCAPE | UCL_STRING_PARSE), "key8", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("3.14", 0, UCL_STRING_PARSE), "key9", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("true", 0, UCL_STRING_PARSE), "key10", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("  off  ", 0, UCL_STRING_PARSE | UCL_STRING_TRIM), "key11", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("gslin@gslin.org", 0, UCL_STRING_PARSE_INT), "key12", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("#test", 0, UCL_STRING_PARSE_INT), "key13", 0, false);
    ucl_object_insert_key(obj, ucl_object_frombool(true), "k=3", 0, false);
    ucl_object_insert_key(obj, ar1, "key14", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring("test userdata emit"), "key15", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromlstring("test", 3), "key16", 0, false);

    ucl_object_t *ar2 = ucl_object_new_full(UCL_ARRAY, 3);
    ucl_array_append(ar2, ucl_object_fromstring("test"));
    {
        ucl_object_iter_t it = NULL;
        const ucl_object_t *elem;
        while ((elem = ucl_object_iterate(ar1, &it, true)) != NULL) {
            ucl_array_append(ar2, ucl_object_copy(elem));
        }
    }
    ucl_object_insert_key(obj, ar2, "key17", 0, true);
    return obj;
}

static void handle_streamline(void) {
    static const enum ucl_emitter types[] = {
        UCL_EMIT_CONFIG, UCL_EMIT_JSON, UCL_EMIT_JSON_COMPACT, UCL_EMIT_YAML,
    };
    ucl_object_t *obj = ucl_object_typed_new(UCL_OBJECT);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("  test string    ", 0, UCL_STRING_TRIM), "key1", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("  test \nstring\n    ", 0, UCL_STRING_TRIM | UCL_STRING_ESCAPE), "key2", 0, false);
    ucl_object_insert_key(obj, ucl_object_fromstring_common("  test string    \n", 0, 0), "key3", 0, false);

    printf("OK");
    for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); ++t) {
        unsigned char *emitted = NULL;
        struct ucl_emitter_functions *f = ucl_object_emit_memory_funcs((void **)&emitted);
        struct ucl_emitter_context *ctx = ucl_object_emit_streamline_new(obj, types[t], f);
        ucl_object_t *ar = ucl_object_typed_new(UCL_ARRAY);
        ar->key = "key4";
        ar->keylen = 4;
        ucl_object_emit_streamline_start_container(ctx, ar);
        ucl_object_emit_streamline_add_object(ctx, ucl_object_fromint(10));
        ucl_object_emit_streamline_add_object(ctx, ucl_object_fromdouble(10.1));
        ucl_object_emit_streamline_add_object(ctx, ucl_object_fromdouble(9.999));
        ucl_object_emit_streamline_end_container(ctx);
        ucl_object_emit_streamline_finish(ctx);
        ucl_object_unref(ar);
        ucl_object_emit_funcs_free(f);
        putchar(' ');
        if (emitted != NULL) {
            hex_out(emitted, strlen((const char *)emitted));
            free(emitted);
        } else {
            putchar('-');
        }
    }
    /* Also emit msgpack for the combined object */
    ucl_object_t *ar = ucl_object_typed_new(UCL_ARRAY);
    ucl_array_append(ar, ucl_object_fromint(10));
    ucl_array_append(ar, ucl_object_fromdouble(10.1));
    ucl_array_append(ar, ucl_object_fromdouble(9.999));
    ucl_object_insert_key(obj, ar, "key4", 0, false);
    size_t elen = 0;
    unsigned char *mp = ucl_object_emit_len(obj, UCL_EMIT_MSGPACK, &elen);
    putchar(' ');
    if (mp != NULL) {
        hex_out(mp, elen);
        free(mp);
    } else {
        putchar('-');
    }
    putchar('\n');
    ucl_object_unref(obj);
}

static void handle_line(char *line, int flags) {
    /* Protocol extensions:
     *   !mp <hex>                         parse MessagePack input instead of UCL
     *   !mp2 <hex>                        parse MessagePack and include tree + line/col
     *   !rt <hex>                         parse UCL, emit MessagePack, then re-parse that MessagePack
     *   !f <dm:0|1><lc:0|1> <vars> <hex>  parse UCL with explicit flags/vars, emit + tree + line/col
     *   !lookup <lc:0|1> <doc> <path>     parse UCL and call ucl_object_lookup_path
     *   !fromstr <t:0|1><e:0|1> <hex>     call ucl_object_fromstring_common
     *   !emit_float <u64_hex>             emit {k = double_from_bits} in all 5 formats
     *   !chartable                        dump ucl_chartable[256]
     *   !gen                              emit test_generate.c object in all 5 formats
     *   !streamline                       emit test_streamline.c object in all 5 formats
     * Plain hex lines keep the original UCL protocol. */
    if (strcmp(line, "!chartable") == 0) {
        for (int i = 0; i < 256; ++i) {
            if (i > 0) putchar(' ');
            printf("%04x", (unsigned int)ucl_chartable[i]);
        }
        putchar('\n');
        return;
    }
    if (strcmp(line, "!gen") == 0) {
        ucl_object_t *obj = build_generate_object();
        printf("OK");
        print_emit_all(obj);
        putchar('\n');
        ucl_object_unref(obj);
        return;
    }
    if (strcmp(line, "!streamline") == 0) {
        handle_streamline();
        return;
    }
    if (strncmp(line, "!emit_float ", 12) == 0) {
        uint64_t bits = strtoull(line + 12, NULL, 16);
        double val = 0.0;
        memcpy(&val, &bits, sizeof(val));
        ucl_object_t *obj = ucl_object_typed_new(UCL_OBJECT);
        ucl_object_insert_key(obj, ucl_object_fromdouble(val), "k", 1, false);
        printf("OK");
        print_emit_all(obj);
        putchar('\n');
        ucl_object_unref(obj);
        return;
    }
    if (strncmp(line, "!fromstr ", 9) == 0) {
        char *cursor = line + 9;
        char *flag_tok = split_tok(&cursor);
        char *data_tok = split_tok(&cursor);
        if (!flag_tok || !data_tok || strlen(flag_tok) != 2) {
            printf("ERR 9 25 1 1\n");
            return;
        }
        enum ucl_string_flags sflags = 0;
        if (flag_tok[0] == '1') sflags |= UCL_STRING_TRIM;
        if (flag_tok[1] == '1') sflags |= UCL_STRING_ESCAPE;
        size_t len = 0;
        unsigned char *data = decode(data_tok, &len);
        if (!data) {
            printf("ERR 9 25 1 1\n");
            return;
        }
        ucl_object_t *s = ucl_object_fromstring_common((const char *)data, len, sflags);
        ucl_object_t *obj = ucl_object_typed_new(UCL_OBJECT);
        ucl_object_insert_key(obj, ucl_object_ref(s), "k", 1, false);
        size_t clen = 0, jlen = 0;
        unsigned char *cfg = ucl_object_emit_len(obj, UCL_EMIT_CONFIG, &clen);
        unsigned char *jsn = ucl_object_emit_len(obj, UCL_EMIT_JSON, &jlen);
        printf("OK ");
        hex_out((const unsigned char *)s->value.sv, s->len);
        putchar(' ');
        if (cfg) { hex_out(cfg, clen); free(cfg); } else { putchar('-'); }
        putchar(' ');
        if (jsn) { hex_out(jsn, jlen); free(jsn); } else { putchar('-'); }
        putchar('\n');
        ucl_object_unref(s);
        ucl_object_unref(obj);
        free(data);
        return;
    }
    if (strncmp(line, "!lookup ", 8) == 0) {
        char *cursor = line + 8;
        char *lc_tok = split_tok(&cursor);
        char *doc_tok = split_tok(&cursor);
        char *path_tok = split_tok(&cursor);
        if (!lc_tok || !doc_tok || !path_tok) {
            printf("ERR 9 25 1 1\n");
            return;
        }
        size_t dlen = 0, plen = 0;
        unsigned char *doc = decode(doc_tok, &dlen);
        unsigned char *path = decode(path_tok, &plen);
        if (!doc || !path) {
            free(doc);
            free(path);
            printf("ERR 9 25 1 1\n");
            return;
        }
        int pflags = UCL_PARSER_DISABLE_MACRO;
        if (lc_tok[0] == '1') pflags |= UCL_PARSER_KEY_LOWERCASE;
        struct ucl_parser *parser = ucl_parser_new(pflags);
        ucl_parser_add_chunk_full(parser, doc, dlen, 0, UCL_DUPLICATE_APPEND, UCL_PARSE_UCL);
        if (ucl_parser_get_error(parser) != NULL) {
            printf("PARSE_ERR\n");
        } else {
            ucl_object_t *obj = ucl_parser_get_object(parser);
            const ucl_object_t *found = ucl_object_lookup_path(obj, (const char *)path);
            if (found == NULL) {
                printf("NONE\n");
            } else {
                printf("FOUND ");
                print_tree(found);
                putchar('\n');
            }
            ucl_object_unref(obj);
        }
        ucl_parser_free(parser);
        free(doc);
        free(path);
        return;
    }
    if (strncmp(line, "!f ", 3) == 0) {
        char *cursor = line + 3;
        char *flag_tok = split_tok(&cursor);
        char *vars_tok = split_tok(&cursor);
        char *doc_tok = split_tok(&cursor);
        if (!flag_tok || !vars_tok || !doc_tok || strlen(flag_tok) != 2) {
            printf("ERR 9 25 1 1\n");
            return;
        }
        int pflags = 0;
        if (flag_tok[0] == '1') pflags |= UCL_PARSER_DISABLE_MACRO;
        if (flag_tok[1] == '1') pflags |= UCL_PARSER_KEY_LOWERCASE;
        size_t len = 0;
        unsigned char *data = decode(doc_tok, &len);
        if (!data) {
            printf("ERR 9 25 1 1\n");
            return;
        }
        struct ucl_parser *parser = ucl_parser_new(pflags);
        register_vars_spec(parser, vars_tok);
        ucl_parser_add_chunk_full(parser, data, len, 0, UCL_DUPLICATE_APPEND, UCL_PARSE_UCL);
        print_parser_result_ex(parser, true);
        ucl_parser_free(parser);
        free(data);
        return;
    }

    const char *mode = "ucl";
    const char *text = line;
    bool with_tree = false;
    if (strncmp(line, "!mp2 ", 5) == 0) {
        mode = "mp";
        with_tree = true;
        text = line + 5;
    } else if (strncmp(line, "!mp ", 4) == 0) {
        mode = "mp";
        text = line + 4;
    } else if (strncmp(line, "!rt ", 4) == 0) {
        mode = "rt";
        text = line + 4;
    }

    size_t len = 0;
    unsigned char *data = decode(text, &len);
    if (!data) {
        printf("ERR 9 25 1 1\n");
        return;
    }

    if (strcmp(mode, "mp") == 0) {
        struct ucl_parser *parser = ucl_parser_new(0);
        ucl_parser_add_chunk_full(parser, data, len, 0, UCL_DUPLICATE_APPEND, UCL_PARSE_MSGPACK);
        print_parser_result_ex(parser, with_tree);
        ucl_parser_free(parser);
        free(data);
        return;
    }

    struct ucl_parser *parser = ucl_parser_new(flags);
    ucl_parser_register_variable(parser, "ABI", "unknown");
    ucl_parser_add_chunk_full(parser, data, len, 0, UCL_DUPLICATE_APPEND, UCL_PARSE_UCL);

    if (strcmp(mode, "rt") == 0 && ucl_parser_get_error(parser) == NULL) {
        ucl_object_t *obj = ucl_parser_get_object(parser);
        size_t elen = 0;
        unsigned char *emitted = ucl_object_emit_len(obj, UCL_EMIT_MSGPACK, &elen);
        ucl_object_unref(obj);
        ucl_parser_free(parser);
        parser = ucl_parser_new(0);
        ucl_parser_add_chunk_full(parser, emitted, elen, 0, UCL_DUPLICATE_APPEND, UCL_PARSE_MSGPACK);
        free(emitted);
    }

    print_parser_result(parser);
    ucl_parser_free(parser);
    free(data);
}

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int bench_mode(int argc, char **argv) {
    size_t cap = 65536, len = 0;
    unsigned char *data = (unsigned char *)malloc(cap);
    if (!data) return 2;
    for (;;) {
        if (len == cap) {
            cap *= 2;
            unsigned char *grown = (unsigned char *)realloc(data, cap);
            if (!grown) { free(data); return 2; }
            data = grown;
        }
        size_t got = fread(data + len, 1, cap - len, stdin);
        len += got;
        if (got == 0) break;
    }
    int iters = 5;
    if (argc > 2) {
        int parsed = atoi(argv[2]);
        if (parsed > 0) iters = parsed;
    }
    int flags = UCL_PARSER_KEY_LOWERCASE | UCL_PARSER_DISABLE_MACRO;
    double best_parse = 1e30, best_config = 1e30, best_json = 1e30;
    for (int it = 0; it < iters; ++it) {
        double start = now_seconds();
        struct ucl_parser *parser = ucl_parser_new(flags);
        ucl_parser_add_chunk_full(parser, data, len, 0, UCL_DUPLICATE_APPEND, UCL_PARSE_UCL);
        ucl_object_t *obj = ucl_parser_get_object(parser);
        double parse_s = now_seconds() - start;
        if (parse_s < best_parse) best_parse = parse_s;
        if (ucl_parser_get_error(parser) != NULL || obj == NULL) {
            fprintf(stderr, "bench: parse failed: %s\n", ucl_parser_get_error(parser));
            ucl_parser_free(parser);
            free(data);
            return 3;
        }
        double start_c = now_seconds();
        size_t n = 0;
        unsigned char *out = ucl_object_emit_len(obj, UCL_EMIT_CONFIG, &n);
        double config_s = now_seconds() - start_c;
        free(out);
        if (config_s < best_config) best_config = config_s;
        double start_j = now_seconds();
        out = ucl_object_emit_len(obj, UCL_EMIT_JSON, &n);
        double json_s = now_seconds() - start_j;
        free(out);
        if (json_s < best_json) best_json = json_s;
        ucl_object_unref(obj);
        ucl_parser_free(parser);
    }
    printf("parse_ns=%.0f config_ns=%.0f json_ns=%.0f iterations=%d bytes=%zu\n",
           best_parse * 1e9, best_config * 1e9, best_json * 1e9, iters, len);
    free(data);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--bench") == 0) {
        return bench_mode(argc, argv);
    }

    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    int flags = UCL_PARSER_KEY_LOWERCASE | UCL_PARSER_DISABLE_MACRO;

    while ((got = getline(&line, &cap, stdin)) >= 0) {
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r'))
            line[--got] = 0;
        handle_line(line, flags);
    }

    free(line);
    return ferror(stdin) ? 3 : 0;
}
