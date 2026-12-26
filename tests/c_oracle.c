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

static void print_parser_result(struct ucl_parser *parser) {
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
        static const enum ucl_emitter types[] = {
            UCL_EMIT_CONFIG, UCL_EMIT_JSON, UCL_EMIT_JSON_COMPACT,
            UCL_EMIT_YAML, UCL_EMIT_MSGPACK,
        };
        printf("OK");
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
        putchar('\n');
        ucl_object_unref(obj);
    }
}

static void handle_line(const char *line, int flags) {
    /* Protocol extensions used by the msgpack differential tests:
     *   !mp <hex>  parse MessagePack input instead of UCL
     *   !rt <hex>  parse UCL, emit MessagePack, then re-parse that MessagePack
     * Plain hex lines keep the original UCL protocol. */
    const char *mode = "ucl";
    const char *text = line;
    if (strncmp(line, "!mp ", 4) == 0) {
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
        print_parser_result(parser);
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
