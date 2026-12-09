/* Unfilter for Windows: platform includes and small shared helpers. */
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNF_VERSION "0.1.0"
#define UNF_VERSION_W L"0.1.0"

/* Logging: a ring buffer the Log window shows, plus the console in the CLI. */
void log_init(void);
void ulog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
extern volatile LONG g_log_level; /* 0 = quiet, 1 = normal, 2 = every connection */
#define vlog(...) do { if (g_log_level >= 2) ulog(__VA_ARGS__); } while (0)
size_t log_snapshot(char *out, size_t cap);
LONG log_version(void);
void log_set_console(bool on);

uint64_t now_ms(void);
void rnd_bytes(void *p, size_t n);
int rnd_int(int n); /* [0, n) */

void str_lower(char *s);
size_t str_copy(char *dst, const char *src, size_t cap);
char *str_trim(char *s);
bool str_iprefix(const char *s, const char *prefix);
const char *str_istr(const char *hay, const char *needle);

int utf8_to_wide(const char *s, wchar_t *out, int cap);
int wide_to_utf8(const wchar_t *s, char *out, int cap);

/* Reads a whole file (UTF-8) into a NUL-terminated heap buffer; NULL if missing. */
char *file_read_all(const wchar_t *path, size_t *len);
/* Writes atomically (temp file + rename). */
bool file_write_all(const wchar_t *path, const char *data, size_t len);

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
