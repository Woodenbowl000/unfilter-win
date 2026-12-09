/* Settings and saved state in %APPDATA%\Unfilter (settings.ini, rules.txt, learned.txt). */
#pragma once
#include "engine.h"

typedef struct {
    char preset[32];   /* preset id, or "custom" */
    char custom[300];  /* encoded custom strategy */
    bool auto_mode;
    int dns;
    int port;
    bool sysproxy;     /* point the Windows proxy setting at Unfilter while it is on */
    bool on_at_start;  /* turn on when the app starts */
    bool verbose;
    char sites[1024];  /* the Finder's test sites, comma separated */
} settings_t;

#define DEFAULT_SITES "youtube.com, x.com, discord.com, instagram.com, reddit.com, wikipedia.org, " \
                      "telegram.org, github.com, cloudflare.com, facebook.com"

void config_path(const wchar_t *file, wchar_t *out, size_t cap);
int config_get_int(const wchar_t *sec, const wchar_t *key, int def);
void config_set_int(const wchar_t *sec, const wchar_t *key, int v);
void config_get_str(const wchar_t *sec, const wchar_t *key, wchar_t *out, size_t cap);
void config_set_str(const wchar_t *sec, const wchar_t *key, const wchar_t *v);

void settings_load(settings_t *s);
void settings_save(const settings_t *s);
strategy_t settings_strategy(const settings_t *s);

void state_load(void); /* rules + learned */
void rules_save_file(void);
void learned_save_file(void);

bool autostart_get(void);
bool autostart_set(bool on);
