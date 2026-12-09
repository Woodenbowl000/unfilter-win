/*
 * Unfilter for Windows: the window and the tray icon. One button turns it on: the local proxy starts and the
 * Windows proxy setting points at it, so browsers go through Unfilter. Closing the window while it is on
 * keeps it running in the tray.
 */
#include "engine.h"
#include "config.h"
#include <commctrl.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <windowsx.h>

#define WM_APP_TRAY (WM_APP + 1)
#define WM_APP_SHOW (WM_APP + 2)
#define WM_APP_FINDER_ROW (WM_APP + 3)
#define WM_APP_FINDER_DONE (WM_APP + 4)

enum {
    ID_TITLE = 100, ID_STATUS, ID_DETAIL, ID_TOGGLE, ID_TRAFFIC, ID_SEP, ID_METHOD_L, ID_METHOD, ID_BLURB,
    ID_CUSTOM, ID_CUSTOM_APPLY, ID_AUTO, ID_DNS_L, ID_DNS, ID_PORT_L, ID_PORT, ID_SYSPROXY, ID_STARTUP,
    ID_ONSTART, ID_FIND, ID_RULES, ID_LOG, ID_FOOTER,
    ID_TRAY_OPEN = 300, ID_TRAY_TOGGLE, ID_TRAY_EXIT,
    /* finder */
    ID_F_SITES_L = 400, ID_F_SITES, ID_F_START, ID_F_PROGRESS, ID_F_LIST, ID_F_RESULT, ID_F_USE,
    /* rules */
    ID_R_LIST_L = 500, ID_R_LIST, ID_R_SITE, ID_R_METHOD, ID_R_ADD, ID_R_REMOVE, ID_R_LEARN_L, ID_R_LEARN,
    ID_R_PIN, ID_R_FORGET, ID_R_FORGET_ALL, ID_R_HINT,
    /* log */
    ID_L_TEXT = 600, ID_L_VERBOSE, ID_L_COPY,
};

static HINSTANCE g_inst;
static HWND g_main, g_finder, g_rules, g_logw;
static HFONT f_ui, f_bold, f_title, f_status, f_small, f_mono;
static int g_dpi = 96;
static settings_t S;
static proxy_t *g_px;
static bool g_on, g_sys_set, g_balloon_shown, g_quitting;
static HICON ico_app, ico_app_sm, ico_on, ico_off;
static UINT msg_taskbar_created;
static LONG saved_changes;

static const COLORREF C_ACCENT = RGB(13, 148, 136), C_ACCENT_HOT = RGB(15, 118, 110), C_OFF = RGB(100, 116, 139),
                      C_MUTED = RGB(100, 100, 110), C_TEXT = RGB(24, 24, 27);

static int SC(int v) { return MulDiv(v, g_dpi, 96); }

static HFONT make_font(int pt, int weight, const wchar_t *face)
{
    return CreateFontW(-MulDiv(pt, g_dpi, 72), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                       CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
}

static void make_fonts(void)
{
    HFONT old[] = {f_ui, f_bold, f_title, f_status, f_small, f_mono};
    f_ui = make_font(9, FW_NORMAL, L"Segoe UI");
    f_bold = make_font(9, FW_SEMIBOLD, L"Segoe UI");
    f_title = make_font(18, FW_SEMIBOLD, L"Segoe UI");
    f_status = make_font(11, FW_SEMIBOLD, L"Segoe UI");
    f_small = make_font(8, FW_NORMAL, L"Segoe UI");
    f_mono = make_font(9, FW_NORMAL, L"Consolas");
    for (size_t i = 0; i < sizeof old / sizeof *old; i++)
        if (old[i])
            DeleteObject(old[i]);
}

static HWND mk(HWND parent, const wchar_t *cls, const wchar_t *text, DWORD style, int id, HFONT f)
{
    HWND h = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_inst, NULL);
    SendMessageW(h, WM_SETFONT, (WPARAM)f, FALSE);
    return h;
}

static void place(HWND parent, int id, int x, int y, int w, int h)
{
    MoveWindow(GetDlgItem(parent, id), SC(x), SC(y), SC(w), SC(h), TRUE);
}

static void set_text_a(HWND parent, int id, const char *utf8)
{
    wchar_t w[1024];
    utf8_to_wide(utf8, w, 1024);
    SetDlgItemTextW(parent, id, w);
}

static void fmt_bytes(uint64_t b, wchar_t *out, size_t cap)
{
    if (b < 1024)
        _snwprintf(out, cap, L"%llu B", (unsigned long long)b);
    else if (b < 1024 * 1024)
        _snwprintf(out, cap, L"%.1f KB", b / 1024.0);
    else if (b < 1024ull * 1024 * 1024)
        _snwprintf(out, cap, L"%.1f MB", b / 1048576.0);
    else
        _snwprintf(out, cap, L"%.2f GB", b / 1073741824.0);
}

static void center_on(HWND w, HWND over)
{
    RECT a, b;
    GetWindowRect(over, &a);
    GetWindowRect(w, &b);
    int x = a.left + ((a.right - a.left) - (b.right - b.left)) / 2;
    int y = a.top + ((a.bottom - a.top) - (b.bottom - b.top)) / 3;
    SetWindowPos(w, NULL, MAX(0, x), MAX(0, y), 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}

static void size_client(HWND w, int cw, int ch)
{
    RECT r = {0, 0, SC(cw), SC(ch)};
    AdjustWindowRectExForDpi(&r, (DWORD)GetWindowLongPtrW(w, GWL_STYLE), FALSE, (DWORD)GetWindowLongPtrW(w, GWL_EXSTYLE), (UINT)g_dpi);
    SetWindowPos(w, NULL, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);
}

static void apply_fonts(HWND w)
{
    for (HWND c = GetWindow(w, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        int id = GetDlgCtrlID(c);
        HFONT f = id == ID_TITLE ? f_title
                  : id == ID_STATUS || id == ID_TOGGLE ? f_status
                  : id == ID_METHOD_L || id == ID_DNS_L || id == ID_R_LIST_L || id == ID_R_LEARN_L || id == ID_F_SITES_L ? f_bold
                  : id == ID_BLURB || id == ID_FOOTER || id == ID_DETAIL || id == ID_R_HINT ? f_small
                  : id == ID_L_TEXT ? f_mono
                                    : f_ui;
        SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
    }
}

/* ================================================================ turning on and off */

static void ui_refresh(void);
static void tray_update(void);

static bool turn_on(void)
{
    if (g_on)
        return true;
    proxy_cfg_t c = proxy_cfg_default();
    c.port = S.port;
    c.strategy = settings_strategy(&S);
    c.auto_mode = S.auto_mode;
    char err[256];
    g_px = proxy_start(&c, err, sizeof err);
    if (!g_px) {
        wchar_t w[300];
        utf8_to_wide(err, w, 300);
        wchar_t msg[600];
        _snwprintf(msg, 600, L"%ls\n\nChoose another port in Unfilter's settings, or close the program that uses it.", w);
        MessageBoxW(g_main, msg, L"Unfilter could not start", MB_ICONWARNING);
        return false;
    }
    g_on = true;
    char d[200];
    strategy_describe(&c.strategy, d, sizeof d);
    ulog("Unfilter %s is on: 127.0.0.1:%d, method %s, auto mode %s, DNS %s", UNF_VERSION, S.port, d, S.auto_mode ? "on" : "off",
         dns_mode_name(S.dns));
    if (S.sysproxy)
        g_sys_set = sysproxy_enable(S.port);
    ui_refresh();
    tray_update();
    return true;
}

static void turn_off(void)
{
    if (!g_on)
        return;
    if (g_sys_set) {
        sysproxy_disable();
        g_sys_set = false;
    }
    proxy_stop(g_px);
    g_px = NULL;
    g_on = false;
    learned_save_file();
    ulog("Unfilter is off");
    ui_refresh();
    tray_update();
}

static void apply_method(void)
{
    if (g_px) {
        strategy_t s = settings_strategy(&S);
        proxy_set_strategy(g_px, &s);
    }
    settings_save(&S);
}

/* ================================================================ tray */

static NOTIFYICONDATAW nid;

static void tray_add(void)
{
    memset(&nid, 0, sizeof nid);
    nid.cbSize = sizeof nid;
    nid.hWnd = g_main;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = g_on ? ico_on : ico_off;
    wcscpy(nid.szTip, g_on ? L"Unfilter: on" : L"Unfilter: off");
    Shell_NotifyIconW(NIM_ADD, &nid);
    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
}

static void tray_update(void)
{
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    nid.hIcon = g_on ? ico_on : ico_off;
    wcscpy(nid.szTip, g_on ? L"Unfilter: on" : L"Unfilter: off");
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

static void tray_balloon(const wchar_t *title, const wchar_t *text)
{
    nid.uFlags = NIF_INFO;
    wcsncpy(nid.szInfoTitle, title, 63);
    wcsncpy(nid.szInfo, text, 255);
    nid.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON;
    nid.hBalloonIcon = ico_app;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

static void tray_menu(int x, int y)
{
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, ID_TRAY_OPEN, L"Open Unfilter");
    AppendMenuW(m, MF_STRING, ID_TRAY_TOGGLE, g_on ? L"Turn off" : L"Turn on");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, ID_TRAY_EXIT, L"Exit");
    SetMenuDefaultItem(m, ID_TRAY_OPEN, FALSE);
    SetForegroundWindow(g_main);
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, x, y, 0, g_main, NULL);
    PostMessageW(g_main, WM_NULL, 0, 0);
    DestroyMenu(m);
}

static void show_main(void)
{
    ShowWindow(g_main, IsIconic(g_main) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(g_main);
}

static void quit_app(void)
{
    g_quitting = true;
    turn_off();
    learned_save_file();
    Shell_NotifyIconW(NIM_DELETE, &nid);
    DestroyWindow(g_main);
}

/* ================================================================ main window */

static int main_height = 600;
static bool custom_shown(void) { return !strcmp(S.preset, "custom"); }

static void layout_main(HWND w)
{
    const int W = 420, M = 22, IW = W - 2 * M;
    int y = 16;
    place(w, ID_TITLE, M, y, IW, 40); y += 42;
    place(w, ID_STATUS, M, y, IW, 24); y += 26;
    place(w, ID_DETAIL, M, y, IW, 34); y += 40;
    place(w, ID_TOGGLE, M, y, IW, 46); y += 54;
    place(w, ID_TRAFFIC, M, y, IW, 20); y += 30;
    place(w, ID_SEP, M, y, IW, 2); y += 14;
    place(w, ID_METHOD_L, M, y, IW, 20); y += 22;
    place(w, ID_METHOD, M, y, IW, 400); y += 30;
    place(w, ID_BLURB, M, y, IW, 32); y += 34;
    bool cs = custom_shown();
    ShowWindow(GetDlgItem(w, ID_CUSTOM), cs ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(w, ID_CUSTOM_APPLY), cs ? SW_SHOW : SW_HIDE);
    if (cs) {
        place(w, ID_CUSTOM, M, y, IW - 86, 24);
        place(w, ID_CUSTOM_APPLY, W - M - 78, y - 1, 78, 26);
        y += 34;
    }
    place(w, ID_AUTO, M, y, IW, 22); y += 32;
    place(w, ID_DNS_L, M, y + 3, 40, 20);
    place(w, ID_DNS, M + 42, y, 190, 300);
    place(w, ID_PORT_L, W - M - 110, y + 3, 34, 20);
    place(w, ID_PORT, W - M - 72, y, 72, 24); y += 36;
    place(w, ID_SYSPROXY, M, y, IW, 22); y += 26;
    place(w, ID_ONSTART, M, y, IW, 22); y += 26;
    place(w, ID_STARTUP, M, y, IW, 22); y += 36;
    int bw = (IW - 16) / 3;
    place(w, ID_FIND, M, y, bw, 30);
    place(w, ID_RULES, M + bw + 8, y, bw, 30);
    place(w, ID_LOG, M + 2 * (bw + 8), y, bw, 30); y += 42;
    place(w, ID_FOOTER, M, y, IW, 18); y += 28;
    main_height = y;
    size_client(w, W, main_height);
}

static void fill_method_combo(HWND w)
{
    HWND c = GetDlgItem(w, ID_METHOD);
    SendMessageW(c, CB_RESETCONTENT, 0, 0);
    int sel = 0;
    for (int i = 0; i < preset_count(); i++) {
        wchar_t n[128];
        utf8_to_wide(preset_at(i)->name, n, 128);
        if (!strcmp(preset_at(i)->id, DEFAULT_PRESET))
            wcscat(n, L"  (recommended)");
        SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)n);
        if (!strcmp(preset_at(i)->id, S.preset))
            sel = i;
    }
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"Custom method\x2026");
    if (custom_shown())
        sel = preset_count();
    SendMessageW(c, CB_SETCURSEL, (WPARAM)sel, 0);
}

static void update_blurb(HWND w)
{
    char b[400];
    strategy_t s = settings_strategy(&S);
    char d[200];
    strategy_describe(&s, d, sizeof d);
    const preset_t *p = preset_by_id(S.preset);
    if (p)
        snprintf(b, sizeof b, "%s.  (%s)", p->blurb, d);
    else
        snprintf(b, sizeof b, "Your own method: %s", d);
    set_text_a(w, ID_BLURB, b);
}

static void ui_refresh(void)
{
    if (!g_main)
        return;
    HWND w = g_main;
    if (g_on) {
        SetDlgItemTextW(w, ID_STATUS, L"\x25CF  On: sites go through Unfilter");
        wchar_t d[300];
        if (g_sys_set)
            _snwprintf(d, 300, L"Windows proxy set to 127.0.0.1:%d, so Edge, Chrome and Firefox use it.\n"
                               L"Other apps: SOCKS5 or HTTP proxy 127.0.0.1:%d.", S.port, S.port);
        else
            _snwprintf(d, 300, L"Proxy ready at 127.0.0.1:%d (SOCKS5 and HTTP).\nPoint your browser or app at it.", S.port);
        SetDlgItemTextW(w, ID_DETAIL, d);
        SetDlgItemTextW(w, ID_TOGGLE, L"Turn off");
    } else {
        SetDlgItemTextW(w, ID_STATUS, L"\x25CB  Off: sites open as usual");
        SetDlgItemTextW(w, ID_DETAIL, L"Unfilter reshapes the first packet of each connection so filters can't\n"
                                      L"read the site name. No remote server: your IP address stays the same.");
        SetDlgItemTextW(w, ID_TOGGLE, L"Turn on");
        SetDlgItemTextW(w, ID_TRAFFIC, L"");
    }
    InvalidateRect(GetDlgItem(w, ID_STATUS), NULL, TRUE);
    InvalidateRect(GetDlgItem(w, ID_TOGGLE), NULL, TRUE);
    EnableWindow(GetDlgItem(w, ID_PORT), !g_on);
    wchar_t f[200];
    _snwprintf(f, 200, L"Learned %d site%ls  \x00B7  %d site rule%ls  \x00B7  v" UNF_VERSION_W, automem_count(),
               automem_count() == 1 ? L"" : L"s", rules_count(), rules_count() == 1 ? L"" : L"s");
    SetDlgItemTextW(w, ID_FOOTER, f);
}

static void ui_traffic(void)
{
    if (!g_on || !g_px)
        return;
    proxy_stats_t st;
    proxy_get_stats(g_px, &st);
    wchar_t up[32], dn[32], t[200];
    fmt_bytes(st.up, up, 32);
    fmt_bytes(st.down, dn, 32);
    long open = st.relayed + st.connecting;
    _snwprintf(t, 200, L"\x2191 %ls    \x2193 %ls    \x00B7    %ld connection%ls open", up, dn, open, open == 1 ? L"" : L"s");
    SetDlgItemTextW(g_main, ID_TRAFFIC, t);
}

static void create_main_controls(HWND w)
{
    mk(w, L"STATIC", L"Unfilter", SS_LEFT, ID_TITLE, f_title);
    mk(w, L"STATIC", L"", SS_LEFT, ID_STATUS, f_status);
    mk(w, L"STATIC", L"", SS_LEFT, ID_DETAIL, f_small);
    mk(w, L"BUTTON", L"Turn on", BS_OWNERDRAW | WS_TABSTOP, ID_TOGGLE, f_status);
    mk(w, L"STATIC", L"", SS_LEFT, ID_TRAFFIC, f_ui);
    mk(w, L"STATIC", L"", SS_ETCHEDHORZ, ID_SEP, f_ui);
    mk(w, L"STATIC", L"Method", SS_LEFT, ID_METHOD_L, f_bold);
    mk(w, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, ID_METHOD, f_ui);
    mk(w, L"STATIC", L"", SS_LEFT, ID_BLURB, f_small);
    HWND ce = mk(w, WC_EDITW, L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ID_CUSTOM, f_ui);
    SendMessageW(ce, EM_SETCUEBANNER, TRUE, (LPARAM)L"cuts=SPLIT@HOST+1;tlsrec=HOST+1;http=1");
    mk(w, L"BUTTON", L"Apply", BS_PUSHBUTTON | WS_TABSTOP, ID_CUSTOM_APPLY, f_ui);
    mk(w, L"BUTTON", L"Auto mode: if a site is blocked, quietly try other methods", BS_AUTOCHECKBOX | WS_TABSTOP, ID_AUTO, f_ui);
    mk(w, L"STATIC", L"DNS", SS_LEFT, ID_DNS_L, f_bold);
    mk(w, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, ID_DNS, f_ui);
    mk(w, L"STATIC", L"Port", SS_LEFT, ID_PORT_L, f_ui);
    mk(w, WC_EDITW, L"", ES_NUMBER | WS_BORDER | WS_TABSTOP | ES_CENTER, ID_PORT, f_ui);
    mk(w, L"BUTTON", L"Set as the Windows proxy while on (browsers use it automatically)", BS_AUTOCHECKBOX | WS_TABSTOP, ID_SYSPROXY, f_ui);
    mk(w, L"BUTTON", L"Turn on when Unfilter starts", BS_AUTOCHECKBOX | WS_TABSTOP, ID_ONSTART, f_ui);
    mk(w, L"BUTTON", L"Start with Windows (in the tray)", BS_AUTOCHECKBOX | WS_TABSTOP, ID_STARTUP, f_ui);
    mk(w, L"BUTTON", L"Find what works\x2026", BS_PUSHBUTTON | WS_TABSTOP, ID_FIND, f_ui);
    mk(w, L"BUTTON", L"Site rules\x2026", BS_PUSHBUTTON | WS_TABSTOP, ID_RULES, f_ui);
    mk(w, L"BUTTON", L"Log", BS_PUSHBUTTON | WS_TABSTOP, ID_LOG, f_ui);
    mk(w, L"STATIC", L"", SS_LEFT, ID_FOOTER, f_small);

    fill_method_combo(w);
    HWND dc = GetDlgItem(w, ID_DNS);
    for (int i = 0; i < DNS_MODE_COUNT; i++) {
        wchar_t n[64];
        utf8_to_wide(dns_mode_name(i), n, 64);
        SendMessageW(dc, CB_ADDSTRING, 0, (LPARAM)n);
    }
    SendMessageW(dc, CB_SETCURSEL, (WPARAM)S.dns, 0);
    SetDlgItemInt(w, ID_PORT, (UINT)S.port, FALSE);
    set_text_a(w, ID_CUSTOM, S.custom);
    CheckDlgButton(w, ID_AUTO, S.auto_mode ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(w, ID_SYSPROXY, S.sysproxy ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(w, ID_ONSTART, S.on_at_start ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(w, ID_STARTUP, autostart_get() ? BST_CHECKED : BST_UNCHECKED);
    update_blurb(w);
}

static void draw_toggle(const DRAWITEMSTRUCT *di)
{
    HDC dc = di->hDC;
    RECT r = di->rcItem;
    FillRect(dc, &r, GetSysColorBrush(COLOR_WINDOW));
    bool pressed = di->itemState & ODS_SELECTED;
    COLORREF bg = g_on ? (pressed ? RGB(71, 85, 105) : C_OFF) : (pressed ? C_ACCENT_HOT : C_ACCENT);
    HBRUSH b = CreateSolidBrush(bg);
    HPEN p = CreatePen(PS_SOLID, 1, bg);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    int rad = SC(12);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
    DeleteObject(p);
    wchar_t t[64];
    GetWindowTextW(di->hwndItem, t, 64);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    HGDIOBJ of = SelectObject(dc, f_status);
    DrawTextW(dc, t, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, of);
    if (di->itemState & ODS_FOCUS && !(di->itemState & ODS_NOFOCUSRECT)) {
        RECT f = r;
        InflateRect(&f, -SC(4), -SC(4));
        DrawFocusRect(dc, &f);
    }
}

static void open_finder(void);
static void open_rules(void);
static void open_log(void);

static void on_main_command(HWND w, int id, int code)
{
    switch (id) {
    case ID_TOGGLE:
    case ID_TRAY_TOGGLE:
        if (g_on)
            turn_off();
        else
            turn_on();
        break;
    case ID_TRAY_OPEN:
        show_main();
        break;
    case ID_TRAY_EXIT:
        quit_app();
        break;
    case ID_METHOD:
        if (code == CBN_SELCHANGE) {
            int i = (int)SendDlgItemMessageW(w, ID_METHOD, CB_GETCURSEL, 0, 0);
            if (i >= 0 && i < preset_count()) {
                str_copy(S.preset, preset_at(i)->id, sizeof S.preset);
            } else {
                str_copy(S.preset, "custom", sizeof S.preset);
                if (!S.custom[0]) { /* start from the method that was selected */
                    strategy_t cur = preset_by_id(DEFAULT_PRESET)->s;
                    strategy_encode(&cur, S.custom, sizeof S.custom);
                    set_text_a(w, ID_CUSTOM, S.custom);
                }
            }
            apply_method();
            update_blurb(w);
            layout_main(w);
        }
        break;
    case ID_CUSTOM_APPLY: {
        wchar_t t[300];
        char a[300];
        GetDlgItemTextW(w, ID_CUSTOM, t, 300);
        wide_to_utf8(t, a, 300);
        strategy_t s;
        if (!strategy_decode(str_trim(a), &s)) {
            MessageBoxW(w, L"That method text isn't valid.\n\nExample: cuts=DISORDER@START+1;tlsrec=HOST+1;http=1\n"
                           L"Cuts: SPLIT, DISORDER, OOB, DISOOB, FAKE at START, HOST, HOST_MID or HOST_END plus an offset.",
                        L"Unfilter", MB_ICONINFORMATION);
            break;
        }
        strategy_encode(&s, S.custom, sizeof S.custom);
        set_text_a(w, ID_CUSTOM, S.custom);
        rules_set_custom(&s);
        apply_method();
        update_blurb(w);
        break;
    }
    case ID_AUTO:
        S.auto_mode = IsDlgButtonChecked(w, ID_AUTO) == BST_CHECKED;
        if (g_px)
            proxy_set_auto(g_px, S.auto_mode);
        settings_save(&S);
        break;
    case ID_DNS:
        if (code == CBN_SELCHANGE) {
            S.dns = (int)SendDlgItemMessageW(w, ID_DNS, CB_GETCURSEL, 0, 0);
            dns_set_mode(S.dns);
            settings_save(&S);
        }
        break;
    case ID_PORT:
        if (code == EN_KILLFOCUS) {
            BOOL ok;
            UINT p = GetDlgItemInt(w, ID_PORT, &ok, FALSE);
            if (ok && p > 0 && p < 65536 && (int)p != S.port) {
                S.port = (int)p;
                settings_save(&S);
            } else if (!ok || p == 0 || p > 65535) {
                SetDlgItemInt(w, ID_PORT, (UINT)S.port, FALSE);
            }
        }
        break;
    case ID_SYSPROXY:
        S.sysproxy = IsDlgButtonChecked(w, ID_SYSPROXY) == BST_CHECKED;
        settings_save(&S);
        if (g_on && S.sysproxy && !g_sys_set)
            g_sys_set = sysproxy_enable(S.port);
        else if (g_on && !S.sysproxy && g_sys_set) {
            sysproxy_disable();
            g_sys_set = false;
        }
        ui_refresh();
        break;
    case ID_ONSTART:
        S.on_at_start = IsDlgButtonChecked(w, ID_ONSTART) == BST_CHECKED;
        settings_save(&S);
        break;
    case ID_STARTUP:
        if (!autostart_set(IsDlgButtonChecked(w, ID_STARTUP) == BST_CHECKED))
            CheckDlgButton(w, ID_STARTUP, autostart_get() ? BST_CHECKED : BST_UNCHECKED);
        break;
    case ID_FIND:
        open_finder();
        break;
    case ID_RULES:
        open_rules();
        break;
    case ID_LOG:
        open_log();
        break;
    }
}

static LRESULT CALLBACK main_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == msg_taskbar_created && m) {
        tray_add();
        return 0;
    }
    switch (m) {
    case WM_CREATE:
        g_main = w;
        g_dpi = (int)GetDpiForWindow(w);
        make_fonts();
        create_main_controls(w);
        apply_fonts(w);
        layout_main(w);
        tray_add();
        ui_refresh();
        SetTimer(w, 1, 1000, NULL);
        return 0;
    case WM_DPICHANGED: {
        g_dpi = HIWORD(wp);
        make_fonts();
        apply_fonts(w);
        const RECT *r = (const RECT *)lp;
        SetWindowPos(w, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER);
        layout_main(w);
        HWND others[] = {g_finder, g_rules, g_logw};
        for (int i = 0; i < 3; i++)
            if (others[i]) {
                apply_fonts(others[i]);
                SendMessageW(others[i], WM_SIZE, 0, 0);
            }
        return 0;
    }
    case WM_TIMER:
        ui_traffic();
        if (automem_changes != saved_changes) {
            saved_changes = automem_changes;
            learned_save_file();
            ui_refresh();
        }
        return 0;
    case WM_COMMAND:
        on_main_command(w, LOWORD(wp), HIWORD(wp));
        return 0;
    case WM_DRAWITEM:
        if (wp == ID_TOGGLE) {
            draw_toggle((const DRAWITEMSTRUCT *)lp);
            return TRUE;
        }
        break;
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        int id = GetDlgCtrlID((HWND)lp);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, id == ID_STATUS ? (g_on ? C_ACCENT : C_OFF)
                         : (id == ID_BLURB || id == ID_FOOTER || id == ID_DETAIL || id == ID_TRAFFIC) ? C_MUTED
                                                                                                    : C_TEXT);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    case WM_APP_TRAY:
        switch (LOWORD(lp)) {
        case NIN_SELECT:
        case NIN_KEYSELECT:
        case WM_LBUTTONUP:
            show_main();
            break;
        case WM_CONTEXTMENU:
            tray_menu(GET_X_LPARAM(wp), GET_Y_LPARAM(wp));
            break;
        }
        return 0;
    case WM_APP_SHOW:
        show_main();
        return 0;
    case WM_CLOSE:
        if (g_on && !g_quitting) { /* keep running in the tray */
            ShowWindow(w, SW_HIDE);
            if (!g_balloon_shown) {
                g_balloon_shown = true;
                tray_balloon(L"Unfilter is still on", L"It keeps running here. Right-click the icon to turn it off or exit.");
            }
            return 0;
        }
        quit_app();
        return 0;
    case WM_QUERYENDSESSION:
        return TRUE;
    case WM_ENDSESSION:
        if (wp) { /* Windows is shutting down: put the proxy setting back */
            turn_off();
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        return 0;
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &nid);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

/* ================================================================ list view helpers */

static HWND lv_create(HWND parent, int id)
{
    HWND lv = mk(parent, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER | WS_TABSTOP, id, f_ui);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
    SetWindowTheme(lv, L"Explorer", NULL);
    return lv;
}

static void lv_col(HWND lv, int i, const wchar_t *name, int width)
{
    LVCOLUMNW c;
    memset(&c, 0, sizeof c);
    c.mask = LVCF_TEXT | LVCF_WIDTH;
    c.pszText = (LPWSTR)name;
    c.cx = SC(width);
    ListView_InsertColumn(lv, i, &c);
}

static void lv_row(HWND lv, int row, const wchar_t *a, const wchar_t *b, const wchar_t *c)
{
    LVITEMW it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_TEXT;
    it.iItem = row;
    it.pszText = (LPWSTR)a;
    int i = ListView_InsertItem(lv, &it);
    if (b)
        ListView_SetItemText(lv, i, 1, (LPWSTR)b);
    if (c)
        ListView_SetItemText(lv, i, 2, (LPWSTR)c);
}

static int lv_selected(HWND lv) { return ListView_GetNextItem(lv, -1, LVNI_SELECTED); }

static HWND make_tool_window(const wchar_t *cls, const wchar_t *title, int cw, int ch)
{
    HWND w = CreateWindowExW(0, cls, title, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME, CW_USEDEFAULT,
                             CW_USEDEFAULT, 100, 100, NULL, NULL, g_inst, NULL);
    size_client(w, cw, ch);
    center_on(w, g_main);
    ShowWindow(w, SW_SHOW);
    return w;
}

/* ================================================================ Find what works */

static volatile LONG finder_running, finder_cancel;
static finder_result_t finder_res;
static char finder_sites_buf[1024];
static const char *finder_sites[FINDER_MAX_SITES];
static int finder_nsites;

static void finder_row_cb(void *ctx, const finder_row_t *row, int done, int total)
{
    finder_row_t *copy = malloc(sizeof *copy);
    if (!copy)
        return;
    *copy = *row;
    if (!g_finder || !PostMessageW(g_finder, WM_APP_FINDER_ROW, MAKEWPARAM(done, total), (LPARAM)copy))
        free(copy);
}

static DWORD WINAPI finder_thread(LPVOID p)
{
    finder_run(finder_sites, finder_nsites, &finder_res, finder_row_cb, NULL, &finder_cancel);
    InterlockedExchange(&finder_running, 0);
    if (g_finder)
        PostMessageW(g_finder, WM_APP_FINDER_DONE, 0, 0);
    return 0;
}

static void finder_start(HWND w)
{
    if (finder_running)
        return;
    wchar_t t[1024];
    GetDlgItemTextW(w, ID_F_SITES, t, 1024);
    wide_to_utf8(t, finder_sites_buf, sizeof finder_sites_buf);
    str_copy(S.sites, finder_sites_buf, sizeof S.sites);
    settings_save(&S);
    finder_nsites = 0;
    char *save = NULL;
    for (char *s = strtok_s(finder_sites_buf, ", ;\r\n", &save); s && finder_nsites < FINDER_MAX_SITES; s = strtok_s(NULL, ", ;\r\n", &save)) {
        char *h = s;
        if (!strncmp(h, "https://", 8)) h += 8;
        else if (!strncmp(h, "http://", 7)) h += 7;
        h[strcspn(h, "/")] = 0;
        if (*h)
            finder_sites[finder_nsites++] = h;
    }
    if (!finder_nsites)
        return;
    /* the list knows the sites before the first row arrives */
    finder_res.nsites = finder_nsites;
    for (int i = 0; i < finder_nsites; i++)
        str_copy(finder_res.sites[i], finder_sites[i], sizeof finder_res.sites[i]);
    memset(finder_res.unreachable, 0, sizeof finder_res.unreachable);
    ListView_DeleteAllItems(GetDlgItem(w, ID_F_LIST));
    SetDlgItemTextW(w, ID_F_RESULT, L"");
    EnableWindow(GetDlgItem(w, ID_F_USE), FALSE);
    EnableWindow(GetDlgItem(w, ID_F_START), FALSE);
    wchar_t msg[200];
    _snwprintf(msg, 200, L"Testing %d sites without Unfilter\x2026", finder_nsites);
    SetDlgItemTextW(w, ID_F_PROGRESS, msg);
    finder_cancel = 0;
    finder_running = 1;
    HANDLE h = CreateThread(NULL, 0, finder_thread, NULL, 0, NULL);
    if (h)
        CloseHandle(h);
    else
        finder_running = 0;
}

static void finder_add_row(HWND w, const finder_row_t *row, int done, int total)
{
    HWND lv = GetDlgItem(w, ID_F_LIST);
    wchar_t name[128], score[32], fails[600];
    if (row->preset < 0)
        wcscpy(name, L"Without Unfilter");
    else
        utf8_to_wide(preset_at(row->preset)->name, name, 128);
    int reach = 0;
    for (int i = 0; i < finder_res.nsites; i++)
        reach += !finder_res.unreachable[i];
    _snwprintf(score, 32, L"%d / %d", row->score, reach);
    fails[0] = 0;
    for (int i = 0; i < finder_res.nsites; i++)
        if (!row->ok[i] && !finder_res.unreachable[i]) {
            wchar_t s[128];
            utf8_to_wide(finder_res.sites[i], s, 128);
            if (fails[0])
                wcsncat(fails, L", ", 599 - wcslen(fails));
            wcsncat(fails, s, 599 - wcslen(fails));
        }
    lv_row(lv, ListView_GetItemCount(lv), name, score, fails[0] ? fails : L"\x2014");
    wchar_t msg[200];
    if (done < total) {
        const preset_t *next = preset_at(done - 1);
        wchar_t nn[128] = L"";
        if (next)
            utf8_to_wide(next->name, nn, 128);
        _snwprintf(msg, 200, L"Tested %d of %d methods. Now: %ls\x2026", done, total, nn);
    } else {
        _snwprintf(msg, 200, L"Tested all %d methods.", total);
    }
    SetDlgItemTextW(w, ID_F_PROGRESS, msg);
}

static void finder_show_result(HWND w)
{
    finder_result_t *r = &finder_res;
    wchar_t out[1500] = L"", line[400];
    for (int i = 0; i < r->nsites; i++)
        if (r->unreachable[i]) {
            wchar_t s[128];
            utf8_to_wide(r->sites[i], s, 128);
            _snwprintf(line, 400, L"%ls is blocked by IP address: no packet trick can open it. ", s);
            wcsncat(out, line, 1499 - wcslen(out));
        }
    if (r->best >= 0) {
        wchar_t n[128];
        utf8_to_wide(preset_at(r->rows[r->best].preset)->name, n, 128);
        _snwprintf(line, 400, L"Best: %ls, which opens %d of %d reachable sites (%d without Unfilter).", n, r->rows[r->best].score,
                   r->nreachable, r->baseline.score);
        EnableWindow(GetDlgItem(w, ID_F_USE), TRUE);
    } else if (r->baseline.score == r->nreachable) {
        _snwprintf(line, 400, L"Nothing on this list is blocked by name on this network right now, so every method works. "
                              L"Keep the recommended one; auto mode adapts when filters change.");
    } else {
        _snwprintf(line, 400, L"No method opens more of these sites than going without Unfilter.");
    }
    wcsncat(out, line, 1499 - wcslen(out));
    SetDlgItemTextW(w, ID_F_RESULT, out);
    EnableWindow(GetDlgItem(w, ID_F_START), TRUE);
}

static void layout_finder(HWND w)
{
    RECT rc;
    GetClientRect(w, &rc);
    int W = MulDiv(rc.right, 96, g_dpi), H = MulDiv(rc.bottom, 96, g_dpi), M = 16;
    place(w, ID_F_SITES_L, M, 12, W - 2 * M, 20);
    place(w, ID_F_SITES, M, 34, W - 2 * M - 96, 26);
    place(w, ID_F_START, W - M - 88, 33, 88, 28);
    place(w, ID_F_PROGRESS, M, 70, W - 2 * M, 20);
    place(w, ID_F_LIST, M, 94, W - 2 * M, H - 94 - 110);
    place(w, ID_F_RESULT, M, H - 106, W - 2 * M, 60);
    place(w, ID_F_USE, W - M - 160, H - 42, 160, 30);
}

static LRESULT CALLBACK finder_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: {
        mk(w, L"STATIC", L"Sites to test (comma separated)", SS_LEFT, ID_F_SITES_L, f_bold);
        HWND e = mk(w, WC_EDITW, L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ID_F_SITES, f_ui);
        set_text_a(w, ID_F_SITES, S.sites);
        (void)e;
        mk(w, L"BUTTON", L"Start", BS_DEFPUSHBUTTON | WS_TABSTOP, ID_F_START, f_ui);
        mk(w, L"STATIC", L"Each method is tried on every site, with a real encrypted connection.", SS_LEFT, ID_F_PROGRESS, f_ui);
        HWND lv = lv_create(w, ID_F_LIST);
        lv_col(lv, 0, L"Method", 210);
        lv_col(lv, 1, L"Opens", 70);
        lv_col(lv, 2, L"Doesn't open", 330);
        mk(w, L"STATIC", L"", SS_LEFT, ID_F_RESULT, f_ui);
        mk(w, L"BUTTON", L"Use the best method", BS_PUSHBUTTON | WS_TABSTOP | WS_DISABLED, ID_F_USE, f_ui);
        return 0;
    }
    case WM_SIZE:
        layout_finder(w);
        return 0;
    case WM_GETMINMAXINFO:
        ((MINMAXINFO *)lp)->ptMinTrackSize.x = SC(520);
        ((MINMAXINFO *)lp)->ptMinTrackSize.y = SC(420);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == ID_F_START)
            finder_start(w);
        else if (LOWORD(wp) == ID_F_USE && finder_res.best >= 0) {
            str_copy(S.preset, preset_at(finder_res.rows[finder_res.best].preset)->id, sizeof S.preset);
            apply_method();
            fill_method_combo(g_main);
            update_blurb(g_main);
            layout_main(g_main);
            SetDlgItemTextW(w, ID_F_PROGRESS, L"Done: Unfilter now uses this method.");
        }
        return 0;
    case WM_APP_FINDER_ROW: {
        finder_row_t *row = (finder_row_t *)lp;
        finder_add_row(w, row, LOWORD(wp), HIWORD(wp));
        free(row);
        return 0;
    }
    case WM_APP_FINDER_DONE:
        finder_show_result(w);
        return 0;
    case WM_CTLCOLORSTATIC:
        SetBkMode((HDC)wp, TRANSPARENT);
        SetTextColor((HDC)wp, GetDlgCtrlID((HWND)lp) == ID_F_PROGRESS ? C_MUTED : C_TEXT);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_CLOSE:
        if (finder_running)
            finder_cancel = 1;
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        g_finder = NULL;
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static void open_finder(void)
{
    if (g_finder) {
        SetForegroundWindow(g_finder);
        return;
    }
    g_finder = make_tool_window(L"UnfilterFinder", L"Find what works", 660, 520);
    layout_finder(g_finder);
}

/* ================================================================ site rules */

static rule_t *rules_buf;
static int rules_n;
static learned_t *learned_buf;
static int learned_n;

static void rules_fill(HWND w)
{
    HWND lv = GetDlgItem(w, ID_R_LIST);
    ListView_DeleteAllItems(lv);
    free(rules_buf);
    rules_buf = calloc(1024, sizeof *rules_buf);
    rules_n = rules_buf ? rules_get(rules_buf, 1024) : 0;
    for (int i = 0; i < rules_n; i++) {
        wchar_t s[256], v[300];
        char d[300];
        utf8_to_wide(rules_buf[i].site, s, 256);
        rules_describe_value(rules_buf[i].value, d, sizeof d);
        utf8_to_wide(d, v, 300);
        lv_row(lv, i, s, v, NULL);
    }
    lv = GetDlgItem(w, ID_R_LEARN);
    ListView_DeleteAllItems(lv);
    free(learned_buf);
    int cap = automem_count() + 16;
    learned_buf = calloc((size_t)cap, sizeof *learned_buf);
    learned_n = learned_buf ? automem_list(learned_buf, cap) : 0;
    for (int i = 0; i < learned_n; i++) {
        wchar_t s[256], v[300];
        char d[300], val[300];
        rules_value_for(&learned_buf[i].s, val, sizeof val);
        rules_describe_value(val, d, sizeof d);
        utf8_to_wide(learned_buf[i].site, s, 256);
        utf8_to_wide(d, v, 300);
        lv_row(lv, i, s, v, NULL);
    }
    ui_refresh();
}

static void rules_store(void)
{
    rules_set(rules_buf, rules_n);
    rules_save_file();
}

static void rules_add(HWND w)
{
    wchar_t ws[256];
    char site[256], norm[256];
    GetDlgItemTextW(w, ID_R_SITE, ws, 256);
    wide_to_utf8(ws, site, sizeof site);
    rules_normalize(site, norm, sizeof norm);
    if (!norm[0] || !strchr(norm, '.')) {
        MessageBoxW(w, L"Type a site such as youtube.com. The rule covers its subdomains too.", L"Site rules", MB_ICONINFORMATION);
        return;
    }
    int sel = (int)SendDlgItemMessageW(w, ID_R_METHOD, CB_GETCURSEL, 0, 0);
    char value[300];
    if (sel <= 0)
        str_copy(value, RULE_DIRECT, sizeof value);
    else if (sel <= preset_count())
        str_copy(value, preset_at(sel - 1)->id, sizeof value);
    else
        str_copy(value, "custom", sizeof value);
    rule_t *all = calloc((size_t)rules_n + 1, sizeof *all);
    if (!all)
        return;
    memcpy(all, rules_buf, sizeof *all * (size_t)rules_n);
    str_copy(all[rules_n].site, norm, sizeof all[rules_n].site);
    str_copy(all[rules_n].value, value, sizeof all[rules_n].value);
    rules_set(all, rules_n + 1);
    free(all);
    rules_save_file();
    SetDlgItemTextW(w, ID_R_SITE, L"");
    rules_fill(w);
}

static void layout_rules(HWND w)
{
    RECT rc;
    GetClientRect(w, &rc);
    int W = MulDiv(rc.right, 96, g_dpi), H = MulDiv(rc.bottom, 96, g_dpi), M = 16;
    int half = (H - 12 - 150) / 2;
    int y = 12;
    place(w, ID_R_LIST_L, M, y, W - 2 * M, 20); y += 22;
    place(w, ID_R_HINT, M, y, W - 2 * M, 18); y += 22;
    place(w, ID_R_LIST, M, y, W - 2 * M, half); y += half + 8;
    int sw = W - 2 * M - 220 - 8 - 70 - 8 - 80;
    place(w, ID_R_SITE, M, y, sw, 26);
    place(w, ID_R_METHOD, M + sw + 8, y, 220, 300);
    place(w, ID_R_ADD, M + sw + 8 + 228, y - 1, 70, 28);
    place(w, ID_R_REMOVE, W - M - 80, y - 1, 80, 28); y += 42;
    place(w, ID_R_LEARN_L, M, y, W - 2 * M, 20); y += 24;
    place(w, ID_R_LEARN, M, y, W - 2 * M, H - y - 50);
    int by = H - 40;
    place(w, ID_R_PIN, M, by, 110, 28);
    place(w, ID_R_FORGET, M + 118, by, 90, 28);
    place(w, ID_R_FORGET_ALL, M + 216, by, 100, 28);
}

static LRESULT CALLBACK rules_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: {
        mk(w, L"STATIC", L"Pinned sites", SS_LEFT, ID_R_LIST_L, f_bold);
        mk(w, L"STATIC", L"A pinned site and its subdomains always use one method and skip auto mode.", SS_LEFT, ID_R_HINT, f_small);
        HWND lv = lv_create(w, ID_R_LIST);
        lv_col(lv, 0, L"Site", 240);
        lv_col(lv, 1, L"Method", 300);
        HWND e = mk(w, WC_EDITW, L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ID_R_SITE, f_ui);
        SendMessageW(e, EM_SETCUEBANNER, TRUE, (LPARAM)L"site, e.g. youtube.com");
        HWND c = mk(w, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, ID_R_METHOD, f_ui);
        SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"No tricks (direct)");
        for (int i = 0; i < preset_count(); i++) {
            wchar_t n[128];
            utf8_to_wide(preset_at(i)->name, n, 128);
            SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)n);
        }
        if (S.custom[0])
            SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"Custom method");
        SendMessageW(c, CB_SETCURSEL, (WPARAM)(preset_index(DEFAULT_PRESET) + 1), 0);
        mk(w, L"BUTTON", L"Add", BS_PUSHBUTTON | WS_TABSTOP, ID_R_ADD, f_ui);
        mk(w, L"BUTTON", L"Remove", BS_PUSHBUTTON | WS_TABSTOP, ID_R_REMOVE, f_ui);
        mk(w, L"STATIC", L"Learned by auto mode", SS_LEFT, ID_R_LEARN_L, f_bold);
        lv = lv_create(w, ID_R_LEARN);
        lv_col(lv, 0, L"Site", 240);
        lv_col(lv, 1, L"Method that worked", 300);
        mk(w, L"BUTTON", L"Pin this method", BS_PUSHBUTTON | WS_TABSTOP, ID_R_PIN, f_ui);
        mk(w, L"BUTTON", L"Forget", BS_PUSHBUTTON | WS_TABSTOP, ID_R_FORGET, f_ui);
        mk(w, L"BUTTON", L"Forget all", BS_PUSHBUTTON | WS_TABSTOP, ID_R_FORGET_ALL, f_ui);
        rules_fill(w);
        return 0;
    }
    case WM_SIZE:
        layout_rules(w);
        return 0;
    case WM_GETMINMAXINFO:
        ((MINMAXINFO *)lp)->ptMinTrackSize.x = SC(560);
        ((MINMAXINFO *)lp)->ptMinTrackSize.y = SC(480);
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_R_ADD:
            rules_add(w);
            break;
        case ID_R_REMOVE: {
            int i = lv_selected(GetDlgItem(w, ID_R_LIST));
            if (i >= 0 && i < rules_n) {
                memmove(&rules_buf[i], &rules_buf[i + 1], sizeof *rules_buf * (size_t)(rules_n - i - 1));
                rules_n--;
                rules_store();
                rules_fill(w);
            }
            break;
        }
        case ID_R_PIN: {
            int i = lv_selected(GetDlgItem(w, ID_R_LEARN));
            if (i >= 0 && i < learned_n) {
                rule_t *all = calloc((size_t)rules_n + 1, sizeof *all);
                if (all) {
                    memcpy(all, rules_buf, sizeof *all * (size_t)rules_n);
                    str_copy(all[rules_n].site, learned_buf[i].site, sizeof all[rules_n].site);
                    rules_value_for(&learned_buf[i].s, all[rules_n].value, sizeof all[rules_n].value);
                    rules_set(all, rules_n + 1);
                    free(all);
                    rules_save_file();
                    automem_forget(learned_buf[i].site);
                    learned_save_file();
                    rules_fill(w);
                }
            }
            break;
        }
        case ID_R_FORGET: {
            int i = lv_selected(GetDlgItem(w, ID_R_LEARN));
            if (i >= 0 && i < learned_n) {
                automem_forget(learned_buf[i].site);
                learned_save_file();
                rules_fill(w);
            }
            break;
        }
        case ID_R_FORGET_ALL:
            if (learned_n && MessageBoxW(w, L"Forget everything auto mode has learned?", L"Site rules", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                automem_clear();
                learned_save_file();
                rules_fill(w);
            }
            break;
        }
        return 0;
    case WM_CTLCOLORSTATIC:
        SetBkMode((HDC)wp, TRANSPARENT);
        SetTextColor((HDC)wp, GetDlgCtrlID((HWND)lp) == ID_R_HINT ? C_MUTED : C_TEXT);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_CLOSE:
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        g_rules = NULL;
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static void open_rules(void)
{
    if (g_rules) {
        SetForegroundWindow(g_rules);
        return;
    }
    g_rules = make_tool_window(L"UnfilterRules", L"Site rules", 620, 560);
    layout_rules(g_rules);
}

/* ================================================================ log */

static LONG log_seen = -1;
static char *log_buf;

static void log_refresh(HWND w)
{
    if (log_version() == log_seen)
        return;
    log_seen = log_version();
    if (!log_buf)
        log_buf = malloc(256 * 1024);
    if (!log_buf)
        return;
    log_snapshot(log_buf, 256 * 1024);
    int n = MultiByteToWideChar(CP_UTF8, 0, log_buf, -1, NULL, 0);
    wchar_t *wt = malloc(sizeof(wchar_t) * (size_t)n);
    if (!wt)
        return;
    MultiByteToWideChar(CP_UTF8, 0, log_buf, -1, wt, n);
    HWND e = GetDlgItem(w, ID_L_TEXT);
    SetWindowTextW(e, wt);
    free(wt);
    SendMessageW(e, EM_SETSEL, (WPARAM)-1, -1);
    SendMessageW(e, EM_SCROLLCARET, 0, 0);
}

static void layout_log(HWND w)
{
    RECT rc;
    GetClientRect(w, &rc);
    int W = MulDiv(rc.right, 96, g_dpi), H = MulDiv(rc.bottom, 96, g_dpi), M = 12;
    place(w, ID_L_TEXT, M, M, W - 2 * M, H - 2 * M - 40);
    place(w, ID_L_VERBOSE, M, H - M - 30, 260, 26);
    place(w, ID_L_COPY, W - M - 90, H - M - 30, 90, 28);
}

static LRESULT CALLBACK log_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE:
        mk(w, WC_EDITW, L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_HSCROLL | WS_BORDER, ID_L_TEXT, f_mono);
        SendDlgItemMessageW(w, ID_L_TEXT, EM_SETLIMITTEXT, 0, 0);
        mk(w, L"BUTTON", L"Log every connection", BS_AUTOCHECKBOX | WS_TABSTOP, ID_L_VERBOSE, f_ui);
        CheckDlgButton(w, ID_L_VERBOSE, g_log_level >= 2 ? BST_CHECKED : BST_UNCHECKED);
        mk(w, L"BUTTON", L"Copy all", BS_PUSHBUTTON | WS_TABSTOP, ID_L_COPY, f_ui);
        log_seen = -1;
        log_refresh(w);
        SetTimer(w, 2, 700, NULL);
        return 0;
    case WM_SIZE:
        layout_log(w);
        return 0;
    case WM_TIMER:
        log_refresh(w);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == ID_L_VERBOSE) {
            S.verbose = IsDlgButtonChecked(w, ID_L_VERBOSE) == BST_CHECKED;
            g_log_level = S.verbose ? 2 : 1;
            settings_save(&S);
        } else if (LOWORD(wp) == ID_L_COPY) {
            HWND e = GetDlgItem(w, ID_L_TEXT);
            SendMessageW(e, EM_SETSEL, 0, -1);
            SendMessageW(e, WM_COPY, 0, 0);
        }
        return 0;
    case WM_CTLCOLORSTATIC:
        if (GetDlgCtrlID((HWND)lp) == ID_L_TEXT) {
            SetBkColor((HDC)wp, GetSysColor(COLOR_WINDOW));
            return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
        }
        SetBkMode((HDC)wp, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_CLOSE:
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        g_logw = NULL;
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static void open_log(void)
{
    if (g_logw) {
        SetForegroundWindow(g_logw);
        return;
    }
    g_logw = make_tool_window(L"UnfilterLog", L"Unfilter log", 760, 460);
    layout_log(g_logw);
}

/* ================================================================ start */

static void register_class(const wchar_t *name, WNDPROC proc)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = g_inst;
    wc.hIcon = ico_app;
    wc.hIconSm = ico_app_sm;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = name;
    RegisterClassExW(&wc);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmd, int show)
{
    g_inst = inst;
    HANDLE single = CreateMutexW(NULL, TRUE, L"Local\\Unfilter.Windows");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(L"UnfilterMain", NULL);
        if (other)
            PostMessageW(other, WM_APP_SHOW, 0, 0);
        return 0;
    }
    bool tray = cmd && wcsstr(cmd, L"--tray");

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    log_init();
    presets_init();
    dns_init();
    settings_load(&S);
    g_log_level = S.verbose ? 2 : 1;
    state_load();
    saved_changes = automem_changes;
    dns_set_mode(S.dns);
    sysproxy_recover();
    ulog("Unfilter %s for Windows started", UNF_VERSION);

    INITCOMMONCONTROLSEX icc = {sizeof icc, ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);
    ico_app = LoadIconW(inst, MAKEINTRESOURCEW(1));
    ico_app_sm = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    ico_on = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(2), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    ico_off = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(3), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    msg_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    register_class(L"UnfilterMain", main_proc);
    register_class(L"UnfilterFinder", finder_proc);
    register_class(L"UnfilterRules", rules_proc);
    register_class(L"UnfilterLog", log_proc);

    HWND w = CreateWindowExW(WS_EX_CONTROLPARENT, L"UnfilterMain", L"Unfilter", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                             CW_USEDEFAULT, CW_USEDEFAULT, 400, 600, NULL, NULL, inst, NULL);
    if (!w)
        return 1;
    BOOL round = 2; /* DWMWCP_ROUND on Windows 11 */
    DwmSetWindowAttribute(w, 33, &round, sizeof round);
    if (S.on_at_start)
        turn_on();
    if (!tray) {
        ShowWindow(w, show);
        UpdateWindow(w);
    }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        HWND root = GetAncestor(msg.hwnd, GA_ROOT);
        if (root && IsDialogMessageW(root, &msg))
            continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    turn_off();
    learned_save_file();
    if (single)
        CloseHandle(single);
    return 0;
}
