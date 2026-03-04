#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "../third_party/minhook/include/MinHook.h"
#include "../third_party/stormlib/src/StormLib.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define STB_IMAGE_WRITE_IMPLEMENTATION
#define STBI_MSC_SECURE_CRT
#include "../third_party/stb/stb_image_write.h"

#pragma comment(lib, "ws2_32.lib")

#define MAX_CLIENTS 64
#define MAX_PATH_BUF 1024
#define MAX_PAYLOAD 32768
#define CLIENT_TIMEOUT_MS 10000
#define ASSET_TCP_PORT_DEFAULT 38443
#define MAX_TCP_CLIENTS 6
#define MAX_TCP_RECV 8192
#define MAX_TCP_JSON 131072
#define MAX_MPQ_READ (8 * 1024 * 1024)
#define MAX_WORLD_ZONES 1024
#define MAX_ASSET_JOBS 128
#define PIPBOY_BUILD_TAG "mpq-asset-async-20260304b"

#define WOW_ADDR_BOOTSTRAP_INIT      0x00490250
#define WOW_ADDR_BOOTSTRAP_RELOAD    0x004908C0
#define WOW_ADDR_REGISTER_LUA_CFUNC  0x00704120
#define WOW_ADDR_LUA_ISNUMBER        0x006F34D0
#define WOW_ADDR_LUA_ISSTRING        0x006F3510
#define WOW_ADDR_LUA_TOINTEGER       0x006F3620
#define WOW_ADDR_LUA_TOSTRING        0x006F3690
#define WOW_ADDR_LUA_PUSHNIL         0x006F37F0
#define WOW_ADDR_LUA_PUSHSTRING      0x006F3890
#define WOW_ADDR_LUA_ERROR           0x006F4940

typedef struct {
  struct sockaddr_in addr;
  DWORD last_seen_ms;
  int active;
} Client;

typedef void (__fastcall *wow_register_lua_cfunc_t)(const char* name, void* fn);
typedef void (__cdecl *wow_bootstrap_init_t)(void);

typedef int (__fastcall *wow_lua_isnumber_t)(void* L, int idx);
typedef int (__fastcall *wow_lua_isstring_t)(void* L, int idx);
typedef int (__fastcall *wow_lua_tointeger_t)(void* L, int idx);
typedef const char* (__fastcall *wow_lua_tostring_t)(void* L, int idx);
typedef void (__fastcall *wow_lua_pushnil_t)(void* L);
typedef void (__fastcall *wow_lua_pushstring_t)(void* L, const char* s);
typedef void (__cdecl *wow_lua_error_t)(void* L, const char* usage);

static volatile LONG g_running = 0;
static HANDLE g_worker = NULL;
static SOCKET g_sock = INVALID_SOCKET;
static SOCKET g_asset_listen_sock = INVALID_SOCKET;
static HANDLE g_mpq_archive = NULL;
static HANDLE g_mpq_icons_archive = NULL;

static CRITICAL_SECTION g_lock;
static LONG g_lock_ready = 0;

static Client g_clients[MAX_CLIENTS];
static char g_game_dir[MAX_PATH_BUF];

static char g_bind_ip[64] = "0.0.0.0";
static int g_bind_port = 38442;
static int g_enabled = 1;
static DWORD g_last_prune_ms = 0;
static int g_asset_port = ASSET_TCP_PORT_DEFAULT;

typedef struct {
  SOCKET sock;
  int active;
  char recv_buf[MAX_TCP_RECV];
  int recv_len;
  uint32_t generation;
} AssetClient;

static AssetClient g_asset_clients[MAX_TCP_CLIENTS];

typedef struct {
  int used;
  int slot;
  uint32_t generation;
  char line[MAX_TCP_RECV];
} AssetJob;

static AssetJob g_asset_jobs[MAX_ASSET_JOBS];
static int g_asset_job_head = 0;
static int g_asset_job_tail = 0;
static int g_asset_job_count = 0;
static HANDLE g_asset_job_event = NULL;
static HANDLE g_asset_worker = NULL;
static volatile LONG g_asset_worker_running = 0;

static int g_lua_registered = 0;
static int g_hook_installed = 0;
static int g_hook_reload_installed = 0;
static void* g_orig_bootstrap_init = NULL;
static void* g_orig_bootstrap_reload = NULL;
static DWORD g_last_register_log_ms = 0;
static DWORD g_last_hotkey_fail_log_ms = 0;

static char g_ime_payload[MAX_PAYLOAD];
static int g_ime_payload_len = 0;
static char g_item_use_payload[256];
static int g_item_use_payload_len = 0;

static void log_line(const char* line);
static int install_hook_minhook(void);
static void uninstall_hook_minhook(void);
static void __cdecl hook_bootstrap_init(void);
static void __cdecl hook_bootstrap_reload(void);
static void register_lua_functions(void);
static void process_asset_tcp_locked(void);
static int open_mpq_archive_locked(void);
static int open_mpq_icons_archive_locked(void);
static void close_mpq_archive_locked(void);
static int read_mpq_file_locked(const char* mpq_path, unsigned char** out_buf, size_t* out_size);
static int read_mpq_icon_file_locked(const char* mpq_path, unsigned char** out_buf, size_t* out_size);
static int enqueue_asset_job_locked(int slot, uint32_t generation, const char* line);
static int dequeue_asset_job_locked(AssetJob* out_job);
static void clear_asset_jobs_locked(void);
static DWORD WINAPI asset_worker_thread(LPVOID unused);

static void lock_state(void) {
  if (InterlockedCompareExchange(&g_lock_ready, 1, 1) == 1) {
    EnterCriticalSection(&g_lock);
  }
}

static void unlock_state(void) {
  if (InterlockedCompareExchange(&g_lock_ready, 1, 1) == 1) {
    LeaveCriticalSection(&g_lock);
  }
}

static size_t bounded_strlen(const char* s, size_t cap) {
  size_t n = 0;
  if (!s) return 0;
  while (n < cap && s[n] != '\0') {
    ++n;
  }
  return n;
}

static int lua_is_number(void* L, int idx) {
  wow_lua_isnumber_t fn = (wow_lua_isnumber_t)(uintptr_t)WOW_ADDR_LUA_ISNUMBER;
  return fn(L, idx) ? 1 : 0;
}

static int lua_is_string(void* L, int idx) {
  wow_lua_isstring_t fn = (wow_lua_isstring_t)(uintptr_t)WOW_ADDR_LUA_ISSTRING;
  return fn(L, idx) ? 1 : 0;
}

static int lua_to_integer(void* L, int idx) {
  wow_lua_tointeger_t fn = (wow_lua_tointeger_t)(uintptr_t)WOW_ADDR_LUA_TOINTEGER;
  return fn(L, idx);
}

static const char* lua_to_string(void* L, int idx) {
  wow_lua_tostring_t fn = (wow_lua_tostring_t)(uintptr_t)WOW_ADDR_LUA_TOSTRING;
  return fn(L, idx);
}

static void lua_push_nil(void* L) {
  wow_lua_pushnil_t fn = (wow_lua_pushnil_t)(uintptr_t)WOW_ADDR_LUA_PUSHNIL;
  fn(L);
}

static void lua_push_string(void* L, const char* s) {
  wow_lua_pushstring_t fn = (wow_lua_pushstring_t)(uintptr_t)WOW_ADDR_LUA_PUSHSTRING;
  fn(L, s ? s : "");
}

static void lua_error_usage(void* L, const char* usage) {
  wow_lua_error_t fn = (wow_lua_error_t)(uintptr_t)WOW_ADDR_LUA_ERROR;
  fn(L, usage ? usage : "invalid arguments");
}

static int lua_return_ok(void* L, int ok) {
  if (ok) {
    lua_push_string(L, "1");
  } else {
    lua_push_nil(L);
  }
  return 1;
}

typedef struct {
  DWORD pid;
  HWND hwnd;
} EnumWindowCtx;

static BOOL CALLBACK enum_windows_for_process(HWND hwnd, LPARAM lparam) {
  EnumWindowCtx* ctx = (EnumWindowCtx*)lparam;
  DWORD pid = 0;
  char cls[128];
  if (!ctx) return FALSE;
  GetWindowThreadProcessId(hwnd, &pid);
  if (pid != ctx->pid) return TRUE;
  if (!IsWindowVisible(hwnd)) return TRUE;
  if (GetWindow(hwnd, GW_OWNER) != NULL) return TRUE;

  cls[0] = '\0';
  GetClassNameA(hwnd, cls, sizeof(cls) - 1);
  cls[sizeof(cls) - 1] = '\0';
  if (_strnicmp(cls, "GxWindowClass", 13) == 0) {
    ctx->hwnd = hwnd;
    return FALSE;
  }
  if (!ctx->hwnd) {
    ctx->hwnd = hwnd;
  }
  return TRUE;
}

static HWND find_wow_window(void) {
  EnumWindowCtx ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.pid = GetCurrentProcessId();
  EnumWindows(enum_windows_for_process, (LPARAM)&ctx);
  return ctx.hwnd;
}

static int trigger_hotkey_vk(int vk) {
  INPUT in[2];
  UINT sent;
  UINT scan;
  HWND hwnd;
  LPARAM down_lp;
  LPARAM up_lp;
  if (vk <= 0 || vk > 255) return 0;

  scan = MapVirtualKeyA((UINT)vk, MAPVK_VK_TO_VSC);
  hwnd = find_wow_window();
  down_lp = 1 | (((LPARAM)scan) << 16);
  up_lp = down_lp | (1L << 30) | (1L << 31);

  if (hwnd) {
    BOOL down_ok = PostMessageA(hwnd, WM_KEYDOWN, (WPARAM)vk, down_lp);
    BOOL up_ok = PostMessageA(hwnd, WM_KEYUP, (WPARAM)vk, up_lp);
    if (down_ok && up_ok) {
      return 1;
    }
  }

  memset(in, 0, sizeof(in));
  in[0].type = INPUT_KEYBOARD;
  in[0].ki.wVk = (WORD)vk;
  in[0].ki.wScan = (WORD)scan;
  in[1].type = INPUT_KEYBOARD;
  in[1].ki.wVk = (WORD)vk;
  in[1].ki.wScan = (WORD)scan;
  in[1].ki.dwFlags = KEYEVENTF_KEYUP;
  sent = SendInput(2, in, sizeof(INPUT));
  return sent == 2 ? 1 : 0;
}

static void log_line(const char* line) {
  char path[MAX_PATH_BUF];
  FILE* f;
  SYSTEMTIME st;

  if (!line || !g_game_dir[0]) return;
  _snprintf(path, sizeof(path) - 1, "%s\\Logs\\PipBoyBridge.log", g_game_dir);
  path[sizeof(path) - 1] = '\0';

  f = fopen(path, "a");
  if (!f) return;

  GetLocalTime(&st);
  fprintf(f, "[%04d-%02d-%02d %02d:%02d:%02d] %s\n",
          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, line);
  fclose(f);
}

static void init_paths(void) {
  char exe_path[MAX_PATH_BUF];
  char* slash;
  DWORD n = GetModuleFileNameA(NULL, exe_path, sizeof(exe_path) - 1);
  if (n == 0 || n >= sizeof(exe_path)) {
    return;
  }
  exe_path[n] = '\0';
  slash = strrchr(exe_path, '\\');
  if (!slash) slash = strrchr(exe_path, '/');
  if (slash) *slash = '\0';

  _snprintf(g_game_dir, sizeof(g_game_dir) - 1, "%s", exe_path);
  g_game_dir[sizeof(g_game_dir) - 1] = '\0';
}

static int json_get_int(const char* s, const char* key, int* out) {
  char needle[128];
  char* p;
  long v;
  if (!s || !key || !out) return 0;
  _snprintf(needle, sizeof(needle) - 1, "\"%s\"", key);
  needle[sizeof(needle) - 1] = '\0';
  p = strstr((char*)s, needle);
  if (!p) return 0;
  p = strchr(p, ':');
  if (!p) return 0;
  ++p;
  while (*p == ' ' || *p == '\t') ++p;
  v = strtol(p, NULL, 10);
  *out = (int)v;
  return 1;
}

static int json_get_string(const char* s, const char* key, char* out, size_t out_cap) {
  char needle[128];
  char* p;
  char* q;
  size_t w = 0;
  if (!s || !key || !out || out_cap < 2) return 0;
  _snprintf(needle, sizeof(needle) - 1, "\"%s\"", key);
  needle[sizeof(needle) - 1] = '\0';
  p = strstr((char*)s, needle);
  if (!p) return 0;
  p = strchr(p, ':');
  if (!p) return 0;
  p = strchr(p, '"');
  if (!p) return 0;
  ++p;
  q = p;
  while (*q && !(*q == '"' && q[-1] != '\\')) ++q;
  if (!*q) return 0;
  while (p < q && w + 1 < out_cap) {
    char c = *p++;
    if (c == '\\' && p < q) {
      char e = *p++;
      switch (e) {
        case '\\': c = '\\'; break;
        case '"': c = '"'; break;
        case '/': c = '/'; break;
        case 'b': c = '\b'; break;
        case 'f': c = '\f'; break;
        case 'n': c = '\n'; break;
        case 'r': c = '\r'; break;
        case 't': c = '\t'; break;
        default:
          c = e;
          break;
      }
    }
    out[w++] = c;
  }
  out[w] = '\0';
  return 1;
}

static int json_str_append(char* out, size_t cap, size_t* used, const char* s) {
  const char* p = s ? s : "";
  if (!out || !used || cap == 0) return 0;
  while (*p) {
    unsigned char c = (unsigned char)*p;
    if (*used + 2 >= cap) return 0;
    if (c == '"' || c == '\\') {
      out[(*used)++] = '\\';
      out[(*used)++] = (char)c;
    } else if (c >= 0x20) {
      out[(*used)++] = (char)c;
    }
    ++p;
  }
  if (*used < cap) out[*used] = '\0';
  return 1;
}

static int json_raw_append(char* out, size_t cap, size_t* used, const char* s) {
  size_t len;
  if (!out || !used || cap == 0 || !s) return 0;
  len = strlen(s);
  if (*used + len >= cap) return 0;
  memcpy(out + *used, s, len);
  *used += len;
  out[*used] = '\0';
  return 1;
}

static int enqueue_asset_job_locked(int slot, uint32_t generation, const char* line) {
  AssetJob* job;
  size_t n;
  if (!line || !line[0]) return 0;
  if (g_asset_job_count >= MAX_ASSET_JOBS) return 0;
  job = &g_asset_jobs[g_asset_job_tail];
  n = bounded_strlen(line, sizeof(job->line) - 1);
  if (n == 0 || n >= sizeof(job->line) - 1) return 0;
  memset(job, 0, sizeof(*job));
  job->used = 1;
  job->slot = slot;
  job->generation = generation;
  memcpy(job->line, line, n);
  job->line[n] = '\0';
  g_asset_job_tail = (g_asset_job_tail + 1) % MAX_ASSET_JOBS;
  ++g_asset_job_count;
  if (g_asset_job_event) {
    SetEvent(g_asset_job_event);
  }
  return 1;
}

static int dequeue_asset_job_locked(AssetJob* out_job) {
  AssetJob* job;
  if (!out_job) return 0;
  if (g_asset_job_count <= 0) {
    if (g_asset_job_event) {
      ResetEvent(g_asset_job_event);
    }
    return 0;
  }
  job = &g_asset_jobs[g_asset_job_head];
  if (!job->used) {
    g_asset_job_head = (g_asset_job_head + 1) % MAX_ASSET_JOBS;
    --g_asset_job_count;
    return 0;
  }
  *out_job = *job;
  memset(job, 0, sizeof(*job));
  g_asset_job_head = (g_asset_job_head + 1) % MAX_ASSET_JOBS;
  --g_asset_job_count;
  if (g_asset_job_count <= 0 && g_asset_job_event) {
    ResetEvent(g_asset_job_event);
  }
  return 1;
}

static void clear_asset_jobs_locked(void) {
  memset(g_asset_jobs, 0, sizeof(g_asset_jobs));
  g_asset_job_head = 0;
  g_asset_job_tail = 0;
  g_asset_job_count = 0;
  if (g_asset_job_event) {
    ResetEvent(g_asset_job_event);
  }
}

static void close_asset_clients_locked(void) {
  int i;
  for (i = 0; i < MAX_TCP_CLIENTS; ++i) {
    if (g_asset_clients[i].active && g_asset_clients[i].sock != INVALID_SOCKET) {
      closesocket(g_asset_clients[i].sock);
    }
    g_asset_clients[i].sock = INVALID_SOCKET;
    g_asset_clients[i].active = 0;
    g_asset_clients[i].recv_len = 0;
    g_asset_clients[i].recv_buf[0] = '\0';
    ++g_asset_clients[i].generation;
  }
  clear_asset_jobs_locked();
}

static void close_asset_socket_locked(void) {
  close_asset_clients_locked();
  if (g_asset_listen_sock != INVALID_SOCKET) {
    closesocket(g_asset_listen_sock);
    g_asset_listen_sock = INVALID_SOCKET;
  }
}

static int open_asset_socket_locked(void) {
  SOCKET s;
  struct sockaddr_in bind_addr;
  u_long non_blocking = 1;
  BOOL yes = TRUE;
  unsigned long ip = INADDR_ANY;
  char msg[192];

  close_asset_socket_locked();

  s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) {
    log_line("asset socket() failed");
    return 0;
  }

  ioctlsocket(s, FIONBIO, &non_blocking);
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));

  if (strcmp(g_bind_ip, "0.0.0.0") != 0) {
    unsigned long x = inet_addr(g_bind_ip);
    if (x != INADDR_NONE) ip = x;
  }

  memset(&bind_addr, 0, sizeof(bind_addr));
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_port = htons((u_short)g_asset_port);
  bind_addr.sin_addr.s_addr = ip;

  if (bind(s, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) == SOCKET_ERROR) {
    closesocket(s);
    log_line("asset bind() failed");
    return 0;
  }
  if (listen(s, MAX_TCP_CLIENTS) == SOCKET_ERROR) {
    closesocket(s);
    log_line("asset listen() failed");
    return 0;
  }

  g_asset_listen_sock = s;
  _snprintf(msg, sizeof(msg) - 1, "asset TCP socket bound on %s:%d", g_bind_ip, g_asset_port);
  msg[sizeof(msg) - 1] = '\0';
  log_line(msg);
  return 1;
}

static int safe_rel_path(const char* s) {
  const char* p = s;
  if (!s) return 1;
  while (*p) {
    unsigned char c = (unsigned char)*p;
    if (c < 0x20) return 0;
    if (c == ':' || c == '*'
        || c == '?' || c == '"'
        || c == '<' || c == '>'
        || c == '|') return 0;
    ++p;
  }
  if (strstr(s, "..")) return 0;
  if (s[0] == '/' || s[0] == '\\') return 0;
  return 1;
}

static uint32_t read_u32le(const unsigned char* p) {
  return (uint32_t)p[0] |
         ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static int ends_with_icase(const char* s, const char* suffix) {
  size_t ls;
  size_t lf;
  if (!s || !suffix) return 0;
  ls = strlen(s);
  lf = strlen(suffix);
  if (lf > ls) return 0;
  return _stricmp(s + ls - lf, suffix) == 0;
}

static int starts_with_icase(const char* s, const char* prefix) {
  size_t i = 0;
  if (!s || !prefix) return 0;
  while (prefix[i]) {
    if (!s[i]) return 0;
    if (tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return 0;
    ++i;
  }
  return 1;
}

static int split_worldmap_rel(const char* rel_path, char* zone, size_t zone_cap, char* file, size_t file_cap) {
  char tmp[MAX_PATH_BUF];
  char* slash;
  size_t i;
  size_t len;
  if (!rel_path || !rel_path[0] || !zone || zone_cap < 2 || !file || file_cap < 2) return 0;
  if (!safe_rel_path(rel_path)) return 0;
  len = bounded_strlen(rel_path, sizeof(tmp) - 1);
  if (len == 0 || len >= sizeof(tmp) - 1) return 0;
  memcpy(tmp, rel_path, len);
  tmp[len] = '\0';
  for (i = 0; i < len; ++i) {
    if (tmp[i] == '/') tmp[i] = '\\';
  }
  slash = strchr(tmp, '\\');
  if (!slash || slash == tmp || !slash[1]) return 0;
  *slash = '\0';
  _snprintf(zone, zone_cap - 1, "%s", tmp);
  zone[zone_cap - 1] = '\0';
  _snprintf(file, file_cap - 1, "%s", slash + 1);
  file[file_cap - 1] = '\0';
  if (!zone[0] || !file[0]) return 0;
  return 1;
}

static int zone_exists_ci(const char zones[][MAX_PATH_BUF], int count, const char* zone) {
  int i;
  for (i = 0; i < count; ++i) {
    if (_stricmp(zones[i], zone) == 0) return 1;
  }
  return 0;
}

static int list_worldmap_entries_from_listfile(
  const char* rel_path,
  char entries[][MAX_PATH_BUF],
  int max_entries
) {
  static const char* prefix = "Interface\\WorldMap\\";
  unsigned char* raw = NULL;
  size_t raw_size = 0;
  const char* target_zone = NULL;
  int want_zone_files = 0;
  int count = 0;
  char zone_filter[MAX_PATH_BUF];
  char* cur;
  char* end;

  if (!entries || max_entries <= 0) return 0;
  if (!read_mpq_file_locked("(listfile)", &raw, &raw_size) || !raw || raw_size == 0) {
    if (raw) free(raw);
    return 0;
  }

  if (rel_path && rel_path[0]) {
    if (!safe_rel_path(rel_path) || strchr(rel_path, '\\') || strchr(rel_path, '/')) {
      free(raw);
      return 0;
    }
    _snprintf(zone_filter, sizeof(zone_filter) - 1, "%s", rel_path);
    zone_filter[sizeof(zone_filter) - 1] = '\0';
    target_zone = zone_filter;
    want_zone_files = 1;
  }

  raw[raw_size - 1] = '\n';
  cur = (char*)raw;
  end = (char*)raw + raw_size;
  while (cur < end && count < max_entries) {
    char* eol = (char*)memchr(cur, '\n', (size_t)(end - cur));
    char line[MAX_PATH_BUF];
    char* p;
    char* slash;
    const char* zone;
    const char* file;
    size_t n;
    size_t zlen;
    size_t flen;
    if (!eol) eol = end;
    n = (size_t)(eol - cur);
    if (n > 0 && cur[n - 1] == '\r') --n;
    if (n > 0 && n < sizeof(line) - 1) {
      memcpy(line, cur, n);
      line[n] = '\0';
      for (p = line; *p; ++p) {
        if (*p == '/') *p = '\\';
      }
      if (starts_with_icase(line, prefix)) {
        p = line + strlen(prefix);
        slash = strchr(p, '\\');
        if (slash && slash > p && slash[1]) {
          *slash = '\0';
          zone = p;
          zlen = (size_t)(slash - p);
          file = slash + 1;
          flen = strlen(file);
          if (zlen > 0 && zlen < MAX_PATH_BUF && flen > 4 && ends_with_icase(file, ".blp")) {
            if (want_zone_files) {
              char file_png[MAX_PATH_BUF];
              if (_stricmp(zone_filter, zone) == 0 && !strchr(file, '\\') && !strchr(file, '/')) {
                size_t i;
                memcpy(file_png, file, flen + 1);
                for (i = 0; i < flen; ++i) {
                  if (file_png[i] == '/') file_png[i] = '\\';
                }
                file_png[flen - 4] = '.';
                file_png[flen - 3] = 'p';
                file_png[flen - 2] = 'n';
                file_png[flen - 1] = 'g';
                if (!zone_exists_ci(entries, count, file_png)) {
                  _snprintf(entries[count], MAX_PATH_BUF - 1, "%s", file_png);
                  entries[count][MAX_PATH_BUF - 1] = '\0';
                  ++count;
                }
              }
            } else {
              char zone_entry[MAX_PATH_BUF];
              _snprintf(zone_entry, sizeof(zone_entry) - 1, "%.*s/", (int)zlen, zone);
              zone_entry[sizeof(zone_entry) - 1] = '\0';
              if (!zone_exists_ci(entries, count, zone_entry)) {
                _snprintf(entries[count], MAX_PATH_BUF - 1, "%s", zone_entry);
                entries[count][MAX_PATH_BUF - 1] = '\0';
                ++count;
              }
            }
          }
        }
      }
    }
    cur = (eol < end) ? (eol + 1) : end;
  }

  free(raw);
  return count;
}

static int open_mpq_archive_locked(void) {
  static const char* base_archives[] = {
    "patch.MPQ", "interface.MPQ", "texture.MPQ", "misc.MPQ",
    "terrain.MPQ", "wmo.MPQ", "model.MPQ", "base.MPQ"
  };
  static const char* patch_archives[] = {
    "patch-2.MPQ", "patch-3.mpq", "patch-4.mpq", "patch-5.mpq",
    "patch-6.mpq", "patch-7.mpq", "patch-8.mpq", "patch-9.mpq",
    "patch-Y.mpq", "patch-Z.mpq"
  };
  HANDLE h = NULL;
  char path[MAX_PATH_BUF];
  char data_dir[MAX_PATH_BUF];
  int i;

  if (g_mpq_archive != NULL) return 1;
  if (!g_game_dir[0]) return 0;

  _snprintf(data_dir, sizeof(data_dir) - 1, "%s\\Data", g_game_dir);
  data_dir[sizeof(data_dir) - 1] = '\0';

  for (i = 0; i < (int)(sizeof(base_archives) / sizeof(base_archives[0])); ++i) {
    DWORD attr;
    _snprintf(path, sizeof(path) - 1, "%s\\%s", data_dir, base_archives[i]);
    path[sizeof(path) - 1] = '\0';
    attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;
    if (SFileOpenArchive(path, 0, STREAM_FLAG_READ_ONLY, &h)) {
      break;
    }
  }

  if (h == NULL) {
    log_line("MPQ open failed: no base archive");
    return 0;
  }

  for (i = 0; i < (int)(sizeof(patch_archives) / sizeof(patch_archives[0])); ++i) {
    DWORD attr;
    _snprintf(path, sizeof(path) - 1, "%s\\%s", data_dir, patch_archives[i]);
    path[sizeof(path) - 1] = '\0';
    attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;
    (void)SFileOpenPatchArchive(h, path, "", 0);
  }

  g_mpq_archive = h;
  log_line("MPQ archive chain opened");
  return 1;
}

static int open_mpq_icons_archive_locked(void) {
  static const char* base_archives[] = {
    "interface.MPQ", "texture.MPQ", "misc.MPQ", "patch.MPQ",
    "terrain.MPQ", "wmo.MPQ", "model.MPQ", "base.MPQ"
  };
  static const char* patch_archives[] = {
    "patch-2.MPQ", "patch-3.mpq", "patch-4.mpq", "patch-5.mpq",
    "patch-6.mpq", "patch-7.mpq", "patch-8.mpq", "patch-9.mpq",
    "patch-Y.mpq", "patch-Z.mpq"
  };
  HANDLE h = NULL;
  char path[MAX_PATH_BUF];
  char data_dir[MAX_PATH_BUF];
  int i;

  if (g_mpq_icons_archive != NULL) return 1;
  if (!g_game_dir[0]) return 0;

  _snprintf(data_dir, sizeof(data_dir) - 1, "%s\\Data", g_game_dir);
  data_dir[sizeof(data_dir) - 1] = '\0';

  for (i = 0; i < (int)(sizeof(base_archives) / sizeof(base_archives[0])); ++i) {
    DWORD attr;
    _snprintf(path, sizeof(path) - 1, "%s\\%s", data_dir, base_archives[i]);
    path[sizeof(path) - 1] = '\0';
    attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;
    if (SFileOpenArchive(path, 0, STREAM_FLAG_READ_ONLY, &h)) {
      break;
    }
  }

  if (h == NULL) {
    log_line("MPQ icon open failed: no base archive");
    return 0;
  }

  for (i = 0; i < (int)(sizeof(patch_archives) / sizeof(patch_archives[0])); ++i) {
    DWORD attr;
    _snprintf(path, sizeof(path) - 1, "%s\\%s", data_dir, patch_archives[i]);
    path[sizeof(path) - 1] = '\0';
    attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;
    (void)SFileOpenPatchArchive(h, path, "", 0);
  }

  g_mpq_icons_archive = h;
  log_line("MPQ icon archive chain opened");
  return 1;
}

static void close_mpq_archive_locked(void) {
  if (g_mpq_archive != NULL) {
    SFileCloseArchive(g_mpq_archive);
    g_mpq_archive = NULL;
  }
  if (g_mpq_icons_archive != NULL) {
    SFileCloseArchive(g_mpq_icons_archive);
    g_mpq_icons_archive = NULL;
  }
}

static int read_mpq_file_locked(const char* mpq_path, unsigned char** out_buf, size_t* out_size) {
  HANDLE h_file = NULL;
  DWORD size_lo;
  DWORD size_hi = 0;
  DWORD read_bytes = 0;
  unsigned char* buf = NULL;

  if (!mpq_path || !out_buf || !out_size) return 0;
  *out_buf = NULL;
  *out_size = 0;

  if (!open_mpq_archive_locked()) return 0;
  if (!SFileOpenFileEx(g_mpq_archive, mpq_path, SFILE_OPEN_FROM_MPQ, &h_file)) {
    return 0;
  }

  size_lo = SFileGetFileSize(h_file, &size_hi);
  if (size_hi != 0 || size_lo == 0 || size_lo > MAX_MPQ_READ) {
    SFileCloseFile(h_file);
    return 0;
  }

  buf = (unsigned char*)malloc((size_t)size_lo);
  if (!buf) {
    SFileCloseFile(h_file);
    return 0;
  }

  if (!SFileReadFile(h_file, buf, size_lo, &read_bytes, NULL) || read_bytes != size_lo) {
    free(buf);
    SFileCloseFile(h_file);
    return 0;
  }

  SFileCloseFile(h_file);
  *out_buf = buf;
  *out_size = (size_t)size_lo;
  return 1;
}

static int read_mpq_icon_file_locked(const char* mpq_path, unsigned char** out_buf, size_t* out_size) {
  HANDLE h_file = NULL;
  DWORD size_lo;
  DWORD size_hi = 0;
  DWORD read_bytes = 0;
  unsigned char* buf = NULL;

  if (!mpq_path || !out_buf || !out_size) return 0;
  *out_buf = NULL;
  *out_size = 0;

  if (!open_mpq_icons_archive_locked()) return 0;
  if (!SFileOpenFileEx(g_mpq_icons_archive, mpq_path, SFILE_OPEN_FROM_MPQ, &h_file)) {
    return 0;
  }

  size_lo = SFileGetFileSize(h_file, &size_hi);
  if (size_hi != 0 || size_lo == 0 || size_lo > MAX_MPQ_READ) {
    SFileCloseFile(h_file);
    return 0;
  }

  buf = (unsigned char*)malloc((size_t)size_lo);
  if (!buf) {
    SFileCloseFile(h_file);
    return 0;
  }

  if (!SFileReadFile(h_file, buf, size_lo, &read_bytes, NULL) || read_bytes != size_lo) {
    free(buf);
    SFileCloseFile(h_file);
    return 0;
  }

  SFileCloseFile(h_file);
  *out_buf = buf;
  *out_size = (size_t)size_lo;
  return 1;
}

static void rgb565_to_rgba(uint16_t c, unsigned char* out_rgba) {
  unsigned int r = (c >> 11) & 0x1F;
  unsigned int g = (c >> 5) & 0x3F;
  unsigned int b = c & 0x1F;
  out_rgba[0] = (unsigned char)((r * 255 + 15) / 31);
  out_rgba[1] = (unsigned char)((g * 255 + 31) / 63);
  out_rgba[2] = (unsigned char)((b * 255 + 15) / 31);
  out_rgba[3] = 255;
}

static void decode_dxt1_block(
  const unsigned char* src,
  unsigned char* rgba,
  int width,
  int height,
  int bx,
  int by,
  int opaque_when_c0_le_c1
) {
  unsigned char colors[4][4];
  uint16_t c0 = (uint16_t)(src[0] | (src[1] << 8));
  uint16_t c1 = (uint16_t)(src[2] | (src[3] << 8));
  uint32_t bits = read_u32le(src + 4);
  int x;
  int y;

  rgb565_to_rgba(c0, colors[0]);
  rgb565_to_rgba(c1, colors[1]);

  if (c0 > c1 || opaque_when_c0_le_c1) {
    colors[2][0] = (unsigned char)((2 * colors[0][0] + colors[1][0]) / 3);
    colors[2][1] = (unsigned char)((2 * colors[0][1] + colors[1][1]) / 3);
    colors[2][2] = (unsigned char)((2 * colors[0][2] + colors[1][2]) / 3);
    colors[2][3] = 255;
    colors[3][0] = (unsigned char)((colors[0][0] + 2 * colors[1][0]) / 3);
    colors[3][1] = (unsigned char)((colors[0][1] + 2 * colors[1][1]) / 3);
    colors[3][2] = (unsigned char)((colors[0][2] + 2 * colors[1][2]) / 3);
    colors[3][3] = 255;
  } else {
    colors[2][0] = (unsigned char)((colors[0][0] + colors[1][0]) / 2);
    colors[2][1] = (unsigned char)((colors[0][1] + colors[1][1]) / 2);
    colors[2][2] = (unsigned char)((colors[0][2] + colors[1][2]) / 2);
    colors[2][3] = 255;
    colors[3][0] = 0;
    colors[3][1] = 0;
    colors[3][2] = 0;
    colors[3][3] = 0;
  }

  for (y = 0; y < 4; ++y) {
    for (x = 0; x < 4; ++x) {
      unsigned int code = (bits >> (2 * (4 * y + x))) & 0x3;
      int px = bx * 4 + x;
      int py = by * 4 + y;
      unsigned char* dst;
      if (px >= width || py >= height) continue;
      dst = rgba + (size_t)(py * width + px) * 4;
      dst[0] = colors[code][0];
      dst[1] = colors[code][1];
      dst[2] = colors[code][2];
      dst[3] = colors[code][3];
    }
  }
}

static void decode_dxt3_block(const unsigned char* src, unsigned char* rgba, int width, int height, int bx, int by) {
  uint64_t alpha = 0;
  int x;
  int y;
  int i;
  for (i = 0; i < 8; ++i) {
    alpha |= ((uint64_t)src[i]) << (8 * i);
  }
  decode_dxt1_block(src + 8, rgba, width, height, bx, by, 1);
  for (y = 0; y < 4; ++y) {
    for (x = 0; x < 4; ++x) {
      int px = bx * 4 + x;
      int py = by * 4 + y;
      unsigned int a4 = (unsigned int)((alpha >> (4 * (4 * y + x))) & 0xF);
      unsigned char* dst;
      if (px >= width || py >= height) continue;
      dst = rgba + (size_t)(py * width + px) * 4;
      dst[3] = (unsigned char)(a4 * 17);
    }
  }
}

static void decode_dxt5_block(const unsigned char* src, unsigned char* rgba, int width, int height, int bx, int by) {
  unsigned char a0 = src[0];
  unsigned char a1 = src[1];
  unsigned char a_table[8];
  uint64_t bits = 0;
  int x;
  int y;
  int i;

  a_table[0] = a0;
  a_table[1] = a1;
  if (a0 > a1) {
    for (i = 1; i <= 6; ++i) {
      a_table[i + 1] = (unsigned char)(((7 - i) * a0 + i * a1) / 7);
    }
  } else {
    for (i = 1; i <= 4; ++i) {
      a_table[i + 1] = (unsigned char)(((5 - i) * a0 + i * a1) / 5);
    }
    a_table[6] = 0;
    a_table[7] = 255;
  }

  for (i = 0; i < 6; ++i) {
    bits |= ((uint64_t)src[2 + i]) << (8 * i);
  }

  decode_dxt1_block(src + 8, rgba, width, height, bx, by, 1);
  for (y = 0; y < 4; ++y) {
    for (x = 0; x < 4; ++x) {
      int px = bx * 4 + x;
      int py = by * 4 + y;
      unsigned int aidx = (unsigned int)((bits >> (3 * (4 * y + x))) & 0x7);
      unsigned char* dst;
      if (px >= width || py >= height) continue;
      dst = rgba + (size_t)(py * width + px) * 4;
      dst[3] = a_table[aidx];
    }
  }
}

static int blp2_to_rgba(const unsigned char* blp, size_t blp_size, unsigned char** out_rgba, int* out_w, int* out_h) {
  uint32_t type;
  uint8_t compression;
  uint8_t alpha_depth;
  uint8_t alpha_encoding;
  uint32_t width;
  uint32_t height;
  uint32_t mip_off;
  uint32_t mip_size;
  unsigned char* rgba = NULL;
  size_t pixels;
  int bx;
  int by;
  int blocks_x;
  int blocks_y;
  const unsigned char* mip_data;

  if (!blp || !out_rgba || !out_w || !out_h) return 0;
  *out_rgba = NULL;
  *out_w = 0;
  *out_h = 0;
  if (blp_size < 148) return 0;
  if (memcmp(blp, "BLP2", 4) != 0) return 0;

  type = read_u32le(blp + 4);
  compression = blp[8];
  alpha_depth = blp[9];
  alpha_encoding = blp[10];
  width = read_u32le(blp + 12);
  height = read_u32le(blp + 16);
  mip_off = read_u32le(blp + 20);
  mip_size = read_u32le(blp + 84);

  if (type != 1) return 0;
  if (width == 0 || height == 0 || width > 8192 || height > 8192) return 0;
  if (mip_off == 0 || mip_size == 0) return 0;
  if ((uint64_t)mip_off + (uint64_t)mip_size > (uint64_t)blp_size) return 0;

  pixels = (size_t)width * (size_t)height;
  if (pixels == 0 || pixels > (size_t)8192 * (size_t)8192) return 0;
  rgba = (unsigned char*)malloc(pixels * 4);
  if (!rgba) return 0;
  mip_data = blp + mip_off;

  if (compression == 2) {
    int block_bytes;
    size_t expected;
    blocks_x = (int)((width + 3) / 4);
    blocks_y = (int)((height + 3) / 4);
    if (alpha_depth == 0 || alpha_depth == 1) {
      block_bytes = 8;
    } else {
      block_bytes = 16;
    }
    expected = (size_t)blocks_x * (size_t)blocks_y * (size_t)block_bytes;
    if (expected > mip_size) {
      free(rgba);
      return 0;
    }
    for (by = 0; by < blocks_y; ++by) {
      for (bx = 0; bx < blocks_x; ++bx) {
        size_t off = (size_t)(by * blocks_x + bx) * (size_t)block_bytes;
        const unsigned char* src = mip_data + off;
        if (block_bytes == 8) {
          decode_dxt1_block(src, rgba, (int)width, (int)height, bx, by, alpha_depth == 0);
        } else if (alpha_depth == 4 || alpha_encoding == 1) {
          decode_dxt3_block(src, rgba, (int)width, (int)height, bx, by);
        } else {
          decode_dxt5_block(src, rgba, (int)width, (int)height, bx, by);
        }
      }
    }
  } else if (compression == 1) {
    const unsigned char* palette = blp + 148;
    const unsigned char* idx_data = mip_data;
    const unsigned char* alpha_data = idx_data + pixels;
    size_t alpha_bytes = 0;
    size_t i;
    if (blp_size < 148 + 1024) {
      free(rgba);
      return 0;
    }
    if (alpha_depth == 1) alpha_bytes = (pixels + 7) / 8;
    else if (alpha_depth == 4) alpha_bytes = (pixels + 1) / 2;
    else if (alpha_depth == 8) alpha_bytes = pixels;
    if ((size_t)mip_size < pixels + alpha_bytes) {
      free(rgba);
      return 0;
    }
    for (i = 0; i < pixels; ++i) {
      unsigned int pi = idx_data[i];
      unsigned char b = palette[pi * 4 + 0];
      unsigned char g = palette[pi * 4 + 1];
      unsigned char r = palette[pi * 4 + 2];
      unsigned char a = 255;
      if (alpha_depth == 1) {
        a = (alpha_data[i / 8] & (1 << (i & 7))) ? 255 : 0;
      } else if (alpha_depth == 4) {
        unsigned char nib = (i & 1) ? (alpha_data[i / 2] >> 4) : (alpha_data[i / 2] & 0x0F);
        a = (unsigned char)(nib * 17);
      } else if (alpha_depth == 8) {
        a = alpha_data[i];
      }
      rgba[i * 4 + 0] = r;
      rgba[i * 4 + 1] = g;
      rgba[i * 4 + 2] = b;
      rgba[i * 4 + 3] = a;
    }
  } else if (compression == 3) {
    size_t need = pixels * 4;
    size_t i;
    if ((size_t)mip_size < need) {
      free(rgba);
      return 0;
    }
    for (i = 0; i < pixels; ++i) {
      unsigned char b = mip_data[i * 4 + 0];
      unsigned char g = mip_data[i * 4 + 1];
      unsigned char r = mip_data[i * 4 + 2];
      unsigned char a = mip_data[i * 4 + 3];
      rgba[i * 4 + 0] = r;
      rgba[i * 4 + 1] = g;
      rgba[i * 4 + 2] = b;
      rgba[i * 4 + 3] = a;
    }
  } else {
    free(rgba);
    return 0;
  }

  *out_rgba = rgba;
  *out_w = (int)width;
  *out_h = (int)height;
  return 1;
}

typedef struct {
  unsigned char* data;
  size_t size;
  size_t cap;
  int failed;
} PngMemBuf;

static void png_write_cb(void* context, void* data, int size) {
  PngMemBuf* b = (PngMemBuf*)context;
  size_t need;
  unsigned char* next;
  if (!b || !data || size <= 0 || b->failed) return;
  need = b->size + (size_t)size;
  if (need > b->cap) {
    size_t new_cap = b->cap ? b->cap : 4096;
    while (new_cap < need) new_cap *= 2;
    next = (unsigned char*)realloc(b->data, new_cap);
    if (!next) {
      b->failed = 1;
      return;
    }
    b->data = next;
    b->cap = new_cap;
  }
  memcpy(b->data + b->size, data, (size_t)size);
  b->size = need;
}

static int blp_to_png_memory(const unsigned char* blp, size_t blp_size, unsigned char** out_png, size_t* out_png_size) {
  unsigned char* rgba = NULL;
  int w = 0;
  int h = 0;
  PngMemBuf mem;
  if (!out_png || !out_png_size) return 0;
  *out_png = NULL;
  *out_png_size = 0;
  if (!blp2_to_rgba(blp, blp_size, &rgba, &w, &h)) return 0;

  mem.data = NULL;
  mem.size = 0;
  mem.cap = 0;
  mem.failed = 0;
  if (!stbi_write_png_to_func(png_write_cb, &mem, w, h, 4, rgba, w * 4) || mem.failed || mem.size == 0) {
    free(rgba);
    free(mem.data);
    return 0;
  }

  free(rgba);
  *out_png = mem.data;
  *out_png_size = mem.size;
  return 1;
}

static int send_all_quick(SOCKET s, const char* data, int len) {
  int sent = 0;
  int tries = 0;
  while (sent < len) {
    int n = send(s, data + sent, len - sent, 0);
    if (n > 0) {
      sent += n;
      continue;
    }
    if (n == 0) return 0;
    {
      int err = WSAGetLastError();
      if (err == WSAEWOULDBLOCK && tries < 120) {
        ++tries;
        Sleep(2);
        continue;
      }
    }
    return 0;
  }
  return 1;
}

static int send_asset_json(SOCKET s, const char* json_no_newline) {
  char line[MAX_TCP_JSON];
  int n;
  if (!json_no_newline || !json_no_newline[0]) return 0;
  n = _snprintf(line, sizeof(line) - 1, "%s\n", json_no_newline);
  if (n < 0) return 0;
  if (n >= (int)sizeof(line)) n = (int)sizeof(line) - 1;
  line[n] = '\0';
  return send_all_quick(s, line, n);
}

static void send_asset_error(SOCKET s, const char* message) {
  char json[256];
  _snprintf(json, sizeof(json) - 1, "{\"type\":\"asset_error\",\"ok\":0,\"message\":\"%s\"}", message ? message : "error");
  json[sizeof(json) - 1] = '\0';
  (void)send_asset_json(s, json);
}

static void handle_asset_manifest_req(SOCKET s) {
  char json[320];
  int ok_tiles_mpq = open_mpq_archive_locked();
  int ok_icons_mpq = open_mpq_icons_archive_locked();
  _snprintf(
    json,
    sizeof(json) - 1,
    "{\"type\":\"asset_manifest\",\"ok\":1,\"proto\":2,\"roots\":[{\"name\":\"worldmap_tiles\",\"available\":%d},{\"name\":\"icons\",\"available\":%d}]}",
    ok_tiles_mpq ? 1 : 0,
    ok_icons_mpq ? 1 : 0
  );
  json[sizeof(json) - 1] = '\0';
  (void)send_asset_json(s, json);
}

static int handle_asset_list_req_worldmap_tiles(SOCKET s, const char* rel_path) {
  char* json = NULL;
  char (*entries)[MAX_PATH_BUF] = NULL;
  size_t used = 0;
  int first = 1;
  int i;
  int count;

  if (!open_mpq_archive_locked()) return 0;
  entries = (char (*)[MAX_PATH_BUF])malloc((size_t)1200 * sizeof(*entries));
  json = (char*)malloc((size_t)MAX_TCP_JSON);
  if (!entries || !json) {
    free(entries);
    free(json);
    send_asset_error(s, "oom");
    return 0;
  }
  memset(entries, 0, (size_t)1200 * sizeof(*entries));
  json[0] = '\0';
  count = list_worldmap_entries_from_listfile(rel_path, entries, 1200);
  if (count <= 0) {
    free(entries);
    free(json);
    return 0;
  }

  if (!json_raw_append(json, (size_t)MAX_TCP_JSON, &used, "{\"type\":\"asset_list\",\"ok\":1,\"root\":\"worldmap_tiles\",\"path\":\"")) goto overflow;
  if (!json_str_append(json, (size_t)MAX_TCP_JSON, &used, rel_path ? rel_path : "")) goto overflow;
  if (!json_raw_append(json, (size_t)MAX_TCP_JSON, &used, "\",\"entries\":[")) goto overflow;

  for (i = 0; i < count; ++i) {
    if (!first) {
      if (!json_raw_append(json, (size_t)MAX_TCP_JSON, &used, ",")) goto overflow;
    }
    if (!json_raw_append(json, (size_t)MAX_TCP_JSON, &used, "\"")
        || !json_str_append(json, (size_t)MAX_TCP_JSON, &used, entries[i])
        || !json_raw_append(json, (size_t)MAX_TCP_JSON, &used, "\"")) {
      goto overflow;
    }
    first = 0;
  }

  if (!json_raw_append(json, (size_t)MAX_TCP_JSON, &used, "]}")) goto overflow;
  json[used] = '\0';
  (void)send_asset_json(s, json);
  free(entries);
  free(json);
  return 1;
overflow:
  free(entries);
  free(json);
  return 0;
}

static int handle_asset_get_req_worldmap_tiles(SOCKET s, const char* rel_path) {
  char zone[MAX_PATH_BUF];
  char file[MAX_PATH_BUF];
  char mpq_rel[MAX_PATH_BUF];
  const char* mime = "application/octet-stream";
  unsigned char* raw = NULL;
  size_t raw_size = 0;
  unsigned char* out_data = NULL;
  size_t out_size = 0;
  char header[512];

  if (!split_worldmap_rel(rel_path, zone, sizeof(zone), file, sizeof(file))) {
    return 0;
  }

  if (ends_with_icase(file, ".png")) {
    size_t n = strlen(file);
    file[n - 4] = '.';
    file[n - 3] = 'b';
    file[n - 2] = 'l';
    file[n - 1] = 'p';
  }
  _snprintf(mpq_rel, sizeof(mpq_rel) - 1, "Interface\\WorldMap\\%s\\%s", zone, file);
  mpq_rel[sizeof(mpq_rel) - 1] = '\0';

  if (!read_mpq_file_locked(mpq_rel, &raw, &raw_size)) {
    return 0;
  }

  if (ends_with_icase(rel_path, ".png")) {
    if (!blp_to_png_memory(raw, raw_size, &out_data, &out_size)) {
      free(raw);
      return 0;
    }
    mime = "image/png";
    free(raw);
  } else {
    out_data = raw;
    out_size = raw_size;
    mime = ends_with_icase(rel_path, ".blp") ? "application/octet-stream" : "application/octet-stream";
  }

  _snprintf(
    header,
    sizeof(header) - 1,
    "{\"type\":\"asset_file\",\"ok\":1,\"root\":\"worldmap_tiles\",\"path\":\"%s\",\"mime\":\"%s\",\"size\":%lu}",
    rel_path,
    mime,
    (unsigned long)out_size
  );
  header[sizeof(header) - 1] = '\0';

  if (!send_asset_json(s, header) || !send_all_quick(s, (const char*)out_data, (int)out_size)) {
    free(out_data);
    return 0;
  }
  free(out_data);
  return 1;
}

static int handle_asset_get_req_icons(SOCKET s, const char* rel_path) {
  char rel[MAX_PATH_BUF];
  char base[MAX_PATH_BUF];
  char mpq_rel[MAX_PATH_BUF];
  const char* tail;
  const char* dot;
  unsigned char* raw = NULL;
  size_t raw_size = 0;
  unsigned char* out_data = NULL;
  size_t out_size = 0;
  char header[512];

  if (!rel_path || !rel_path[0]) return 0;
  if (!safe_rel_path(rel_path)) return 0;

  _snprintf(rel, sizeof(rel) - 1, "%s", rel_path);
  rel[sizeof(rel) - 1] = '\0';
  {
    size_t i;
    for (i = 0; rel[i]; ++i) {
      if (rel[i] == '/') rel[i] = '\\';
    }
  }

  tail = strrchr(rel, '\\');
  tail = tail ? (tail + 1) : rel;
  if (!tail[0]) return 0;

  _snprintf(base, sizeof(base) - 1, "%s", tail);
  base[sizeof(base) - 1] = '\0';
  dot = strrchr(base, '.');
  if (dot) {
    size_t stem_len = (size_t)(dot - base);
    if (stem_len == 0 || stem_len >= sizeof(base)) return 0;
    base[stem_len] = '\0';
  }
  if (!base[0]) return 0;

  _snprintf(mpq_rel, sizeof(mpq_rel) - 1, "Interface\\Icons\\%s.blp", base);
  mpq_rel[sizeof(mpq_rel) - 1] = '\0';
  if (!read_mpq_icon_file_locked(mpq_rel, &raw, &raw_size)) return 0;
  if (!blp_to_png_memory(raw, raw_size, &out_data, &out_size)) {
    free(raw);
    return 0;
  }
  free(raw);

  _snprintf(
    header,
    sizeof(header) - 1,
    "{\"type\":\"asset_file\",\"ok\":1,\"root\":\"icons\",\"path\":\"%s\",\"mime\":\"image/png\",\"size\":%lu}",
    rel_path,
    (unsigned long)out_size
  );
  header[sizeof(header) - 1] = '\0';
  if (!send_asset_json(s, header) || !send_all_quick(s, (const char*)out_data, (int)out_size)) {
    free(out_data);
    return 0;
  }
  free(out_data);
  return 1;
}

static void handle_asset_list_req(SOCKET s, const char* root, const char* rel_path) {
  if (_stricmp(root, "worldmap_tiles") == 0 || _stricmp(root, "worldmap_png_all") == 0) {
    if (!handle_asset_list_req_worldmap_tiles(s, rel_path)) {
      send_asset_error(s, "list failed");
    }
    return;
  }
  send_asset_error(s, "unsupported root");
}

static void handle_asset_get_req(SOCKET s, const char* root, const char* rel_path) {
  if (_stricmp(root, "icons") == 0 || _stricmp(root, "icon_png") == 0) {
    if (!handle_asset_get_req_icons(s, rel_path)) {
      send_asset_error(s, "file not found");
    }
    return;
  }
  if (_stricmp(root, "worldmap_tiles") == 0 || _stricmp(root, "worldmap_png_all") == 0) {
    if (!handle_asset_get_req_worldmap_tiles(s, rel_path)) {
      send_asset_error(s, "file not found");
    }
    return;
  }
  send_asset_error(s, "unsupported root");
}

static void handle_asset_line_socket(SOCKET sock, const char* line) {
  char op[32];
  char root[64];
  char rel_path[MAX_PATH_BUF];
  char logmsg[256];
  if (sock == INVALID_SOCKET || !line || !line[0]) return;

  if (strstr(line, "\"type\":\"hello\"")) {
    (void)send_asset_json(sock, "{\"type\":\"hello_ack\",\"proto\":2,\"server\":\"pipboy-asset\"}");
    return;
  }

  op[0] = '\0';
  root[0] = '\0';
  rel_path[0] = '\0';
  (void)json_get_string(line, "op", op, sizeof(op));
  (void)json_get_string(line, "root", root, sizeof(root));
  (void)json_get_string(line, "path", rel_path, sizeof(rel_path));
  _snprintf(logmsg, sizeof(logmsg) - 1, "asset req op=%s root=%s path=%s", op[0] ? op : "-", root[0] ? root : "-", rel_path[0] ? rel_path : "-");
  logmsg[sizeof(logmsg) - 1] = '\0';
  log_line(logmsg);

  if (_stricmp(op, "manifest") == 0) {
    handle_asset_manifest_req(sock);
  } else if (_stricmp(op, "list") == 0) {
    if (!root[0]) {
      send_asset_error(sock, "missing root");
      return;
    }
    handle_asset_list_req(sock, root, rel_path);
  } else if (_stricmp(op, "get") == 0) {
    if (!root[0]) {
      send_asset_error(sock, "missing root");
      return;
    }
    handle_asset_get_req(sock, root, rel_path);
  } else {
    send_asset_error(sock, "unknown op");
  }
}

static void close_socket_locked(void) {
  if (g_sock != INVALID_SOCKET) {
    closesocket(g_sock);
    g_sock = INVALID_SOCKET;
  }
}

static int open_socket_locked(void) {
  SOCKET s;
  struct sockaddr_in bind_addr;
  u_long non_blocking = 1;
  BOOL yes = TRUE;
  unsigned long ip = INADDR_ANY;

  close_socket_locked();

  s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET) {
    log_line("socket() failed");
    return 0;
  }

  ioctlsocket(s, FIONBIO, &non_blocking);
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
  setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char*)&yes, sizeof(yes));

  if (strcmp(g_bind_ip, "0.0.0.0") != 0) {
    unsigned long x = inet_addr(g_bind_ip);
    if (x != INADDR_NONE) ip = x;
  }

  memset(&bind_addr, 0, sizeof(bind_addr));
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_port = htons((u_short)g_bind_port);
  bind_addr.sin_addr.s_addr = ip;

  if (bind(s, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) == SOCKET_ERROR) {
    closesocket(s);
    log_line("bind() failed");
    return 0;
  }

  g_sock = s;
  log_line("UDP socket bound");
  return 1;
}

static void apply_socket_config_locked(void) {
  close_socket_locked();
  close_asset_socket_locked();
  if (g_enabled) {
    open_socket_locked();
    open_asset_socket_locked();
  }
}

static int same_endpoint(const struct sockaddr_in* a, const struct sockaddr_in* b) {
  return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

static void upsert_client_locked(const struct sockaddr_in* from, DWORD now_ms) {
  int i;
  int free_idx = -1;
  for (i = 0; i < MAX_CLIENTS; ++i) {
    if (!g_clients[i].active) {
      if (free_idx < 0) free_idx = i;
      continue;
    }
    if (same_endpoint(&g_clients[i].addr, from)) {
      g_clients[i].last_seen_ms = now_ms;
      return;
    }
  }
  if (free_idx >= 0) {
    g_clients[free_idx].addr = *from;
    g_clients[free_idx].last_seen_ms = now_ms;
    g_clients[free_idx].active = 1;
  }
}

static void prune_clients_locked(DWORD now_ms) {
  int i;
  for (i = 0; i < MAX_CLIENTS; ++i) {
    if (!g_clients[i].active) continue;
    if (now_ms - g_clients[i].last_seen_ms > CLIENT_TIMEOUT_MS) {
      g_clients[i].active = 0;
    }
  }
}

static void send_json_to_locked(const struct sockaddr_in* to, const char* json, int json_len) {
  if (g_sock == INVALID_SOCKET || !to || !json || json_len <= 0) return;
  sendto(g_sock, json, json_len, 0, (const struct sockaddr*)to, sizeof(*to));
}

static void send_to_all_locked(const char* json, int json_len) {
  int i;
  if (g_sock == INVALID_SOCKET || !json || json_len <= 0) return;
  for (i = 0; i < MAX_CLIENTS; ++i) {
    if (!g_clients[i].active) continue;
    send_json_to_locked(&g_clients[i].addr, json, json_len);
  }
}

static void handle_packet_locked(const char* packet, int packet_len, const struct sockaddr_in* from, DWORD now_ms) {
  const char* hello_ack = "{\"type\":\"hello_ack\",\"proto\":1,\"server\":\"pipboy-bridge\",\"tick_hz\":10}";
  char discover_ack[128];
  char ime_ack[128];
  char item_use_ack[160];
  char ime_json[MAX_PAYLOAD];
  char item_use_json[192];
  char text_b64[MAX_PAYLOAD];
  int discover_len;
  int ime_len;
  int item_use_len;
  int ime_ok = 0;
  int item_use_ok = 0;
  int seq = 0;
  int submit = 0;
  int bag = -1;
  int slot = -1;
  int item_id = 0;
  if (!packet || packet_len <= 0 || !from) return;

  if (strstr(packet, "\"type\":\"hello\"")) {
    upsert_client_locked(from, now_ms);
    send_json_to_locked(from, hello_ack, (int)strlen(hello_ack));
    return;
  }

  if (strstr(packet, "\"type\":\"discover\"")) {
    _snprintf(discover_ack, sizeof(discover_ack) - 1,
              "{\"type\":\"discover_ack\",\"proto\":1,\"server\":\"pipboy-bridge\",\"port\":%d}",
              g_bind_port);
    discover_ack[sizeof(discover_ack) - 1] = '\0';
    discover_len = (int)strlen(discover_ack);
    send_json_to_locked(from, discover_ack, discover_len);
    return;
  }

  if (strstr(packet, "\"type\":\"ime_commit\"")) {
    text_b64[0] = '\0';
    (void)json_get_int(packet, "seq", &seq);
    (void)json_get_int(packet, "submit", &submit);
    ime_ok = json_get_string(packet, "text_b64", text_b64, sizeof(text_b64));
    if (!ime_ok || !text_b64[0]) {
      return;
    }

    ime_len = _snprintf(
      ime_json,
      sizeof(ime_json) - 1,
      "{\"type\":\"ime_commit\",\"seq\":%d,\"submit\":%d,\"text_b64\":\"%s\"}",
      seq,
      submit ? 1 : 0,
      text_b64
    );
    if (ime_len < 0) {
      return;
    }
    if (ime_len > (int)sizeof(ime_json) - 1) {
      ime_len = (int)sizeof(ime_json) - 1;
    }
    ime_json[ime_len] = '\0';

    if (ime_len > 0 && ime_len < (int)sizeof(g_ime_payload)) {
      memcpy(g_ime_payload, ime_json, (size_t)ime_len);
      g_ime_payload[ime_len] = '\0';
      g_ime_payload_len = ime_len;
      ime_ok = 1;
    } else {
      ime_ok = 0;
    }

    _snprintf(
      ime_ack,
      sizeof(ime_ack) - 1,
      "{\"type\":\"ime_ack\",\"seq\":%d,\"ok\":%d}",
      seq,
      ime_ok ? 1 : 0
    );
    ime_ack[sizeof(ime_ack) - 1] = '\0';
    send_json_to_locked(from, ime_ack, (int)strlen(ime_ack));
    return;
  }

  if (strstr(packet, "\"type\":\"item_use\"")) {
    (void)json_get_int(packet, "seq", &seq);
    if (!json_get_int(packet, "bag", &bag) || !json_get_int(packet, "slot", &slot)) {
      return;
    }
    (void)json_get_int(packet, "item_id", &item_id);
    if (bag < 0 || bag > 11 || slot <= 0 || slot > 200) {
      return;
    }

    item_use_len = _snprintf(
      item_use_json,
      sizeof(item_use_json) - 1,
      "{\"type\":\"item_use\",\"seq\":%d,\"bag\":%d,\"slot\":%d,\"item_id\":%d}",
      seq,
      bag,
      slot,
      item_id
    );
    if (item_use_len < 0) {
      return;
    }
    if (item_use_len > (int)sizeof(item_use_json) - 1) {
      item_use_len = (int)sizeof(item_use_json) - 1;
    }
    item_use_json[item_use_len] = '\0';

    if (item_use_len > 0 && item_use_len < (int)sizeof(g_item_use_payload)) {
      memcpy(g_item_use_payload, item_use_json, (size_t)item_use_len);
      g_item_use_payload[item_use_len] = '\0';
      g_item_use_payload_len = item_use_len;
      item_use_ok = 1;
    }

    _snprintf(
      item_use_ack,
      sizeof(item_use_ack) - 1,
      "{\"type\":\"item_use_ack\",\"seq\":%d,\"ok\":%d,\"bag\":%d,\"slot\":%d}",
      seq,
      item_use_ok ? 1 : 0,
      bag,
      slot
    );
    item_use_ack[sizeof(item_use_ack) - 1] = '\0';
    send_json_to_locked(from, item_use_ack, (int)strlen(item_use_ack));
  }
}

static void close_asset_client_idx_locked(int idx) {
  if (idx < 0 || idx >= MAX_TCP_CLIENTS) return;
  if (g_asset_clients[idx].sock != INVALID_SOCKET) {
    closesocket(g_asset_clients[idx].sock);
  }
  g_asset_clients[idx].sock = INVALID_SOCKET;
  g_asset_clients[idx].active = 0;
  g_asset_clients[idx].recv_len = 0;
  g_asset_clients[idx].recv_buf[0] = '\0';
  ++g_asset_clients[idx].generation;
}

static void process_asset_tcp_locked(void) {
  int i;
  int accept_round;
  if (g_asset_listen_sock == INVALID_SOCKET) return;

  for (accept_round = 0; accept_round < 4; ++accept_round) {
    struct sockaddr_in from;
    int from_len = sizeof(from);
    SOCKET cs = accept(g_asset_listen_sock, (struct sockaddr*)&from, &from_len);
    if (cs == INVALID_SOCKET) {
      int err = WSAGetLastError();
      if (err == WSAEWOULDBLOCK) break;
      break;
    } else {
      u_long non_blocking = 1;
      int slot = -1;
      ioctlsocket(cs, FIONBIO, &non_blocking);
      for (i = 0; i < MAX_TCP_CLIENTS; ++i) {
        if (!g_asset_clients[i].active) {
          slot = i;
          break;
        }
      }
      if (slot < 0) {
        (void)send_asset_json(cs, "{\"type\":\"asset_error\",\"ok\":0,\"message\":\"server busy\"}");
        closesocket(cs);
      } else {
        g_asset_clients[slot].sock = cs;
        ++g_asset_clients[slot].generation;
        g_asset_clients[slot].active = 1;
        g_asset_clients[slot].recv_len = 0;
        g_asset_clients[slot].recv_buf[0] = '\0';
      }
    }
  }

  for (i = 0; i < MAX_TCP_CLIENTS; ++i) {
    char chunk[2048];
    AssetClient* c = &g_asset_clients[i];
    int recv_round;
    if (!c->active || c->sock == INVALID_SOCKET) continue;

    for (recv_round = 0; recv_round < 4; ++recv_round) {
      int n = recv(c->sock, chunk, sizeof(chunk), 0);
      if (n > 0) {
        int copy_n = n;
        if (c->recv_len + copy_n >= MAX_TCP_RECV - 1) {
          close_asset_client_idx_locked(i);
          break;
        }
        memcpy(c->recv_buf + c->recv_len, chunk, (size_t)copy_n);
        c->recv_len += copy_n;
        c->recv_buf[c->recv_len] = '\0';

        for (;;) {
          char* eol = strchr(c->recv_buf, '\n');
          int line_len;
          char line[MAX_TCP_RECV];
          if (!eol) break;
          line_len = (int)(eol - c->recv_buf);
          if (line_len > 0 && c->recv_buf[line_len - 1] == '\r') {
            --line_len;
          }
          if (line_len > 0) {
            uint32_t line_generation = c->generation;
            if (line_len >= (int)sizeof(line)) line_len = (int)sizeof(line) - 1;
            memcpy(line, c->recv_buf, (size_t)line_len);
            line[line_len] = '\0';
            if (!enqueue_asset_job_locked(i, line_generation, line)) {
              (void)send_asset_json(c->sock, "{\"type\":\"asset_error\",\"ok\":0,\"message\":\"asset queue full\"}");
            }
          }
          {
            int remain = c->recv_len - (int)((eol - c->recv_buf) + 1);
            if (remain > 0) {
              memmove(c->recv_buf, eol + 1, (size_t)remain);
            }
            c->recv_len = remain;
            c->recv_buf[c->recv_len] = '\0';
          }
        }
      } else if (n == 0) {
        close_asset_client_idx_locked(i);
        break;
      } else {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
          break;
        }
        close_asset_client_idx_locked(i);
        break;
      }
    }
  }
}

static DWORD WINAPI asset_worker_thread(LPVOID unused) {
  (void)unused;
  while (InterlockedCompareExchange(&g_asset_worker_running, 1, 1) == 1) {
    AssetJob job;
    DWORD wait_ms = 200;
    int got_job = 0;

    if (g_asset_job_event) {
      (void)WaitForSingleObject(g_asset_job_event, wait_ms);
    } else {
      Sleep(20);
    }

    for (;;) {
      SOCKET sock = INVALID_SOCKET;
      AssetClient* c;

      lock_state();
      if (!dequeue_asset_job_locked(&job)) {
        unlock_state();
        break;
      }
      got_job = 1;
      if (job.slot >= 0 && job.slot < MAX_TCP_CLIENTS) {
        c = &g_asset_clients[job.slot];
        if (c->active && c->sock != INVALID_SOCKET && c->generation == job.generation) {
          sock = c->sock;
        }
      }
      unlock_state();

      if (sock == INVALID_SOCKET) {
        continue;
      }
      handle_asset_line_socket(sock, job.line);
    }

    if (!got_job) {
      Sleep(1);
    }
  }
  return 0;
}

static void process_network(DWORD now_ms) {
  int i;
  lock_state();
  for (i = 0; i < 16; ++i) {
    char buf[2048];
    struct sockaddr_in from;
    int from_len = sizeof(from);
    int n;
    if (g_sock == INVALID_SOCKET) break;
    n = recvfrom(g_sock, buf, sizeof(buf) - 1, 0, (struct sockaddr*)&from, &from_len);
    if (n <= 0) break;
    buf[n] = '\0';
    handle_packet_locked(buf, n, &from, now_ms);
  }
  process_asset_tcp_locked();
  unlock_state();
}

static int publish_payload(const char* payload) {
  size_t len;
  int ok = 0;
  if (!payload || !payload[0]) return 0;

  len = bounded_strlen(payload, MAX_PAYLOAD);
  if (len == 0 || len >= MAX_PAYLOAD) {
    return 0;
  }

  lock_state();
  if (g_enabled && g_sock != INVALID_SOCKET) {
    send_to_all_locked(payload, (int)len);
    ok = 1;
  }
  unlock_state();
  return ok;
}

static int __fastcall pb_lua_ping(void* L, void* edx_unused) {
  (void)L;
  (void)edx_unused;
  log_line("PipBoy_NativePing called");
  return 0;
}

static int __fastcall pb_lua_init(void* L, void* edx_unused) {
  char new_ip[64];
  char msg[192];
  const char* arg_ip = NULL;
  int new_port = 0;
  int new_asset_port = 0;
  int new_enabled = 1;
  unsigned long parsed_ip;
  (void)edx_unused;

  lock_state();
  _snprintf(new_ip, sizeof(new_ip) - 1, "%s", g_bind_ip);
  new_ip[sizeof(new_ip) - 1] = '\0';
  new_port = g_bind_port;
  new_asset_port = g_asset_port;
  new_enabled = g_enabled;
  unlock_state();

  if (lua_is_string(L, 1)) {
    arg_ip = lua_to_string(L, 1);
    if (arg_ip && arg_ip[0]) {
      _snprintf(new_ip, sizeof(new_ip) - 1, "%s", arg_ip);
      new_ip[sizeof(new_ip) - 1] = '\0';
    }
  }

  if (lua_is_number(L, 2)) {
    new_port = lua_to_integer(L, 2);
  }

  if (lua_is_number(L, 3)) {
    new_enabled = lua_to_integer(L, 3) ? 1 : 0;
  }
  if (lua_is_number(L, 4)) {
    new_asset_port = lua_to_integer(L, 4);
  }

  if (new_port < 1024 || new_port > 65535) {
    log_line("PipBoy_NativeInit got invalid port; fallback to 38442");
    new_port = 38442;
  }
  if (new_asset_port < 1024 || new_asset_port > 65535) {
    log_line("PipBoy_NativeInit got invalid asset port; fallback to 38443");
    new_asset_port = ASSET_TCP_PORT_DEFAULT;
  }

  if (strcmp(new_ip, "0.0.0.0") != 0) {
    parsed_ip = inet_addr(new_ip);
    if (parsed_ip == INADDR_NONE) {
      log_line("PipBoy_NativeInit rejected invalid bind ip");
      return lua_return_ok(L, 0);
    }
  }

  lock_state();
  _snprintf(g_bind_ip, sizeof(g_bind_ip) - 1, "%s", new_ip);
  g_bind_ip[sizeof(g_bind_ip) - 1] = '\0';
  g_bind_port = new_port;
  g_asset_port = new_asset_port;
  g_enabled = new_enabled ? 1 : 0;
  apply_socket_config_locked();
  unlock_state();

  _snprintf(msg, sizeof(msg) - 1, "PipBoy_NativeInit applied enabled=%d bind=%s:%d asset=%d",
            g_enabled, g_bind_ip, g_bind_port, g_asset_port);
  msg[sizeof(msg) - 1] = '\0';
  log_line(msg);

  return lua_return_ok(L, 1);
}

static int __fastcall pb_lua_publish(void* L, void* edx_unused) {
  const char* payload;
  int ok;
  (void)edx_unused;

  if (!lua_is_string(L, 1)) {
    lua_error_usage(L, "Usage: PipBoy_NativePublish(\"payload_json\")");
    return 0;
  }

  payload = lua_to_string(L, 1);
  ok = publish_payload(payload);
  return lua_return_ok(L, ok);
}

static int __fastcall pb_lua_publish_overlay(void* L, void* edx_unused) {
  const char* payload;
  int ok;
  (void)edx_unused;

  if (!lua_is_string(L, 1)) {
    lua_error_usage(L, "Usage: PipBoy_NativePublishOverlay(\"payload_json\")");
    return 0;
  }

  payload = lua_to_string(L, 1);
  ok = publish_payload(payload);
  return lua_return_ok(L, ok);
}

static int __fastcall pb_lua_trigger_hotkey(void* L, void* edx_unused) {
  int vk = VK_F8;
  int ok;
  DWORD now = GetTickCount();
  char msg[192];
  (void)L;
  (void)edx_unused;
  ok = trigger_hotkey_vk(vk);
  if (!ok && (now - g_last_hotkey_fail_log_ms) > 1500) {
    g_last_hotkey_fail_log_ms = now;
    _snprintf(msg, sizeof(msg) - 1, "PipBoy_NativeTriggerHotkey failed vk=%d gle=%lu", vk, (unsigned long)GetLastError());
    msg[sizeof(msg) - 1] = '\0';
    log_line(msg);
  }
  return lua_return_ok(L, ok);
}

static int __fastcall pb_lua_poll_ime(void* L, void* edx_unused) {
  char local_payload[MAX_PAYLOAD];
  int local_len = 0;
  (void)edx_unused;

  lock_state();
  if (g_ime_payload_len > 0 && g_ime_payload_len < (int)sizeof(local_payload)) {
    local_len = g_ime_payload_len;
    memcpy(local_payload, g_ime_payload, (size_t)local_len);
    local_payload[local_len] = '\0';
    g_ime_payload_len = 0;
    g_ime_payload[0] = '\0';
  }
  unlock_state();

  if (local_len > 0) {
    lua_push_string(L, local_payload);
  } else {
    lua_push_nil(L);
  }
  return 1;
}

static int __fastcall pb_lua_poll_item_use(void* L, void* edx_unused) {
  char local_payload[256];
  int local_len = 0;
  (void)edx_unused;

  lock_state();
  if (g_item_use_payload_len > 0 && g_item_use_payload_len < (int)sizeof(local_payload)) {
    local_len = g_item_use_payload_len;
    memcpy(local_payload, g_item_use_payload, (size_t)local_len);
    local_payload[local_len] = '\0';
    g_item_use_payload_len = 0;
    g_item_use_payload[0] = '\0';
  }
  unlock_state();

  if (local_len > 0) {
    lua_push_string(L, local_payload);
  } else {
    lua_push_nil(L);
  }
  return 1;
}

static int __fastcall pb_lua_shutdown(void* L, void* edx_unused) {
  (void)edx_unused;
  lock_state();
  g_enabled = 0;
  apply_socket_config_locked();
  unlock_state();
  return lua_return_ok(L, 1);
}

static void register_lua_functions(void) {
  wow_register_lua_cfunc_t register_fn;
  DWORD now = GetTickCount();
  register_fn = (wow_register_lua_cfunc_t)(uintptr_t)WOW_ADDR_REGISTER_LUA_CFUNC;
  register_fn("PipBoy_NativePing", (void*)&pb_lua_ping);
  register_fn("PipBoy_NativeInit", (void*)&pb_lua_init);
  register_fn("PipBoy_NativePublish", (void*)&pb_lua_publish);
  register_fn("PipBoy_NativePublishOverlay", (void*)&pb_lua_publish_overlay);
  register_fn("PipBoy_NativeTriggerHotkey", (void*)&pb_lua_trigger_hotkey);
  register_fn("PipBoy_NativePollIme", (void*)&pb_lua_poll_ime);
  register_fn("PipBoy_NativePollItemUse", (void*)&pb_lua_poll_item_use);
  register_fn("PipBoy_NativeShutdown", (void*)&pb_lua_shutdown);
  if (!g_lua_registered || (now - g_last_register_log_ms) > 5000) {
    log_line("registered Lua functions: PipBoy_Native*");
    g_last_register_log_ms = now;
  }
  g_lua_registered = 1;
}

static int install_hook_minhook(void) {
  MH_STATUS status;
  char msg[256];
  int primary_ok = 0;

  if (g_hook_installed || g_hook_reload_installed) return 1;

  status = MH_Initialize();
  if (status != MH_OK && status != MH_ERROR_ALREADY_INITIALIZED) {
    _snprintf(msg, sizeof(msg) - 1, "hook install failed: MH_Initialize %d", (int)status);
    msg[sizeof(msg) - 1] = '\0';
    log_line(msg);
    return 0;
  }

  status = MH_CreateHook(
    (LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_INIT,
    (LPVOID)&hook_bootstrap_init,
    &g_orig_bootstrap_init
  );
  if (status != MH_OK) {
    _snprintf(msg, sizeof(msg) - 1, "hook install failed: MH_CreateHook %d", (int)status);
    msg[sizeof(msg) - 1] = '\0';
    log_line(msg);
  } else {
    status = MH_EnableHook((LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_INIT);
    if (status != MH_OK) {
      _snprintf(msg, sizeof(msg) - 1, "hook install failed: MH_EnableHook %d", (int)status);
      msg[sizeof(msg) - 1] = '\0';
      log_line(msg);
    } else {
      primary_ok = 1;
      g_hook_installed = 1;
      log_line("hook installed via internal MinHook: 0x490250");
    }
  }

  status = MH_CreateHook(
    (LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_RELOAD,
    (LPVOID)&hook_bootstrap_reload,
    &g_orig_bootstrap_reload
  );
  if (status != MH_OK) {
    _snprintf(msg, sizeof(msg) - 1, "secondary hook skipped: MH_CreateHook %d", (int)status);
    msg[sizeof(msg) - 1] = '\0';
    log_line(msg);
  } else {
    status = MH_EnableHook((LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_RELOAD);
    if (status != MH_OK) {
      _snprintf(msg, sizeof(msg) - 1, "secondary hook skipped: MH_EnableHook %d", (int)status);
      msg[sizeof(msg) - 1] = '\0';
      log_line(msg);
    } else {
      g_hook_reload_installed = 1;
      log_line("hook installed via internal MinHook: 0x4908C0");
    }
  }

  return primary_ok ? 1 : (g_hook_reload_installed ? 1 : 0);
}

static void uninstall_hook_minhook(void) {
  if (g_hook_reload_installed) {
    MH_DisableHook((LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_RELOAD);
    MH_RemoveHook((LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_RELOAD);
  }
  if (g_hook_installed) {
    MH_DisableHook((LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_INIT);
    MH_RemoveHook((LPVOID)(uintptr_t)WOW_ADDR_BOOTSTRAP_INIT);
  }
  if (g_hook_installed || g_hook_reload_installed) {
    MH_Uninitialize();
  }
  g_orig_bootstrap_init = NULL;
  g_orig_bootstrap_reload = NULL;
  g_lua_registered = 0;
  g_hook_installed = 0;
  g_hook_reload_installed = 0;
}

static void __cdecl hook_bootstrap_init(void) {
  wow_bootstrap_init_t original = (wow_bootstrap_init_t)g_orig_bootstrap_init;
  if (original) {
    original();
  }
  register_lua_functions();
}

static void __cdecl hook_bootstrap_reload(void) {
  wow_bootstrap_init_t original = (wow_bootstrap_init_t)g_orig_bootstrap_reload;
  if (original) {
    original();
  }
  register_lua_functions();
}

static DWORD WINAPI worker_thread(LPVOID unused) {
  WSADATA wsa;
  (void)unused;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    return 0;
  }

  lock_state();
  apply_socket_config_locked();
  unlock_state();

  while (InterlockedCompareExchange(&g_running, 1, 1) == 1) {
    DWORD now = GetTickCount();

    process_network(now);

    if (now - g_last_prune_ms >= 1000) {
      g_last_prune_ms = now;
      lock_state();
      prune_clients_locked(now);
      unlock_state();
    }

    Sleep(20);
  }

  lock_state();
  close_socket_locked();
  close_asset_socket_locked();
  close_mpq_archive_locked();
  unlock_state();
  WSACleanup();
  return 0;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    char msg[128];
    init_paths();
    InitializeCriticalSection(&g_lock);
    InterlockedExchange(&g_lock_ready, 1);
    DisableThreadLibraryCalls(module);
    install_hook_minhook();
    g_asset_job_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_asset_worker_running, 1);
    g_asset_worker = CreateThread(NULL, 0, asset_worker_thread, NULL, 0, NULL);
    InterlockedExchange(&g_running, 1);
    g_worker = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
    _snprintf(msg, sizeof(msg) - 1, "PipBoyBridge attached %s", PIPBOY_BUILD_TAG);
    msg[sizeof(msg) - 1] = '\0';
    log_line(msg);
  } else if (reason == DLL_PROCESS_DETACH) {
    InterlockedExchange(&g_asset_worker_running, 0);
    if (g_asset_job_event) {
      SetEvent(g_asset_job_event);
    }
    if (g_asset_worker) {
      WaitForSingleObject(g_asset_worker, 2000);
      CloseHandle(g_asset_worker);
      g_asset_worker = NULL;
    }
    InterlockedExchange(&g_running, 0);
    if (g_worker) {
      WaitForSingleObject(g_worker, 2000);
      CloseHandle(g_worker);
      g_worker = NULL;
    }
    uninstall_hook_minhook();
    if (InterlockedCompareExchange(&g_lock_ready, 1, 1) == 1) {
      lock_state();
      close_socket_locked();
      close_asset_socket_locked();
      clear_asset_jobs_locked();
      close_mpq_archive_locked();
      unlock_state();
      InterlockedExchange(&g_lock_ready, 0);
      DeleteCriticalSection(&g_lock);
    }
    if (g_asset_job_event) {
      CloseHandle(g_asset_job_event);
      g_asset_job_event = NULL;
    }
  }
  return TRUE;
}
