#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "../third_party/minhook/include/MinHook.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")

#define MAX_CLIENTS 64
#define MAX_PATH_BUF 1024
#define MAX_PAYLOAD 32768
#define CLIENT_TIMEOUT_MS 10000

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

static CRITICAL_SECTION g_lock;
static LONG g_lock_ready = 0;

static Client g_clients[MAX_CLIENTS];
static char g_game_dir[MAX_PATH_BUF];

static char g_bind_ip[64] = "0.0.0.0";
static int g_bind_port = 38442;
static int g_enabled = 1;
static DWORD g_last_prune_ms = 0;

static int g_lua_registered = 0;
static int g_hook_installed = 0;
static int g_hook_reload_installed = 0;
static void* g_orig_bootstrap_init = NULL;
static void* g_orig_bootstrap_reload = NULL;
static DWORD g_last_register_log_ms = 0;

static int g_ime_seq = 0;
static char g_ime_payload[MAX_PAYLOAD];
static int g_ime_payload_len = 0;

static void log_line(const char* line);
static int install_hook_minhook(void);
static void uninstall_hook_minhook(void);
static void __cdecl hook_bootstrap_init(void);
static void __cdecl hook_bootstrap_reload(void);
static void register_lua_functions(void);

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
  size_t len;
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
  len = (size_t)(q - p);
  if (len >= out_cap) len = out_cap - 1;
  memcpy(out, p, len);
  out[len] = '\0';
  return 1;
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
  if (g_enabled) {
    open_socket_locked();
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
  char ime_json[MAX_PAYLOAD];
  char text_b64[MAX_PAYLOAD];
  int discover_len;
  int ime_len;
  int ime_ok = 0;
  int seq = 0;
  int submit = 0;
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
      if (seq > 0) {
        g_ime_seq = seq;
      }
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
  }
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
  char msg[160];
  const char* arg_ip = NULL;
  int new_port = 0;
  int new_enabled = 1;
  unsigned long parsed_ip;
  (void)edx_unused;

  lock_state();
  _snprintf(new_ip, sizeof(new_ip) - 1, "%s", g_bind_ip);
  new_ip[sizeof(new_ip) - 1] = '\0';
  new_port = g_bind_port;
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

  if (new_port < 1024 || new_port > 65535) {
    log_line("PipBoy_NativeInit got invalid port; fallback to 38442");
    new_port = 38442;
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
  g_enabled = new_enabled ? 1 : 0;
  apply_socket_config_locked();
  unlock_state();

  _snprintf(msg, sizeof(msg) - 1, "PipBoy_NativeInit applied enabled=%d bind=%s:%d",
            g_enabled, g_bind_ip, g_bind_port);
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
  register_fn("PipBoy_NativePollIme", (void*)&pb_lua_poll_ime);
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
  unlock_state();
  WSACleanup();
  return 0;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    init_paths();
    InitializeCriticalSection(&g_lock);
    InterlockedExchange(&g_lock_ready, 1);
    DisableThreadLibraryCalls(module);
    install_hook_minhook();
    InterlockedExchange(&g_running, 1);
    g_worker = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
    log_line("PipBoyBridge attached");
  } else if (reason == DLL_PROCESS_DETACH) {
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
      unlock_state();
      InterlockedExchange(&g_lock_ready, 0);
      DeleteCriticalSection(&g_lock);
    }
  }
  return TRUE;
}
