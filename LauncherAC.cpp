// ============================================================
//  FORJAREX ANTI-CHEAT - LauncherAC.cpp  (PRODUCTO FINAL v9.5)
//  v9.5: textos ocultos (listas de deteccion, rutas de la API) con OBFW/OBFA;
//        manda el SHA-256 de su .exe ("exeHash") para que la API acepte solo
//        launchers ORIGINALES; procesos "ignorados" solo si estan en Windows.
//
//  CAMBIOS v10.0 (PLATAFORMA DENTRO DEL LAUNCHER):
//   - Dos modos de ventana:
//       * PLATAFORMA (sesion iniciada, proteccion APAGADA y el CS cerrado):
//         ventana grande y redimensionable. A la izquierda el panel del
//         anti-cheat (boton "Activar proteccion") y el menu; a la derecha la
//         web de FORJAREX (panel, perfil, estadisticas, jugadores, equipos,
//         rankings, torneos, scrims, servidores, foro, mensajes...) con la
//         sesion YA iniciada (el launcher la pide a /api/launcher/web-session).
//       * COMPACTO (login, o proteccion activa / esperando el CS / CS abierto):
//         la ventana de siempre (420x580), igual que en v9.5.
//   - Al apretar "Activar proteccion" el panel web se DESTRUYE por completo
//     (se cierran los procesos msedgewebview2.exe) ANTES de esperar el CS:
//     mientras se juega no queda nada de la web consumiendo RAM/CPU.
//   - El panel web usa Microsoft Edge WebView2 (viene con Windows 10/11). Si
//     no esta instalado, el panel ofrece instalarlo; el anti-cheat funciona igual.
//   - Solo navega por forjarex.com: cualquier otro link se abre en el navegador.
//   - Los DLL de WebView2 estan firmados por Microsoft: el Watchdog (modulos
//     del launcher) los clasifica como FIRMADO y no los marca.
//
//  CAMBIOS v10.1 (SCRIMS):
//   - Scrims en servidor propio sin modulo: la API manda en el latido el
//     servidor de la scrim ("watchServer") y el launcher responde si su CS
//     esta conectado ahi (como mucho una lectura de memoria cada 30 s).
//
//  COMPILAR v10.0 (ademas de lo de siempre):
//   - Visual Studio: Proyecto > Administrar paquetes NuGet > instalar
//     "Microsoft.Web.WebView2". En Propiedades del proyecto > WebView2 >
//     "WebView2 loader preference" = Static (asi NO hace falta llevar
//     WebView2Loader.dll al lado del .exe).
//   - Linea de comandos: agregar /I <paquete>\build\native\include y
//     /LIBPATH:<paquete>\build\native\<x86|x64> (WebView2LoaderStatic.lib,
//     se enlaza solo con el #pragma de abajo) + ole32.lib version.lib.
//
//  CAMBIOS v9.4:
//   - Horas jugadas = tiempo con el launcher abierto y la sesion iniciada. Con
//     la proteccion apagada se manda un ping cada 60 s a /api/launcher/ping (con
//     la proteccion activa ya cuenta el heartbeat de cada 5 s). El servidor suma.
//   - ReportDisconnect: ya no manda el tiempo de actividad de Windows cuando se
//     cierra sesion sin haber activado la proteccion.
//
//  CAMBIOS v9.3:
//   - TOKEN NUEVO EN CADA ACTIVACION: al apretar "Activar proteccion" se pide un
//     token nuevo a /api/launcher/renew-token (el anterior queda invalidado) y se
//     escribe en los .cfg del juego antes de abrir el CS. Si la proteccion se
//     desactiva, al volver a activarla se usa otro token.
//
//  CAMBIOS v9.2:
//   - El token tambien se escribe en cstrike\config.cfg y cstrike\userconfig.cfg
//     (el motor guarda los setinfo en config.cfg al cerrar y los recarga al abrir,
//     pisando el token nuevo de autoexec.cfg). Ya no hace falta "exec autoexec.cfg".
//
//  CAMBIOS v9.1 (fix "anti-cheat desactivado" con el launcher abierto):
//   - El token se escribe en autoexec.cfg APENAS se detecta hl.exe (antes del
//     escaneo de carpeta) y tambien al iniciar sesion, usando la ultima ruta del
//     juego guardada en %APPDATA%\Forjarex\gamepath.txt. Antes se escribia
//     despues del escaneo y el juego ya habia cargado el token VIEJO
//     -> la API respondia unknown_token.
//   - forj_check: se leen regiones privadas de hasta 512 MB en bloques de 1 MB
//     (antes solo <= 1 MB, y el buffer de consola del motor es mas grande) y se
//     busca el texto en ASCII y en UTF-16 (consola VGUI2). No se reintenta el
//     mismo desafio viejo dos veces en una pasada.
//  Compilar: cl /EHsc LauncherAC.cpp /link bcrypt.lib wintrust.lib gdiplus.lib
//            d3d11.lib dxgi.lib user32.lib gdi32.lib shell32.lib advapi32.lib
//            wininet.lib psapi.lib dwmapi.lib uxtheme.lib rpcrt4.lib crypt32.lib
//
//  CAMBIOS v9.0 (lectura del servidor de juego para el forj_check):
//   - El launcher ahora LEE de la RAM de hl.exe la direccion del servidor al
//     que esta conectado el cliente y la manda en el JSON de
//     /api/integrity/report-math como "server":"IP_publica:puerto".
//   - Con eso el server.js puede activar REQUIRE_GAME_SERVER_MATCH = true y
//     verificar que el desafio forj_check lo resolvio el MISMO servidor que
//     lo pidio (el modulo AMXX manda su IP:puerto en set-challenge v3.6+).
//   - Estrategia de lectura (en este orden):
//       1) Buscar el patron binario del netadr_t del engine en las regiones
//          MEM_PRIVATE de hl.exe (funciona en la mayoria de builds).
//       2) Fallback: parsear "connect IP:PORT" de la linea de comandos del
//          proceso si el engine la dejo en memoria.
//     Si nada matchea, se manda "server":"" y el server-side rechaza el
//     forj_check (mejor no proteger que proteger mal).
//   - El server detectado se cachea por sesion: si el desafio llega antes de
//     que el engine tenga la direccion, se reintenta hasta 3 veces.
//
//  CAMBIOS v8.9 (resiliencia ante cortes de red / API caida):
//   - Cola local persistente cifrada para bans/reportes; se reintenta en cada
//     heartbeat OK y al reactivar; idempotencia por reportId.
//   - Heartbeat con tolerancia: cierra tras 3 fallos seguidos (~15 s).
//
//  ... (historial v8.8 y anteriores igual que en el archivo original) ...
// ============================================================

#include <windows.h>
#include <windowsx.h>
#include <process.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <unordered_set>
#include <bcrypt.h>
#include <psapi.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <algorithm>
#include <wininet.h>
#include <fstream>
#include <memory>
#include <map>
#include <set>
#include <shlobj.h>
#include <shellapi.h>
#include <sstream>
#include <intrin.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <math.h>
#include <time.h>
#include <rpc.h>
#include <evntrace.h>
#include <evntcons.h>
#ifndef EVENT_TRACE_SYSTEM_LOGGER_MODE
#define EVENT_TRACE_SYSTEM_LOGGER_MODE 0x02000000   // Windows 8+
#endif
#include <gdiplus.h>
#include <functional>
// v10.0: panel de la plataforma. Header del paquete NuGet Microsoft.Web.WebView2.
#include "WebView2.h"

// ============================================================
//  TEXTOS OCULTOS (v9.5)
//  OBFW(L"...") / OBFA("...") guardan el texto CIFRADO dentro del .exe (XOR
//  con una clave distinta en cada uso, calculada al compilar) y lo arman recien
//  al ejecutarse. Asi un descompilador / "strings" no ve las listas de
//  deteccion ni las rutas de la API. La clave se lee por 'volatile' para que
//  el optimizador no vuelva a armar el texto en claro al compilar.
// ============================================================
namespace fxobf {
    constexpr unsigned Mix(unsigned k, size_t i) { return (k * 2654435761u + (unsigned)i * 40503u) >> 7; }
    template <size_t N, unsigned K> struct W {
        wchar_t d[N];
        constexpr W(const wchar_t(&s)[N]) : d{} { for (size_t i = 0; i < N; i++) d[i] = (wchar_t)(s[i] ^ (wchar_t)(Mix(K, i) & 0xFFFF)); }
        std::wstring dec() const {
            volatile unsigned k = K;
            std::wstring r(N - 1, L'\0');
            for (size_t i = 0; i + 1 < N; i++) r[i] = (wchar_t)(d[i] ^ (wchar_t)(Mix(k, i) & 0xFFFF));
            return r;
        }
    };
    template <size_t N, unsigned K> struct A {
        char d[N];
        constexpr A(const char(&s)[N]) : d{} { for (size_t i = 0; i < N; i++) d[i] = (char)(s[i] ^ (char)(Mix(K, i) & 0xFF)); }
        std::string dec() const {
            volatile unsigned k = K;
            std::string r(N - 1, '\0');
            for (size_t i = 0; i + 1 < N; i++) r[i] = (char)(d[i] ^ (char)(Mix(k, i) & 0xFF));
            return r;
        }
    };
}
// Clave: __COUNTER__ (distinta en cada uso) + la hora de compilacion (cambia en
// cada build). NO se usa __LINE__: con "Editar y continuar" (/ZI) de Visual
// Studio __LINE__ no es constante y da el error C2975.
#define FXOBF_KEY ((unsigned)(((unsigned)(__COUNTER__ + 1) * 104729u) ^ ((unsigned)__TIME__[7] * 7919u + (unsigned)__TIME__[6] * 131u + (unsigned)__TIME__[4] * 31u + (unsigned)__TIME__[3]) ^ 0x5A17C3u) | 1u)
#define OBFW(s) ([]() -> std::wstring { constexpr ::fxobf::W<sizeof(s) / sizeof(wchar_t), FXOBF_KEY> o_(s); return o_.dec(); }())
#define OBFA(s) ([]() -> std::string { constexpr ::fxobf::A<sizeof(s), FXOBF_KEY> o_(s); return o_.dec(); }())
#include <d3d11.h>
#include <dxgi1_2.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "version.lib")
#ifndef FX_WV2_SIN_PRAGMA   // definilo si tu proyecto ya enlaza el loader de WebView2 por NuGet
#pragma comment(lib, "WebView2LoaderStatic.lib")
#endif

// ============================================================
//  CONFIGURACION
// ============================================================
const std::string LAUNCHER_VERSION = "1.0.1";
const SIZE_T MANUALMAP_MIN_BYTES = 8 * 1024;
const SIZE_T MAX_SCAN_REGION_BYTES = 1 * 1024 * 1024;
static const std::wstring g_apiDomain = OBFW(L"api.forjarex.com");
const wchar_t* API_DOMAIN = g_apiDomain.c_str();
const int        API_PORT = 443;
const bool       USE_HTTPS = true;
const bool       DEBUG_MODE = false;

// ============================================================
//  PALETA v8 - "Clean Slate"
// ============================================================
#define C_BG         RGB(15,  16,  20)
#define C_SURFACE    RGB(22,  23,  28)
#define C_SURFACE2   RGB(31,  32,  39)
#define C_TAB_ON     RGB(52,  38,  28)
#define C_LINE       RGB(40,  41,  48)
#define C_LINE2      RGB(66,  62,  64)
#define C_TEXT       RGB(236, 239, 244)
#define C_TEXT2      RGB(165, 169, 180)
#define C_TEXT3      RGB(112, 116, 128)
#define C_WHITE      RGB(255, 255, 255)

#define C_ACCENT     RGB(255, 122, 24)   // naranja FORJAREX (#ff7a18), igual que la web
#define C_ACCENT_H   RGB(255, 154, 60)
#define C_ACCENT_P   RGB(224, 98,  6)
#define C_ACCENT_BG  RGB(56,  32,  14)
#define C_ON_ACCENT  RGB(17,  17,  17)   // texto oscuro sobre naranja (como los botones de la web)

#define C_OK         RGB(34,  197, 94)
#define C_OK_BG      RGB(18,  44,  31)
#define C_WARN       RGB(234, 179, 8)
#define C_WARN_BG    RGB(50,  41,  12)
#define C_ERR        RGB(239, 68,  68)
#define C_ERR_BG     RGB(54,  20,  22)

// ============================================================
//  DIALOGO CON ESTILO (v8.6)
// ============================================================
#define FM_INFO 0
#define FM_WARN 1
#define FM_ERR  2
#define FM_OK   3

struct ForjMsgState {
    const wchar_t* titulo;
    const wchar_t* mensaje;
    int tipo;
    bool done;
    bool hoverBtn;
    RECT rcBtn;
    HFONT fTit, fMsg, fBtn;
};

static COLORREF ForjMsgColor(int tipo) {
    switch (tipo) {
    case FM_WARN: return C_WARN;
    case FM_ERR:  return C_ERR;
    case FM_OK:   return C_OK;
    default:      return C_ACCENT;
    }
}

static LRESULT CALLBACK ForjMsgProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    ForjMsgState* st = (ForjMsgState*)GetWindowLongPtrW(hWnd, GWLP_USERDATA);
    switch (msg) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc; GetClientRect(hWnd, &rc);
        int W = rc.right, H = rc.bottom;
        HDC mem = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
        HGDIOBJ ob = SelectObject(mem, bmp);
        HBRUSH bg = CreateSolidBrush(C_BG); RECT all = { 0,0,W,H }; FillRect(mem, &all, bg); DeleteObject(bg);
        COLORREF ac = ForjMsgColor(st->tipo);
        HBRUSH ba = CreateSolidBrush(ac); RECT top = { 0,0,W,4 }; FillRect(mem, &top, ba); DeleteObject(ba);
        SetBkMode(mem, TRANSPARENT);
        SelectObject(mem, st->fTit); SetTextColor(mem, C_TEXT);
        RECT rt = { 24, 22, W - 24, 52 };
        DrawTextW(mem, st->titulo, -1, &rt, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
        SelectObject(mem, st->fMsg); SetTextColor(mem, C_TEXT2);
        RECT rm = { 24, 56, W - 24, H - 62 };
        DrawTextW(mem, st->mensaje, -1, &rm, DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);
        HBRUSH bb = CreateSolidBrush(st->hoverBtn ? C_ACCENT_H : ac);
        int r = 8;
        HGDIOBJ opn = SelectObject(mem, GetStockObject(NULL_PEN));
        HGDIOBJ obr = SelectObject(mem, bb);
        RoundRect(mem, st->rcBtn.left, st->rcBtn.top, st->rcBtn.right, st->rcBtn.bottom, r, r);
        SelectObject(mem, opn); SelectObject(mem, obr); DeleteObject(bb);
        SelectObject(mem, st->fBtn); SetTextColor(mem, (ac == C_ACCENT || ac == C_WARN || st->hoverBtn) ? C_ON_ACCENT : C_WHITE);
        RECT rb = st->rcBtn;
        DrawTextW(mem, L"Aceptar", -1, &rb, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        HPEN pen = CreatePen(PS_SOLID, 1, C_LINE); HGDIOBJ op2 = SelectObject(mem, pen);
        HGDIOBJ ob2 = SelectObject(mem, GetStockObject(NULL_BRUSH));
        Rectangle(mem, 0, 0, W, H);
        SelectObject(mem, op2); SelectObject(mem, ob2); DeleteObject(pen);
        BitBlt(hdc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob); DeleteObject(bmp); DeleteDC(mem);
        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        bool h = PtInRect(&st->rcBtn, pt);
        if (h != st->hoverBtn) { st->hoverBtn = h; InvalidateRect(hWnd, &st->rcBtn, FALSE); }
        SetCursor(LoadCursor(NULL, h ? IDC_HAND : IDC_ARROW));
        return 0;
    }
    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        if (PtInRect(&st->rcBtn, pt)) { st->done = true; }
        return 0;
    }
    case WM_KEYDOWN:
        if (wParam == VK_RETURN || wParam == VK_ESCAPE || wParam == VK_SPACE) st->done = true;
        return 0;
    case WM_CLOSE: st->done = true; return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static void ForjMsg(HWND owner, const wchar_t* titulo, const wchar_t* mensaje, int tipo) {
    static bool reg = false;
    HINSTANCE hInst = GetModuleHandleW(NULL);
    if (!reg) {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ForjMsgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.lpszClassName = L"Forjarex_Dialog_v8";
        wc.style = CS_DROPSHADOW;
        RegisterClassExW(&wc);
        reg = true;
    }
    ForjMsgState st = { titulo, mensaje, tipo, false, false, {0,0,0,0}, NULL, NULL, NULL };
    st.fTit = CreateFontW(-17, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    st.fMsg = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    st.fBtn = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

    const int W = 400, pad = 24, innerW = W - pad * 2;
    HDC dc = GetDC(NULL); HGDIOBJ of = SelectObject(dc, st.fMsg);
    RECT rmsg = { 0, 0, innerW, 0 };
    DrawTextW(dc, mensaje, -1, &rmsg, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, of); ReleaseDC(NULL, dc);
    int msgH = rmsg.bottom - rmsg.top;
    int H = 22 + 30 + 10 + msgH + 24 + 42 + pad;
    st.rcBtn.right = W - pad; st.rcBtn.left = st.rcBtn.right - 120;
    st.rcBtn.bottom = H - pad; st.rcBtn.top = st.rcBtn.bottom - 42;

    RECT wa = { 0,0,0,0 }; SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int px = wa.left + ((wa.right - wa.left) - W) / 2;
    int py = wa.top + ((wa.bottom - wa.top) - H) / 2;
    if (px < 0) px = 100; if (py < 0) py = 100;

    BOOL ownerWasEnabled = (owner && IsWindow(owner)) ? IsWindowEnabled(owner) : FALSE;
    if (owner && IsWindow(owner)) EnableWindow(owner, FALSE);
    HWND hDlg = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
        L"Forjarex_Dialog_v8", titulo, WS_POPUP,
        px, py, W, H, owner, NULL, hInst, NULL);
    if (hDlg) {
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, (LONG_PTR)&st);
        ShowWindow(hDlg, SW_SHOW);
        SetForegroundWindow(hDlg);
        MSG m;
        while (!st.done && IsWindow(hDlg) && GetMessageW(&m, NULL, 0, 0)) {
            if (m.message == WM_KEYDOWN && (m.wParam == VK_RETURN || m.wParam == VK_ESCAPE || m.wParam == VK_SPACE)) st.done = true;
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    if (owner && IsWindow(owner) && ownerWasEnabled) EnableWindow(owner, TRUE);
    if (hDlg && IsWindow(hDlg)) DestroyWindow(hDlg);
    if (owner && IsWindow(owner)) SetForegroundWindow(owner);
    if (st.fTit) DeleteObject(st.fTit);
    if (st.fMsg) DeleteObject(st.fMsg);
    if (st.fBtn) DeleteObject(st.fBtn);
}

// ============================================================
//  PALABRAS PROHIBIDAS / EXTENSIONES
// ============================================================
const std::vector<std::wstring> PalabrasProhibidas = {
    OBFW(L"aimbot"),OBFW(L"triggerbot"),OBFW(L"autobunnyhop"),OBFW(L"wallhack"),OBFW(L"speedhack"),
    OBFW(L"norecoil"),OBFW(L"autoshoot"),OBFW(L"silentaim"),OBFW(L"chams"),OBFW(L"skinchanger"),
    OBFW(L"antiaim"),OBFW(L"fakeangle"),OBFW(L"rageaimbot"),OBFW(L"aimlock"),OBFW(L"demochecker"),
    OBFW(L"legitbot"),OBFW(L"demobypass"),OBFW(L"boxesp"),OBFW(L"ragebot")
};
const std::vector<std::wstring> ExtensionesPeligrosas = {
    OBFW(L".dll"),OBFW(L".exe"),OBFW(L".asi"),OBFW(L".bat"),OBFW(L".cmd"),OBFW(L".lua"),
    OBFW(L".py"),OBFW(L".dll64"),OBFW(L".drv"),OBFW(L".sys"),OBFW(L".ocx")
};

// ============================================================
//  PANTALLAS
// ============================================================
enum class Screen { LOGIN, REGISTER, MAIN };
enum class MainTab { STATUS, DETAILS };

// ============================================================
//  GLOBALES UI
// ============================================================
HWND   hMainWnd = NULL;
Screen g_screen = Screen::LOGIN;
MainTab g_mainTab = MainTab::STATUS;

HWND hLoginNickEdit = NULL;
HWND hLoginPassEdit = NULL;
HWND hBtnLogin = NULL;
HWND hBtnGoRegister = NULL;

HWND hRegNickEdit = NULL;
HWND hRegPassEdit = NULL;
HWND hRegPass2Edit = NULL;
HWND hRegEmailEdit = NULL;
HWND hBtnRegister = NULL;
HWND hBtnGoLogin = NULL;

HWND hBtnActivar = NULL;
HWND hBtnLogout = NULL;
HWND hBtnTabStatus = NULL;
HWND hBtnTabDetails = NULL;

// v10.0: controles del modo PLATAFORMA
HWND hBtnAtras = NULL;        // id 60
HWND hBtnAdelante = NULL;     // id 61
HWND hBtnRecargar = NULL;     // id 62
HWND hBtnNavegador = NULL;    // id 63  "Abrir en el navegador"
HWND hBtnInstalarWV = NULL;   // id 64  "Instalar WebView2"
HWND hBtnReintentarWV = NULL; // id 65  "Reintentar"
HWND hBtnModo = NULL;         // id 66  "Modo optimizado" (plataforma) / "Mostrar panel" (compacto)
HFONT hFontSym = NULL;        // flechas de la barra de herramientas

HFONT hFontTitle = NULL;
HFONT hFontH1 = NULL;
HFONT hFontH2 = NULL;
HFONT hFontBody = NULL;
HFONT hFontLabel = NULL;
HFONT hFontSmall = NULL;
HFONT hFontSmallB = NULL;
HFONT hFontBtn = NULL;
HFONT hFontInput = NULL;
HFONT hFontBig = NULL;
HFONT hFontMono = NULL;
HFONT hFontLogo = NULL;

HDC      g_memDC = NULL;
HBITMAP  g_memBmp = NULL;
HGDIOBJ  g_memOldBmp = NULL;
UINT_PTR g_uiTimer = 0;
CRITICAL_SECTION g_csUi;

// ============================================================
//  ESTADO
// ============================================================
bool         AntiCheatActivo = false;
bool         UsuarioAutenticado = false;
int          EstadoBoton = 0;
volatile bool EsperandoHL = false;   // volatile: lo leen y cambian varios hilos
bool         EscaneoPrevioCompletado = false;
std::wstring NickActual = L"";
std::wstring RutaJuegoDetectada = L"";
std::string  UltimoDesafio = "";
std::string  SessionToken = "";
std::string  MyHWID = "";
std::string  MyMAC = "";
std::string  MySteamID = "";
std::string  MyHWIDLegacy = "";
std::string  g_savedPassPlain = "";

bool         g_pcJustLinked = false;
std::string  g_serverNick = "";

HANDLE           g_hGameProcess = NULL;
CRITICAL_SECTION g_csGameProcess;
HANDLE           g_hMutex = NULL;
DWORD            g_LauncherPID = 0;

DWORD g_sessionStartTick = 0;
int   g_scansTotal = 0;
int   g_threatsBlocked = 0;
std::string g_lastScanTime = "Nunca";

std::unordered_set<std::wstring> ListaHashes = {
    // ---- Steam Legacy (y lista anterior) ----
    L"f05b2eeb851b174ef2b39c4728687915648ae33780a65cdf7f0c7ce99e6a67af", // a3dapi.dll
    L"f5522d2c936de8d53f97a6ec439d8f8391cb50a0bc6008a399f9454c00929d35", // avcodec-53.dll
    L"ac1f83180e07ac2b3d1e6f80f94aee0b2591be13e8a1fe63998cf7f0a9f18f1e", // avformat-53.dll
    L"84e6875f1869b8cfd73525f0c04f1bf2cf0d0d08b1226f62cfd44ff14fe0345d", // avutil-51.dll
    L"b2b88a7555e598d5d84957de6e60c66260bd1683e2ef7a0008d17f55ce5bd790", // chromehtml.dll
    L"5a773054ad19f33adbcb77201e44cec9a3698bdd22e352df028c165a9e75600d", // Core.dll
    L"897c24e94f78d130171584bfc3fb29cbf3af67db04253ce431d340a6b665a83b", // WinCSX.exe
    L"01c93a645f75658f959fd50d029b0dad7fb6fbfd2b3a5ba992c3112b5e837147", // amxmodx_mm.dll
    L"a2477166137f9a937cff3532cdd24eb9e183f661a294ff54c649f9a389261e51", // cstrike_amxx.dll
    L"3555a509a334d88f2a460d3689320affca72d0b6aa37e5b4fff5e22b68ce7a7e", // csx_amxx.dll
    L"b0a31fc51f1a8f732089e06c6756ced928a2eee5224a67871cbb3396c6441d16", // engine_amxx.dll
    L"fbccfe557bb1900e00dd02c5d7a856e4f94ff44c41093a5fcf66a10cc1f66a95", // fakemeta_amxx.dll
    L"285f223f36479532badbfe7698a9e4d3722704f674c4573444a0a2c830295930", // fun_amxx.dll
    L"9d78975d975e1ae4f28b007af65ea9bd56f53b5648834bf1f1c46b6e9b176df2", // geoip_amxx.dll
    L"e92979d0acf546ca6d4e06a70aafffa4180fc6fb1ead4d68fd2ac73d9268b8c2", // hamsandwich_amxx.dll
    L"4498b29e264a6f1bbbe6091f687de333965b67d8db09a2637f013dd58cd87953", // mysql_amxx.dll
    L"4a22985ec580f08d9aa3c71f0222e3f013a1a14b2ea689fec244924c47bf8e8d", // nvault_amxx.dll
    L"1d3793c8849406e64aaa7b1fd2a804026582d813f1f383a80efa6108ccff8cfc", // regex_amxx.dll
    L"4e379be49523a56ebe3bbdc8c04c9a5e7da0578c023a080c3c2fdbed2e87a73b", // sockets_amxx.dll
    L"afede3c58feebf447cb3f500d3a8d86e55748ed4be74c83a49125559d6ced8fa", // sqlite_amxx.dll
    L"e1e31579d044f490681598772244a791bde475f36f3d0823a9840077012a792f", // amxxpc.exe
    L"6b7abd0a01c55a64e3ea0548dc213e4af1994e9091eb4da13f70c66e8c5cc105", // amxxpc32.dll
    L"69cea50f7dd78f67534b4c8cb057a34c97f136e8a118a93af512e08c6997dea9", // compile.exe
    L"e9b9a6e9205c563c37123763c4fce924a00c08f429f177da2b81bcf2fb86e0ac", // forjarex_mm.dll
    L"5b56eab3f0ec35b59f1e801dbab38315955fa2601105615e5b81bc1f28383fb2", // metamod.dll
    L"608b84136d6b898f7015832928515a122f8fed5695fd858493d7a2fab1e9477b", // podbot_mm.dll
    L"ef7a0f40989cb79ba95d40f528534da36866892ee871147ca82e133b7a5edc3d", // client.dll
    L"bddf7652e04245de0d302dfb829f597c2e07177d7bafbde5b5cc8005a9c59cb2", // csbot.dll
    L"1de43e39dc9b085d5b0fe7920c520a319a8244532835c9ef7a4f5da930bace54", // mp.dll
    L"99efa57f58eee4ee676fa76a266d993065cd30ce8d2f19a27af161e0a6ef302b", // ReVoiceDecoder.exe
    L"bbe1a85e2089fa5ea423064d7534f00157da066b9158e95e3e97874a34665f23", // UnrealDemoScanner2.exe
    L"f5390b2a0df777991cebe936045f19d85195eff03a947dda480a4606082c2181", // DemoPlayer.dll
    L"d73c38f0a90e04aedc66a20599faea2449aa345f6a124436ab655ecb02c151a2", // FileSystem_Stdio.dll
    L"2004185c3aa8f14242bf1c3a23188e1626622071971e1f1026ded94aa7f8dca9", // Forjarex_HashTool.exe
    L"08ae290d025e3e3000f5264dce450e78d25ba1d931ff10f3e7992addbf44791a", // hl.exe
    L"f382d8f879ed576ced9c472efc9d34fe9a1ce56031ee0b4d22b0e40127f460c9", // hltv.exe
    L"be45f76049a133392423679d334c69c8e1e7e82dc873eebdd229ea0341ba1b10", // hw.dll
    L"a20010e097e5a4ae7f7065da7b290cb535d1ef98a6a7cc299a343e26d688aa5d", // icudt.dll
    L"391b7e66004d7845f5caa7d70f106dac7d0b49538954c55601ed7b5985c3d699", // libcef.dll
    L"3231d251c8aa4003b3b23196fe849b97c5ea3ac2d3549980e83bceb9078b4cf7", // Mss32.dll
    L"dd69f9509a50db36ea6f69f5f572c300dead7f0054801a255feb556e00a453ec", // mssmp3.asi
    L"e99de0f5e95a70b84596a66aa1af8eb7f20cb9816e1fc67dbdd8f0feab1b26ac", // mssvoice.asi
    L"b16954a16690755c0ed5970d9b6263a5913fd2b318ef2f2e75f3580259fa52f0", // ServerBrowser.dll
    L"64a288e7aa3c1c45bfe720c545cc38ac931627323209baf2c255a918d3f0272d", // proxy.dll
    L"f1be4b46ac46bc9a26ae017c95711e5aedc11ed602908b62eface4e8d2b28aba", // SDL2.dll
    L"8c073e0d2ca39d1e986bec348f988303357be5c495ccf6e0415802b86eae3534", // steam_api.dll
    L"699870423ee279e31646a03ae9f217a137902a9c8db143ffec056caba7bbafac", // sw.dll
    L"d01fdda605db55e00c399b9d4773097ddbf6e64709a0125621d66093cc02df42", // swds.dll
    L"55e64559ba6acc4c0efc3bef92382714a6b9b8a4bd4696e8c920e709c803b250", // tier0.dll
    L"684fb5615f0c3ab7d07fcf5503eb214d064c70e25eb0eb22bbf043b4d73c162f", // GameUI.dll
    L"efe9673812f2603612679327ac2312cdca68317821d977f8986174e6dd062bdf", // particleman.dll
    L"f93e9f324c209118263b65644fa1f471e24a99dc3510c1763a733db9f3b01e91", // vgui.dll
    L"5ed6b4b10317ea24f41e4b825fd68bb09dc16c301c7267b0b355656f88b112b6", // vgui2.dll
    L"f8ce56ba4d4a0a8c1192d31736b4420efe0b8efcdb39805203e0344f290b3b04", // vstdlib.dll
    // ---- Cs Forjarex ----
    L"ae5252f5e51e929e67496528718bbae74009de57709c9d0f2533adcf7b8f10c6", // cd-client-4_33_4-en.exe
    L"e773f3f3510958b659a3ddbf2c0f14cceb7c2695a10a56a0e0f86a1c18d36499", // Core.dll
    L"1dbddceb74daa150921db3f201c9ed66c2e399884bd10f5674b06e5133c455f2", // client.dll
    L"49adde65c277cfdb95b797f038577f742544ee6e2cd6363c83c2143c2b1edd12", // mp.dll
    L"0d4b275f13464c8505dc863a17202ec77d255fef072bf58156b9e28cd0718892", // mp_original.dll
    L"8564b2f4c76aac5eb645514bd8fb82a1f57009557c506c0fcef3ce5b2ee078cf", // dbg.dll
    L"860f2d369c46831584aa827ff10a49b563f72e596d13c2c11058c87b73d0bd7d", // DemoPlayer.dll
    L"e8e9c75a3b7a3d7d7b6b41e44f32c2841e8e40dd97b522707f9dc727eb86a13d", // FileSystem_Stdio.dll
    L"3cc7d8f6dcf5f3c34c0544c3266f351441fd78c762c98872f5eb962a7b5549a8", // FileSystem_Steam.dll
    L"2a007edad186399dd81ced73eeaae75130e61cfd2a946fea6aedaf5136dc2411", // 3dfxgl.dll
    L"aebc2327f2fb8c26340377b717eee79194d411e1ca6e4239c5c9c629dd6447c9", // hl.exe
    L"bcd35ab8e7c1f56b4354567e8e5ca74efa9ecbf60dd84a820e50cfdfb1f4dcf1", // hlds.exe
    L"ac776fff7078cd4d8e68ab1da54cb033b16568f790ff645490ea8eda159a4cb6", // hltv.exe
    L"e3faf0b5f1f694b02208ee905148d7febcde9eb8ea093c1251ce6a3dda1bb65e", // hw.dll
    L"d3f3217fac27bcaf06bd47174eac0f20f0b00b71d96762962d141f646308a5a6", // Mp3dec.asi
    L"fe62f1eb6ba407df77619d16927abbefad3c726014f6bd1f8c37a7c3d6b781cc", // Mss32.dll
    L"d08c3d1051c62429f66c0c6cbaa6acae13f0b8b7e41d0b7482a1810a85984ead", // Mssv12.asi
    L"ff4364a198f695dc95285cc66b6758635bae6ee099bef32f2d3de9691e295a17", // Mssv29.asi
    L"6878ce1984264b2afcba5e1c2596253bc6139862d7162bfa8f05ff8f3cc21410", // Checkers.dll
    L"bd4529ab4bbbfd7a8f746c4c7d6e943dbb01a0413caef83ced5e119f98198e8d", // Chess.dll
    L"57b9df00bcc176a9ef5632bbd20dc7f9462b48f70a7e5a9d5bb266441e6cb939", // Go.dll
    L"f653fc0953c69d03499056876b7ff729adacbf8b6d823a1033da379efff89b60", // Hearts.dll
    L"3666ca5924390f3c4476c95776c0fcdddcf7e573c8599bd11148204568cd0061", // Spades.dll
    L"cc4bef3bc834fd0b1f69377b0717c2c501d320162375f1eba578f33fa1d29ae3", // AdminServer.dll
    L"459925dba1c3c3e3d642a8ac193431ebe33d7fb216e3080fcf0aa27cae79cfbc", // TrackerNET.dll
    L"3361a00a59c28a9517cbb0140bba1a3f3e404facda90b3a5c347ac8939a442b4", // TrackerUI.dll
    L"32aa55403b7f5aa3e816ae05b1ea7624865a46800931e9483b9feafc841b62d7", // ServerBrowser.dll
    L"cef39012948c8d8b4dec5e73980b5623993d39caefb1d0e577efa968c866ce07", // proxy.dll
    L"cd7a2cc4bd64f6b96adb01b4b6a936311ed52e7fb1514aab19a14652be95387f", // Steam.dll
    L"8a6e0db0ba6b3485d82128ed629d9c4f930ab83603c11d32690de6385cac1994", // steamclient.dll
    L"91007f05a4fc6bac6d2dbfb2262561eec0da7deac21129342e76be46696addfe", // sw.dll
    L"9de6b26bb08fe29c737a453481c64d7f09c2c1a9a7b5bfa862ad77940caf8cd0", // swds.dll
    L"54d92abded54eb659b4623a342ead18c65a10f471961247036c1a9e31e923abe", // tier0_s.dll
    L"4d96abc3b38762ee2f1be7d78dcb12bdb09cfd548293701f5155845b1a57c23f", // unins000.exe
    L"aa30426673f4b5b0227fa2b6b65f7aa91abb3f8d3ad1cc81f95dbb8fcbee1c40", // client.dll
    L"2f113b556c4c1bb5fda9b03ef2048059f841065bd36df004e0450207a9c6e7a9", // GameUI.dll
    L"b57252152a3810df0ba16df18e6bf648b3cda025de19362662d36a423841f102", // hl.dll
    L"0d4472d21443de839080860a300cca6b9436508f329d33d712e5c9bc07d4d998", // vgui.dll
    L"526731daeb22fa7b4b4831f16064119847eaecd9dd7f1457a287c9c81c48ac31", // vgui2.dll
    L"0f21ec2075ba4a75e7a44c0cadc1247faed88067c93aa2a58a950e2cb0db295a", // voice_miles.dll
    L"4e0d124c2cc55f8b5a29465f037a6363e122399d0753e9e099c85c382040e867", // voice_speex.dll
    L"86d1c234c266966d424976b0f81a46495057aa7a791edc16bef5f04238720dc0", // vstdlib_s.dll
    // ---- CS BETA ----
    L"1aba951f3d3de59aec6c3a77133241dac6949dd4b1d158a77b646ad1ec7c5371", // binkawin.asi
    L"d3e3f269dca9d5cb7ab70849a75a2a07d42276d17ad993953365c0bb1488bacc", // Core.dll
    L"2da1ac83fd5a12e90d4e6b6382454f9ad4cadf6215e64733ea96bb877aabd8dc", // DemoPlayer.dll
    L"07a432b6214c6ea5ea4a988d5c8384d3ab35a531b49fe71c354f3fed5ce9f316", // FileSystem_Stdio.dll
    L"be7c061a2d36a3517c98412a06642f98985ab746e3d65c8d105d25b6ac77369c", // hl.exe
    L"be96b878e5f4be6bdd4e1ad21603c570d8ab4238542f36a7f84c4ab573ccce8c", // hlds.exe
    L"467abe578413e3a3523138336a9d6ea7623823de0f0216e625ed86fb9f035767", // hltv.exe
    L"9ba9a2db5e07598fd59afa35507a98c86162e4e15b3835177b78c11842cd2295", // hw.dll
    L"0c8dff5862b7e8209cdf9690f49a0bf4e29cc3410e9fb6ee77ed240f428b563c", // ServerBrowser.dll
    L"a4b09bc7ed1564dceb106ab7ee6307c5effe415b6715e1a882637136e12ee4ae", // proxy.dll
    L"7a7f96e8e8dd97bed0faecdf12f8b22d09ae6181659c86c94f075453cfa6d5f7", // SDL2.dll
    L"1ac139ebad2a653adff5700347274cf9816256eb5d69ae6dc43c4cf9c8532aa7", // steam_api.dll
    L"f1a1bfa6edcb96b5e0260119605bb100cf1602affb60bd7aaf969d4a7d577dd7", // sw.dll
    L"64b6872f9c2875ea7da88eb694a34e6e46f2aac7cb35fb436744f462611c03ae", // swds.dll
    L"63005b4f37607a6703eaf5fa2cf62c4a2b1254e3518eaeb77c3f0d5bab9e2e54", // tier0.dll
    L"b9b8c0c36bd19681627001c06ce2a15496da06b72315d561a12a3964e0265811", // GameUI.dll
    L"ada6fe7263d98a981a2e3f606b30013a93e39148c086b1394ea8aa0c22595232", // particleman.dll
    L"63f6a66e71814e848b7875963b22b2518a49a433110fa9663ffc84f1a78ec475", // vgui.dll
    L"542b0bd369c756b6b7ce080066c0a5f1b818c493591d76830d01b6a5343ab8a1", // vgui2.dll
    L"9de92d51d0814ac632dbb408bae9566f23aabbc3a11499dcc72cda6efc260af4", // vstdlib.dll
    // ---- Predeterminada ----
    L"b434b1c09b10b011be6c42e4154955da0c3ca46e95746988ebea1aa316a2a9f2", // client.dll
    L"6467586318f408b04b2eb0700cb8a8577f146f6124fd2c26a404ad0e4528c723", // mp.dll
};

// ============================================================
//  LISTAS EXTRA DESDE LA WEB (se SUMAN a ListaHashes y PalabrasProhibidas)
// ============================================================
// Las listas de arriba (compiladas) NO se tocan. El owner puede cargar desde el
// panel hashes permitidos, hashes PROHIBIDOS (cheats conocidos) y palabras
// extra; el launcher las baja al iniciar sesion y al activar, y usa las dos
// listas juntas. Si la API no responde, siguen valiendo las de siempre.
static SRWLOCK g_lockListasWeb = SRWLOCK_INIT;
static std::unordered_set<std::wstring> g_hashesPermitidosWeb, g_hashesProhibidosWeb;
// Archivo aprobado: lista compilada O lista de la web
static bool HashPermitido(const std::wstring& h) {
    if (h.empty()) return false;
    if (ListaHashes.count(h)) return true;
    AcquireSRWLockShared(&g_lockListasWeb);
    const bool r = g_hashesPermitidosWeb.count(h) > 0;
    ReleaseSRWLockShared(&g_lockListasWeb);
    return r;
}
// Aprobado SOLO por la lista de la web (no esta en la compilada): esos se
// confirman con el servidor en cada escaneo de carpeta.
static bool HashPermitidoSoloWeb(const std::wstring& h) {
    if (h.empty() || ListaHashes.count(h)) return false;
    AcquireSRWLockShared(&g_lockListasWeb);
    const bool r = g_hashesPermitidosWeb.count(h) > 0;
    ReleaseSRWLockShared(&g_lockListasWeb);
    return r;
}
// Cheat conocido (cargado por el owner): ban CHEAT_HASH
static bool HashProhibido(const std::wstring& h) {
    if (h.size() != 64) return false;
    AcquireSRWLockShared(&g_lockListasWeb);
    const bool r = g_hashesProhibidosWeb.count(h) > 0;
    ReleaseSRWLockShared(&g_lockListasWeb);
    return r;
}

std::map<HMODULE, std::wstring>  ModulosCargados;

// ============================================================
//  ESTRUCTURAS
// ============================================================
struct ResultadoEscaneo {
    std::wstring palabra, dllNombre, dllRutaCompleta;
    bool encontrado = false;
};
struct ResultadoMemoria {
    std::wstring palabra, dllNombre, dllRutaCompleta;
    bool encontrado = false;
    bool ejecutable = false;
    bool enModulo = false;
    DWORD_PTR base = 0, allocBase = 0, offset = 0;
    SIZE_T size = 0;
    DWORD protect = 0, type = 0;
    std::string contexto;
    std::wstring hashRegion;
};
struct ForjCheckParams {
    std::string nick, hwid, token;
};

// ============================================================
//  HELPERS GENERALES
// ============================================================
std::wstring CalcularSHA256(const std::wstring& input, bool is_file);
std::string ws2s(const std::wstring& ws);

std::string GetHWIDLegacy() {
    DWORD serial = 0;
    GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
    return std::to_string(serial);
}

std::string GetHWID() {
    static std::string cache;
    if (!cache.empty()) return cache;
    std::wstring base;

    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        wchar_t buf[128] = { 0 }; DWORD cb = sizeof(buf), type = 0;
        if (RegQueryValueExW(hk, L"MachineGuid", NULL, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS) base += buf;
        RegCloseKey(hk);
    }
    base += L"|";
    DWORD serial = 0;
    GetVolumeInformationW(L"C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
    base += std::to_wstring(serial);
    base += L"|";
    wchar_t comp[256] = { 0 }; DWORD cn = 256;
    if (GetComputerNameW(comp, &cn)) base += comp;
    base += L"|";
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    base += std::to_wstring(si.wProcessorArchitecture) + L"x" + std::to_wstring(si.dwNumberOfProcessors);

    std::wstring h = CalcularSHA256(base, false);
    cache = ws2s(h.substr(0, 32));
    if (cache.empty()) cache = GetHWIDLegacy();
    return cache;
}

std::string GetSteamID64() {
    DWORD accountId = 0, cb = sizeof(accountId), type = 0;
    HKEY hk;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        RegQueryValueExW(hk, L"ActiveUser", NULL, &type, (LPBYTE)&accountId, &cb);
        RegCloseKey(hk);
    }
    if (accountId == 0) return "";
    unsigned long long id64 = 76561197960265728ULL + (unsigned long long)accountId;
    return std::to_string(id64);
}

std::string GetMAC() {
    static std::string cached;
    if (!cached.empty()) return cached;
    UUID uuid; ZeroMemory(&uuid, sizeof(uuid));
    RPC_STATUS st = UuidCreateSequential(&uuid);
    if (st == RPC_S_OK || st == RPC_S_UUID_LOCAL_ONLY) {
        char buf[16] = { 0 };
        sprintf_s(buf, sizeof(buf), "%02X%02X%02X%02X%02X%02X",
            uuid.Data4[2], uuid.Data4[3], uuid.Data4[4],
            uuid.Data4[5], uuid.Data4[6], uuid.Data4[7]);
        std::string m(buf);
        if (m != "000000000000") { cached = m; return cached; }
    }
    cached = "000000000000";
    return cached;
}

std::wstring s2ws(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.length(), 0, 0);
    std::wstring r(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.length(), &r[0], len);
    return r;
}
std::string ws2s(const std::wstring& ws) {
    if (ws.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.length(), NULL, 0, NULL, NULL);
    std::string r(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.length(), &r[0], len, NULL, NULL);
    return r;
}
std::string GetLocalIP() {
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        struct hostent* he = gethostbyname(hostname);
        if (he && he->h_addr_list[0]) {
            struct in_addr addr;
            memcpy(&addr, he->h_addr_list[0], sizeof(struct in_addr));
            return std::string(inet_ntoa(addr));
        }
    }
    return "0.0.0.0";
}
DWORD GetProcessIdByName(const wchar_t* name) {
    DWORD pid = 0;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }
    return pid;
}
void InitWinsock() { WSADATA w; WSAStartup(MAKEWORD(2, 2), &w); }
void CleanupWinsock() { WSACleanup(); }

// ============================================================
//  CREDENCIALES PERSISTENTES
// ============================================================
static std::wstring GetCredentialsPath() {
    wchar_t appdata[MAX_PATH] = { 0 };
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, appdata)))
        return std::wstring(appdata) + L"\\Forjarex\\session.dat";
    return L"";
}
static void XorCipher(std::string& data, const std::string& key) {
    if (key.empty()) return;
    for (size_t i = 0; i < data.size(); i++) data[i] ^= key[i % key.size()];
}
static void SaveCredentials(const std::string& nick, const std::string& passPlain) {
    std::wstring path = GetCredentialsPath();
    if (path.empty()) return;
    std::wstring dir = path.substr(0, path.find_last_of(L"\\/"));
    CreateDirectoryW(dir.c_str(), NULL);
    std::string hwid = GetHWID();
    std::string plain = nick + "\n" + passPlain + "\n";
    XorCipher(plain, hwid);
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, plain.c_str(), (DWORD)plain.size(), &w, NULL);
        CloseHandle(hf);
    }
}
static bool LoadCredentials(std::string& outNick, std::string& outPassPlain) {
    std::wstring path = GetCredentialsPath();
    if (path.empty()) return false;
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return false;
    char buf[256] = { 0 }; DWORD bytesRead = 0;
    ReadFile(hf, buf, sizeof(buf) - 1, &bytesRead, NULL);
    CloseHandle(hf);
    if (bytesRead == 0) return false;
    std::string data(buf, bytesRead);
    XorCipher(data, GetHWID());
    size_t p1 = data.find('\n'); if (p1 == std::string::npos) return false;
    size_t p2 = data.find('\n', p1 + 1); if (p2 == std::string::npos) return false;
    outNick = data.substr(0, p1);
    outPassPlain = data.substr(p1 + 1, p2 - p1 - 1);
    if (outNick.empty() || outPassPlain.empty()) return false;
    if (outPassPlain.length() < 4 || outPassPlain.length() > 20) return false;
    for (char c : outPassPlain) if (c < '0' || c > '9') return false;
    return true;
}
// Ultima ruta de hl.exe (para escribir el token en autoexec.cfg ya en el login,
// ANTES de que el jugador abra el juego).
static std::wstring RutaArchivoJuego() {
    wchar_t appdata[MAX_PATH] = { 0 };
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, appdata)))
        return std::wstring(appdata) + L"\\Forjarex\\gamepath.txt";
    return L"";
}
static void GuardarRutaJuego(const std::wstring& ruta) {
    std::wstring p = RutaArchivoJuego(); if (p.empty() || ruta.empty()) return;
    CreateDirectoryW(p.substr(0, p.find_last_of(L"\\/")).c_str(), NULL);
    std::string s = ws2s(ruta);
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, s.data(), (DWORD)s.size(), &w, NULL); CloseHandle(h); }
}
static std::wstring CargarRutaJuego() {
    std::wstring p = RutaArchivoJuego(); if (p.empty()) return L"";
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return L"";
    char buf[1024] = { 0 }; DWORD r = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &r, NULL);
    CloseHandle(h);
    std::wstring ruta = s2ws(std::string(buf, r));
    return (!ruta.empty() && GetFileAttributesW(ruta.c_str()) != INVALID_FILE_ATTRIBUTES) ? ruta : L"";
}
static void ClearSavedCredentials() {
    std::wstring path = GetCredentialsPath();
    if (!path.empty()) DeleteFileW(path.c_str());
}

// ============================================================
//  PROCESO DEL JUEGO
// ============================================================
static volatile LONG g_cierreIntencional = 0;

void CerrarJuegoSiExiste() {
    InterlockedExchange(&g_cierreIntencional, 1);
    EnterCriticalSection(&g_csGameProcess);
    if (g_hGameProcess != NULL) { TerminateProcess(g_hGameProcess, 0); CloseHandle(g_hGameProcess); g_hGameProcess = NULL; }
    LeaveCriticalSection(&g_csGameProcess);
    DWORD pid = GetProcessIdByName(L"hl.exe");
    if (pid) { HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid); if (h) { TerminateProcess(h, 0); CloseHandle(h); } }
}
void SetGameProcess(HANDLE hProc) {
    EnterCriticalSection(&g_csGameProcess);
    if (g_hGameProcess != NULL && g_hGameProcess != hProc) CloseHandle(g_hGameProcess);
    g_hGameProcess = hProc;
    LeaveCriticalSection(&g_csGameProcess);
}

static SRWLOCK g_lockGamePid = SRWLOCK_INIT;
static DWORD   g_gamePid = 0;
static HANDLE  g_gameWait = NULL;
static DWORD   g_gamePidUltimaBusqueda = 0;

void FijarProcesoJuego(DWORD pid, HANDLE hEspera) {
    AcquireSRWLockExclusive(&g_lockGamePid);
    if (g_gameWait) CloseHandle(g_gameWait);
    g_gameWait = hEspera;
    g_gamePid = hEspera ? pid : 0;
    ReleaseSRWLockExclusive(&g_lockGamePid);
}

DWORD GetGamePid() {
    AcquireSRWLockExclusive(&g_lockGamePid);
    if (g_gameWait) {
        if (WaitForSingleObject(g_gameWait, 0) == WAIT_TIMEOUT) {
            DWORD pid = g_gamePid;
            ReleaseSRWLockExclusive(&g_lockGamePid);
            return pid;
        }
        CloseHandle(g_gameWait); g_gameWait = NULL; g_gamePid = 0;
        if (AntiCheatActivo) { ReleaseSRWLockExclusive(&g_lockGamePid); return 0; }
    }
    DWORD ahora = GetTickCount();
    if (g_gamePidUltimaBusqueda != 0 && ahora - g_gamePidUltimaBusqueda < 1000) {
        ReleaseSRWLockExclusive(&g_lockGamePid);
        return 0;
    }
    g_gamePidUltimaBusqueda = ahora;
    DWORD pid = GetProcessIdByName(L"hl.exe");
    if (pid) {
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
        if (h) { g_gameWait = h; g_gamePid = pid; }
    }
    ReleaseSRWLockExclusive(&g_lockGamePid);
    return pid;
}

static void ModoSegundoPlano() {
    if (!SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN))
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
}

// Vigilancia de hilos propios (ver "VIGILANCIA DE LA PROPIA PROTECCION")
enum HiloControl { HC_ANTISUSPEND, HC_WATCHDOG, HC_MODULOS, HC_HILOS, HC_MANUALMAP, HC_MEMORIA, HC_PROCESOS, HC_ETW, HC_TOTAL };
static const char* const g_nombreHilo[HC_TOTAL] = { "AntiSuspend", "Watchdog", "ScannerModulos", "Hilos", "ManualMap", "Memoria", "ProcesoIntel", "EtwEvaluador" };
// Handle de cada hilo de control (se abre la primera vez que marca), para
// preguntarle a Windows si esta SUSPENDIDO.
static HANDLE g_hHilo[HC_TOTAL] = { 0 };
static volatile LONG64 g_latidoHilo[HC_TOTAL] = { 0 };
static ULONGLONG RelojDespiertoMs() { ULONGLONG t = 0; QueryUnbiasedInterruptTime(&t); return t / 10000ULL; }
// t_hiloControl: que hilo de control es el actual (para seguir marcando
// "vivo" mientras manda reportes con la API lenta, ver EnviarReporte).
static thread_local int t_hiloControl = -1;
static void LatidoHilo(int i) {
    if (t_hiloControl != i) {
        t_hiloControl = i;
        if (!g_hHilo[i]) g_hHilo[i] = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId());
    }
    InterlockedExchange64(&g_latidoHilo[i], (LONG64)RelojDespiertoMs());
}
static void LatidoHiloActual() { if (t_hiloControl >= 0) LatidoHilo(t_hiloControl); }

void ApagarEtwAlSalir();   // CARGA DE DLLs EN TIEMPO REAL (mas abajo)
[[noreturn]] static void TerminarLauncher() {
    ApagarEtwAlSalir();
    TerminateProcess(GetCurrentProcess(), 0);
    ExitProcess(0);
}

// ============================================================
//  CRIPTOGRAFIA
// ============================================================
static std::wstring FirmanteDeEstado(HANDLE hState) {
    std::wstring name;
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(hState);
    if (!pd) return name;
    CRYPT_PROVIDER_SGNR* sg = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (!sg) return name;
    CRYPT_PROVIDER_CERT* pc = WTHelperGetProvCertFromChain(sg, 0);
    if (pc && pc->pCert) {
        wchar_t buf[256] = { 0 };
        CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, buf, 256);
        name = buf;
    }
    return name;
}
static bool VerificarConWinTrust(WINTRUST_DATA& wd, std::wstring& firmante) {
    GUID guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG s = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &guid, &wd);
    if (s == ERROR_SUCCESS) firmante = FirmanteDeEstado(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &guid, &wd);
    return s == ERROR_SUCCESS;
}
static bool VerificarEmbebida(const std::wstring& ruta, std::wstring& firmante) {
    WINTRUST_FILE_INFO fi = { sizeof(fi) }; fi.pcwszFilePath = ruta.c_str();
    WINTRUST_DATA wd = { 0 };
    wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
    return VerificarConWinTrust(wd, firmante);
}
static bool VerificarCatalogo(const std::wstring& ruta, std::wstring& firmante) {
    HANDLE hFile = CreateFileW(ruta.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    for (int pass = 0; pass < 2 && !ok; pass++) {
        HCATADMIN hAdmin = NULL;
        BOOL acq = (pass == 0)
            ? CryptCATAdminAcquireContext2(&hAdmin, NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0)
            : CryptCATAdminAcquireContext(&hAdmin, NULL, 0);
        if (!acq || !hAdmin) continue;
        DWORD cb = 0;
        SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
        if (pass == 0) CryptCATAdminCalcHashFromFileHandle2(hAdmin, hFile, &cb, NULL, 0);
        else           CryptCATAdminCalcHashFromFileHandle(hFile, &cb, NULL, 0);
        if (cb > 0 && cb <= 64) {
            std::vector<BYTE> hash(cb);
            SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
            BOOL hOk = (pass == 0)
                ? CryptCATAdminCalcHashFromFileHandle2(hAdmin, hFile, &cb, hash.data(), 0)
                : CryptCATAdminCalcHashFromFileHandle(hFile, &cb, hash.data(), 0);
            if (hOk) {
                HCATINFO hCat = CryptCATAdminEnumCatalogFromHash(hAdmin, hash.data(), cb, 0, NULL);
                if (hCat) {
                    CATALOG_INFO ci = { 0 }; ci.cbStruct = sizeof(ci);
                    if (CryptCATCatalogInfoFromContext(hCat, &ci, 0)) {
                        std::wstring tag;
                        for (DWORD i = 0; i < cb; i++) { wchar_t hx[3]; swprintf(hx, 3, L"%02X", hash[i]); tag += hx; }
                        WINTRUST_CATALOG_INFO wc = { 0 };
                        wc.cbStruct = sizeof(wc);
                        wc.pcwszCatalogFilePath = ci.wszCatalogFile;
                        wc.pcwszMemberFilePath = ruta.c_str();
                        wc.pcwszMemberTag = tag.c_str();
                        wc.pbCalculatedFileHash = hash.data();
                        wc.cbCalculatedFileHash = cb;
                        wc.hCatAdmin = hAdmin;
                        WINTRUST_DATA wd = { 0 };
                        wd.dwUnionChoice = WTD_CHOICE_CATALOG; wd.pCatalog = &wc;
                        ok = VerificarConWinTrust(wd, firmante);
                    }
                    CryptCATAdminReleaseCatalogContext(hAdmin, hCat, 0);
                }
            }
        }
        CryptCATAdminReleaseContext(hAdmin, 0);
    }
    CloseHandle(hFile);
    return ok;
}
bool ValidarFirmaDigital(const std::wstring& ruta, std::wstring* firmanteOut = nullptr) {
    std::wstring f;
    bool ok = VerificarEmbebida(ruta, f) || VerificarCatalogo(ruta, f);
    if (firmanteOut) *firmanteOut = f;
    return ok;
}
std::wstring CalcularSHA256(const std::wstring& input, bool is_file) {
    BCRYPT_ALG_HANDLE hAlg = NULL; BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD cbHashObject, cbHash, cbData;
    PBYTE pbHashObject = NULL, pbHash = NULL;
    BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PBYTE)&cbHashObject, sizeof(DWORD), &cbData, 0);
    pbHashObject = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbHashObject);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)&cbHash, sizeof(DWORD), &cbData, 0);
    pbHash = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbHash);
    BCryptCreateHash(hAlg, &hHash, pbHashObject, cbHashObject, NULL, 0, 0);
    if (is_file) {
        HANDLE hFile = CreateFileW(input.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (hFile != INVALID_HANDLE_VALUE) { std::vector<BYTE> buf(64 * 1024); DWORD r; while (ReadFile(hFile, buf.data(), (DWORD)buf.size(), &r, NULL) && r > 0) BCryptHashData(hHash, buf.data(), r, 0); CloseHandle(hFile); }
    }
    else {
        std::string sData(input.begin(), input.end());
        BCryptHashData(hHash, (PBYTE)sData.c_str(), (ULONG)sData.length(), 0);
    }
    BCryptFinishHash(hHash, pbHash, cbHash, 0);
    std::wstring res; for (DWORD i = 0; i < cbHash; i++) { wchar_t hex[3]; swprintf(hex, 3, L"%02x", pbHash[i]); res += hex; }
    BCryptDestroyHash(hHash); BCryptCloseAlgorithmProvider(hAlg, 0);
    HeapFree(GetProcessHeap(), 0, pbHashObject); HeapFree(GetProcessHeap(), 0, pbHash);
    return res;
}

// ============================================================
//  CACHE DE HASH POR (RUTA + TAMANO + FECHA)
// ============================================================
struct CacheHashModulo { std::wstring hash; DWORD size; FILETIME ft; };
static std::map<std::wstring, CacheHashModulo> g_cacheHashArchivos;
static CRITICAL_SECTION g_csHashArchivos;
static bool g_csHashArchivosInit = false;

static void AsegurarCacheHashInit() {
    if (!g_csHashArchivosInit) { InitializeCriticalSection(&g_csHashArchivos); g_csHashArchivosInit = true; }
}
static std::wstring HashArchivoCacheado(const std::wstring& ruta) {
    AsegurarCacheHashInit();
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(ruta.c_str(), GetFileExInfoStandard, &fad))
        return L"";
    EnterCriticalSection(&g_csHashArchivos);
    auto it = g_cacheHashArchivos.find(ruta);
    if (it != g_cacheHashArchivos.end() &&
        it->second.size == fad.nFileSizeLow &&
        it->second.ft.dwLowDateTime == fad.ftLastWriteTime.dwLowDateTime &&
        it->second.ft.dwHighDateTime == fad.ftLastWriteTime.dwHighDateTime) {
        std::wstring h = it->second.hash;
        LeaveCriticalSection(&g_csHashArchivos);
        return h;
    }
    LeaveCriticalSection(&g_csHashArchivos);
    std::wstring h = CalcularSHA256(ruta, true);
    EnterCriticalSection(&g_csHashArchivos);
    if (g_cacheHashArchivos.size() > 8000) g_cacheHashArchivos.clear();
    g_cacheHashArchivos[ruta] = { h, fad.nFileSizeLow, fad.ftLastWriteTime };
    LeaveCriticalSection(&g_csHashArchivos);
    return h;
}

// ============================================================
//  CONFIANZA DE MODULOS (POR FIRMA, NO POR NOMBRE/RUTA)
// ============================================================
static const std::wstring& DirWindowsReal() {
    static std::wstring cached;
    if (cached.empty()) {
        wchar_t win[MAX_PATH] = { 0 };
        if (GetWindowsDirectoryW(win, MAX_PATH)) { cached = win; }
        else cached = L"c:\\windows";
        std::transform(cached.begin(), cached.end(), cached.begin(), ::tolower);
    }
    return cached;
}
static const std::wstring& DirSystem32Real() {
    static std::wstring cached;
    if (cached.empty()) {
        wchar_t sys[MAX_PATH] = { 0 };
        if (GetSystemDirectoryW(sys, MAX_PATH)) { cached = sys; }
        else cached = DirWindowsReal() + L"\\system32";
        std::transform(cached.begin(), cached.end(), cached.begin(), ::tolower);
    }
    return cached;
}

struct InfoFirma { bool valida = false; bool microsoft = false; std::wstring firmante; };
static std::map<std::wstring, InfoFirma> g_cacheFirmas;
static CRITICAL_SECTION g_csFirmas;
static bool g_csFirmasInit = false;
static InfoFirma ObtenerFirma(const std::wstring& ruta, const std::wstring& hashConocido = L"") {
    if (!g_csFirmasInit) { InitializeCriticalSection(&g_csFirmas); g_csFirmasInit = true; }
    std::wstring hash = hashConocido.empty() ? HashArchivoCacheado(ruta) : hashConocido;
    EnterCriticalSection(&g_csFirmas);
    auto it = g_cacheFirmas.find(hash);
    if (it != g_cacheFirmas.end()) { InfoFirma r = it->second; LeaveCriticalSection(&g_csFirmas); return r; }
    LeaveCriticalSection(&g_csFirmas);
    InfoFirma info;
    info.valida = ValidarFirmaDigital(ruta, &info.firmante);
    if (info.valida) {
        std::wstring f = info.firmante; std::transform(f.begin(), f.end(), f.begin(), ::tolower);
        info.microsoft = (f.find(L"microsoft") != std::wstring::npos);
    }
    EnterCriticalSection(&g_csFirmas);
    if (g_cacheFirmas.size() > 4000) g_cacheFirmas.clear();
    g_cacheFirmas[hash] = info;
    LeaveCriticalSection(&g_csFirmas);
    return info;
}

bool EsFirmadoPorMicrosoft(const std::wstring& ruta) {
    return ObtenerFirma(ruta).microsoft;
}

static bool EnCarpetaDeSistema(const std::wstring& rutaLow) {
    const std::wstring& win = DirWindowsReal();
    if (rutaLow.compare(0, win.size(), win) != 0) return false;
    if (rutaLow.find(L"\\temp\\") != std::wstring::npos) return false;
    for (const wchar_t* sub : { L"\\system32\\", L"\\syswow64\\", L"\\winsxs\\" })
        if (rutaLow.compare(win.size(), wcslen(sub), sub) == 0) return true;
    return false;
}

enum class Confianza { SISTEMA_MS, FIRMADO, SISTEMA_NO_VERIFICABLE, NO_CONFIABLE };
Confianza NivelConfianzaModulo(const std::wstring& ruta, const std::wstring& hash = L"") {
    std::wstring low = ruta; std::transform(low.begin(), low.end(), low.begin(), ::tolower);
    const std::wstring& win = DirWindowsReal();
    bool enWindows = (low.compare(0, win.size(), win) == 0);
    bool enTemp = (low.find(L"\\temp\\") != std::wstring::npos);
    InfoFirma f = ObtenerFirma(ruta, hash);
    if (enWindows && !enTemp && f.microsoft) return Confianza::SISTEMA_MS;
    if (f.valida) return Confianza::FIRMADO;
    if (EnCarpetaDeSistema(low)) return Confianza::SISTEMA_NO_VERIFICABLE;
    return Confianza::NO_CONFIABLE;
}

// ============================================================
//  ANTI-DEBUG
// ============================================================
// v9.5: motivo concreto de la ultima deteccion (va a la evidencia del staff)
// thread_local: Heartbeat y MonitorLigero chequean a la vez; cada hilo
// tiene su propio resultado (si no, uno pisaba el motivo del otro).
static thread_local std::string g_motivoDebug;
// true = la ultima deteccion fue SOLO por tiempos (sin depurador real visto).
// Una PC lenta o trabada puede dar eso: se reporta, no se banea.
static thread_local bool g_debugSoloTiempo = false;
// __try va en una funcion SIN objetos C++ (si no, MSVC da error C2712)
static DWORD LeerNtGlobalFlag() {
    DWORD ntGlobalFlag = 0;
    __try {
#ifdef _WIN64
        ntGlobalFlag = *(DWORD*)(__readgsqword(0x60) + 0xBC);
#else
        ntGlobalFlag = *(DWORD*)(__readfsdword(0x30) + 0x68);
#endif
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { ntGlobalFlag = 0; }
    return ntGlobalFlag;
}
bool DetectarDebugger() {
    g_debugSoloTiempo = false;
    if (IsDebuggerPresent()) { g_motivoDebug = "IsDebuggerPresent = SI (hay un depurador adjunto al launcher)"; return true; }
    BOOL bRemote = FALSE; CheckRemoteDebuggerPresent(GetCurrentProcess(), &bRemote);
    if (bRemote) { g_motivoDebug = "CheckRemoteDebuggerPresent = SI (depurador externo adjunto)"; return true; }
    {
        const DWORD ntGlobalFlag = LeerNtGlobalFlag();
        if (ntGlobalFlag & 0x70) { char b[24]; sprintf_s(b, sizeof(b), "0x%02X", (unsigned)(ntGlobalFlag & 0x70)); g_motivoDebug = std::string("NtGlobalFlag = ") + b + " (el launcher se abrio DESDE un depurador)"; return true; }
    }
    // Chequeo de tiempo (paso a paso con un depurador). v9.5: antes UNA sola
    // medicion lenta (la PC trabada medio segundo, suspension, mucha carga)
    // baneaba por "debugger". Ahora tienen que salir lentas 3 mediciones
    // SEGUIDAS, separadas, y en ninguna puede haber una pausa del sistema.
    int lentas = 0; double peor = 0;
    for (int intento = 0; intento < 3; intento++) {
        LARGE_INTEGER t1, t2, freq; QueryPerformanceFrequency(&freq);
        ULONGLONG u1 = 0, u2 = 0; QueryUnbiasedInterruptTime(&u1);
        QueryPerformanceCounter(&t1);
        volatile int x = 0; for (int i = 0; i < 10000; i++) x += i;
        QueryPerformanceCounter(&t2);
        QueryUnbiasedInterruptTime(&u2);
        double ms = (double)(t2.QuadPart - t1.QuadPart) / (double)freq.QuadPart * 1000.0;
        double msSistema = (double)(u2 - u1) / 10000.0;
        // Si el reloj "sin suspension" casi no avanzo, la PC estuvo suspendida
        // (no es un depurador): no cuenta. Ademas hacen falta 3 seguidas.
        if (ms > 500.0 && msSistema >= ms * 0.5) { lentas++; if (ms > peor) peor = ms; }
        else break;
        Sleep(200);
    }
    if (lentas >= 3) { g_motivoDebug = "Timing: 3 mediciones seguidas de " + std::to_string((int)peor) + " ms (normal: menos de 1 ms)"; g_debugSoloTiempo = true; return true; }
    return false;
}

static HINTERNET g_hInternet = NULL;
static INIT_ONCE g_initInternet = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK CrearSesionInternet(PINIT_ONCE, PVOID, PVOID*) {
    HINTERNET h = InternetOpenW(L"Forjarex", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (h) {
        DWORD toConnect = 4000;
        DWORD toSend = 4000;
        DWORD toRecv = 6000;
        InternetSetOptionW(h, INTERNET_OPTION_CONNECT_TIMEOUT, &toConnect, sizeof(toConnect));
        InternetSetOptionW(h, INTERNET_OPTION_SEND_TIMEOUT, &toSend, sizeof(toSend));
        InternetSetOptionW(h, INTERNET_OPTION_RECEIVE_TIMEOUT, &toRecv, sizeof(toRecv));
    }
    g_hInternet = h;
    return TRUE;
}
static HINTERNET ForjInternetOpen() {
    InitOnceExecuteOnce(&g_initInternet, CrearSesionInternet, NULL, NULL);
    return g_hInternet;
}
#define FORJ_REQ_FLAGS ((USE_HTTPS ? INTERNET_FLAG_SECURE : 0) | INTERNET_FLAG_KEEP_CONNECTION | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_RELOAD)

static void MostrarAvisoBan() {
    ForjMsg(NULL, L"Cuenta baneada",
        L"Tu cuenta de FORJAREX fue baneada.\n\n"
        L"Si cre\u00E9s que es un error, pod\u00E9s apelar el baneo en el foro:\n"
        L"https://forjarex.com/foro\n\n"
        L"Si no, pod\u00E9s solicitar el desbaneo pago en:\n"
        L"https://forjarex.com/desban", FM_ERR);
}

// ============================================================
//  API
// ============================================================
static std::string JsonEscape(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '\"': o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n"; break;
        case '\r': o += "\\r"; break;
        case '\t': o += "\\t"; break;
        default:
            if (c < 0x20) { char b[8]; sprintf_s(b, sizeof(b), "\\u%04x", c); o += b; }
            else o += (char)c;
        }
    }
    return o;
}

static void AppendUtf8(std::string& o, unsigned cp) {
    if (cp < 0x80) o += (char)cp;
    else if (cp < 0x800) { o += (char)(0xC0 | (cp >> 6)); o += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { o += (char)(0xE0 | (cp >> 12)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
    else { o += (char)(0xF0 | (cp >> 18)); o += (char)(0x80 | ((cp >> 12) & 0x3F)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
}
static std::string JsonUnescape(const std::string& s) {
    std::string o; o.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c != '\\' || i + 1 >= s.size()) { o += c; continue; }
        char n = s[++i];
        switch (n) {
        case 'n': o += '\n'; break;
        case 'r': o += '\r'; break;
        case 't': o += '\t'; break;
        case 'b': o += '\b'; break;
        case 'f': o += '\f'; break;
        case 'u': {
            if (i + 4 >= s.size()) break;
            unsigned cp = (unsigned)strtoul(s.substr(i + 1, 4).c_str(), NULL, 16); i += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 < s.size() && s[i + 1] == '\\' && s[i + 2] == 'u') {
                unsigned lo = (unsigned)strtoul(s.substr(i + 3, 4).c_str(), NULL, 16);
                if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); i += 6; }
            }
            AppendUtf8(o, cp);
            break;
        }
        default: o += n; break;
        }
    }
    return o;
}
static std::string JsonGetString(const std::string& res, const std::string& key) {
    std::string pat = "\"" + key + "\":\"";
    size_t s = res.find(pat);
    if (s == std::string::npos) return "";
    s += pat.length();
    size_t e = s;
    while (e < res.size()) {
        if (res[e] == '\\') { e += 2; continue; }
        if (res[e] == '"') break;
        e++;
    }
    if (e > res.size()) e = res.size();
    return JsonUnescape(res.substr(s, e - s));
}
static void MensajeServidor(HWND owner, const std::string& utf8, const std::string& fallback,
    const wchar_t* titulo, int tipo) {
    std::wstring w = s2ws(utf8.empty() ? fallback : utf8);
    ForjMsg(owner, titulo, w.c_str(), tipo);
}

static std::string FechaHoraLocal() {
    SYSTEMTIME st; GetLocalTime(&st);
    char b[40];
    sprintf_s(b, sizeof(b), "%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}
static std::string VersionWindows() {
    typedef LONG(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    static std::string cache;
    if (!cache.empty()) return cache;
    RTL_OSVERSIONINFOW vi = { 0 }; vi.dwOSVersionInfoSize = sizeof(vi);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    RtlGetVersionFn fn = nt ? (RtlGetVersionFn)GetProcAddress(nt, "RtlGetVersion") : NULL;
    if (fn && fn(&vi) == 0) {
        char b[64];
        sprintf_s(b, sizeof(b), "%lu.%lu build %lu", vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber);
        cache = b;
    }
    else cache = "desconocida";
    return cache;
}
static std::string FileTimeAStr(const FILETIME& ft) {
    FILETIME lft; SYSTEMTIME st;
    if (!FileTimeToLocalFileTime(&ft, &lft) || !FileTimeToSystemTime(&lft, &st)) return "?";
    char b[40];
    sprintf_s(b, sizeof(b), "%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}
static std::string ProteccionAStr(DWORD p) {
    std::string s;
    switch (p & 0xFF) {
    case PAGE_NOACCESS: s = "NOACCESS"; break;
    case PAGE_READONLY: s = "R"; break;
    case PAGE_READWRITE: s = "RW"; break;
    case PAGE_WRITECOPY: s = "WC"; break;
    case PAGE_EXECUTE: s = "X"; break;
    case PAGE_EXECUTE_READ: s = "RX"; break;
    case PAGE_EXECUTE_READWRITE: s = "RWX"; break;
    case PAGE_EXECUTE_WRITECOPY: s = "XWC"; break;
    default: { char b[16]; sprintf_s(b, sizeof(b), "0x%lX", p); s = b; }
    }
    if (p & PAGE_GUARD) s += "+GUARD";
    return s;
}
static std::string TipoMemoriaAStr(DWORD t) {
    return t == MEM_IMAGE ? "IMAGE" : t == MEM_MAPPED ? "MAPPED" : t == MEM_PRIVATE ? "PRIVATE" : "?";
}

static std::string EvidenciaBase(const char* detector) {
    std::ostringstream o;
    o << "Detector: " << detector << "\n";
    o << "Fecha local del jugador: " << FechaHoraLocal() << "\n";
    o << "Launcher: v" << LAUNCHER_VERSION << " | Windows " << VersionWindows() << "\n";
    o << "HWID: " << MyHWID << " | MAC: " << GetMAC() << " | IP local: " << GetLocalIP() << "\n";
    if (!RutaJuegoDetectada.empty()) {
        o << "Juego: " << ws2s(RutaJuegoDetectada) << "\n";
        o << "SHA256 hl.exe: " << ws2s(HashArchivoCacheado(RutaJuegoDetectada)) << "\n";
    }
    if (g_sessionStartTick && AntiCheatActivo)
        o << "Tiempo con proteccion activa: " << ((GetTickCount() - g_sessionStartTick) / 1000) << " s\n";
    return o.str();
}

static std::string EvidenciaArchivo(const std::wstring& ruta, const std::wstring& hashConocido = L"") {
    if (ruta.find_first_of(L"\\/") == std::wstring::npos) return "";
    std::ostringstream o;
    o << "Archivo: " << ws2s(ruta) << "\n";
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(ruta.c_str(), GetFileExInfoStandard, &fad)) {
        unsigned long long sz = ((unsigned long long)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
        o << "Tamano: " << sz << " bytes | Creado: " << FileTimeAStr(fad.ftCreationTime)
            << " | Modificado: " << FileTimeAStr(fad.ftLastWriteTime) << "\n";
    }
    else {
        o << "Tamano: no se pudo leer (archivo borrado o bloqueado)\n";
    }
    std::wstring h = hashConocido.empty() ? HashArchivoCacheado(ruta) : hashConocido;
    if (!h.empty()) o << "SHA256: " << ws2s(h) << "\n";
    InfoFirma f = ObtenerFirma(ruta, h);
    if (f.valida) o << "Firma digital: valida | Firmante: " << ws2s(f.firmante) << (f.microsoft ? " (Microsoft)" : "") << "\n";
    else          o << "Firma digital: sin firma valida\n";
    return o.str();
}

struct Reporte {
    std::string  reason;
    std::string  stage;
    std::wstring fileName, filePath, fileHash, word;
    std::string  evidence;
};
static std::string DetailsDe(const Reporte& r) {
    std::string d = "Archivo: " + ws2s(r.fileName.empty() ? L"-" : r.fileName)
        + " | Ubicacion: " + ws2s(r.filePath.empty() ? L"-" : r.filePath);
    if (!r.fileHash.empty()) d += " | SHA256: " + ws2s(r.fileHash);
    if (!r.word.empty())     d += " | Palabra: " + ws2s(r.word);
    return d;
}
static std::string NuevoReportId() {
    unsigned long long t = ((unsigned long long)GetTickCount64() << 20) ^ ((unsigned long long)GetCurrentProcessId() << 8);
    static LONG seq = 0; t ^= ((unsigned long long)InterlockedIncrement(&seq) << 40);
    t ^= ((unsigned long long)rand() << 4) ^ (unsigned long long)rand();
    char b[24]; sprintf_s(b, sizeof(b), "%016llx", t);
    return std::string(b);
}

static std::string JsonReporte(const std::string& nickname, const std::string& hwid, const Reporte& r, const std::string& reportId) {
    return "{\"nickname\":\"" + JsonEscape(nickname) + "\",\"hwid\":\"" + JsonEscape(hwid)
        + "\",\"mac\":\"" + GetMAC() + "\",\"sessionToken\":\"" + JsonEscape(SessionToken)
        + "\",\"reportId\":\"" + reportId + "\""
        + ",\"reason\":\"" + JsonEscape(r.reason) + "\",\"stage\":\"" + JsonEscape(r.stage)
        + "\",\"details\":\"" + JsonEscape(DetailsDe(r))
        + "\",\"fileName\":\"" + JsonEscape(ws2s(r.fileName)) + "\",\"filePath\":\"" + JsonEscape(ws2s(r.filePath))
        + "\",\"fileHash\":\"" + JsonEscape(ws2s(r.fileHash)) + "\",\"word\":\"" + JsonEscape(ws2s(r.word))
        + "\",\"evidence\":\"" + JsonEscape(r.evidence.substr(0, 3900))
        + "\",\"ip\":\"" + GetLocalIP() + "\"}";
}

static bool PostJsonOK(const wchar_t* endpoint, const std::string& json) {
    bool ok = false;
    HINTERNET hS = ForjInternetOpen(); if (!hS) return false;
    HINTERNET hC = InternetConnectW(hS, API_DOMAIN, API_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (hC) {
        HINTERNET hR = HttpOpenRequestW(hC, L"POST", endpoint, NULL, NULL, NULL, FORJ_REQ_FLAGS, 0);
        if (hR) {
            wchar_t head[] = L"Content-Type: application/json; charset=utf-8";
            if (HttpSendRequestW(hR, head, (DWORD)wcslen(head), (LPVOID)json.c_str(), (DWORD)json.length())) {
                std::string res; char buf[2048]; DWORD rd = 0;
                while (InternetReadFile(hR, buf, sizeof(buf), &rd) && rd > 0 && res.size() < 16384) res.append(buf, rd);
                if (res.find("\"success\":true") != std::string::npos) ok = true;
            }
            InternetCloseHandle(hR);
        }
        InternetCloseHandle(hC);
    }
    return ok;
}
static void PostJson(const wchar_t* endpoint, const std::string& json) { PostJsonOK(endpoint, json); }

// ============================================================
//  COLA LOCAL DE REPORTES (v8.9)
// ============================================================
static std::wstring RutaPendientes() {
    wchar_t* appdata = NULL; size_t len = 0;
    if (_wdupenv_s(&appdata, &len, L"APPDATA") != 0 || !appdata) return L"";
    std::wstring dir = std::wstring(appdata) + L"\\Forjarex\\pending";
    free(appdata);
    return dir;
}
static void GuardarPendiente(const std::string& reportId, const std::string& endpoint,
    const std::string& nickname, const std::string& json) {
    std::wstring dir = RutaPendientes(); if (dir.empty()) return;
    std::wstring base = dir.substr(0, dir.find_last_of(L"\\/"));
    CreateDirectoryW(base.c_str(), NULL);
    CreateDirectoryW(dir.c_str(), NULL);
    std::string blob = endpoint + "\n" + nickname + "\n" + json;
    XorCipher(blob, GetHWID());
    std::wstring path = dir + L"\\" + s2ws(reportId) + L".dat";
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, blob.data(), (DWORD)blob.size(), &w, NULL); CloseHandle(hf); }
}
static void BorrarPendiente(const std::string& reportId) {
    std::wstring dir = RutaPendientes(); if (dir.empty()) return;
    DeleteFileW((dir + L"\\" + s2ws(reportId) + L".dat").c_str());
}
static std::string ReemplazarCampoJson(const std::string& json, const std::string& campo, const std::string& nuevo) {
    std::string pat = "\"" + campo + "\":\"";
    size_t a = json.find(pat); if (a == std::string::npos) return json;
    size_t ini = a + pat.size(); size_t fin = json.find('"', ini);
    if (fin == std::string::npos) return json;
    return json.substr(0, ini) + JsonEscape(nuevo) + json.substr(fin);
}
static void EnviarReporte(const char* endpoint, const std::string& nickname, const std::string& hwid, const Reporte& r) {
    if (DEBUG_MODE) return;
    std::string reportId = NuevoReportId();
    std::string json = JsonReporte(nickname, hwid, r, reportId);
    GuardarPendiente(reportId, endpoint, nickname, json);
    std::wstring wEp = s2ws(endpoint);
    LatidoHiloActual();   // un envio lento (API caida) no es un hilo congelado
    if (PostJsonOK(wEp.c_str(), json)) BorrarPendiente(reportId);
    LatidoHiloActual();
}
static void FlushPendientes() {
    if (SessionToken.empty() || NickActual.empty()) return;
    std::wstring dir = RutaPendientes(); if (dir.empty()) return;
    std::string nickActual = ws2s(NickActual);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*.dat").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    int procesados = 0;
    do {
        if (procesados++ > 50) break;
        std::wstring path = dir + L"\\" + fd.cFileName;
        HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) continue;
        std::string blob; char buf[8192]; DWORD rd = 0;
        while (ReadFile(hf, buf, sizeof(buf), &rd, NULL) && rd > 0 && blob.size() < 5 * 1024 * 1024) blob.append(buf, rd);
        CloseHandle(hf);
        XorCipher(blob, GetHWID());
        size_t p1 = blob.find('\n'); if (p1 == std::string::npos) continue;
        size_t p2 = blob.find('\n', p1 + 1); if (p2 == std::string::npos) continue;
        std::string endpoint = blob.substr(0, p1);
        std::string nick = blob.substr(p1 + 1, p2 - p1 - 1);
        std::string json = blob.substr(p2 + 1);
        if (nick != nickActual) continue;
        json = ReemplazarCampoJson(json, "sessionToken", SessionToken);
        if (endpoint.rfind(OBFA("/api/"), 0) != 0) continue;
        std::wstring wEp = s2ws(endpoint);
        if (PostJsonOK(wEp.c_str(), json)) DeleteFileW(path.c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void ReportBanToAPI(const std::string& nickname, const std::string& hwid, const Reporte& r) {
    if (DEBUG_MODE) return;
    Reporte rr = r; if (rr.stage.empty()) rr.stage = "runtime-inject";
    EnviarReporte(OBFA("/api/auto-ban").c_str(), nickname, hwid, rr);
}
void ReportFileToAPI(const std::string& nickname, const std::string& hwid, const Reporte& r) {
    if (DEBUG_MODE) return;
    if (SessionToken.empty()) return;
    Reporte rr = r; if (rr.stage.empty()) rr.stage = "pre";
    if (rr.fileName.empty()) rr.fileName = L"(sin archivo)";
    EnviarReporte(OBFA("/api/integrity/report-file").c_str(), nickname, hwid, rr);
}

void ReaccionarDebugger(const std::string& nick, const std::string& hwid) {
    // SOLO TIEMPOS (ningun chequeo directo vio un depurador): puede ser una PC
    // lenta o trabada. NO banea ni cierra el juego: reporta al staff (como
    // mucho una vez cada 10 min) y suma al riesgo en la API.
    if (g_debugSoloTiempo) {
        static ULONGLONG ultimoReporte = 0;
        ULONGLONG ahora = GetTickCount64();
        if (ultimoReporte && ahora - ultimoReporte < 10ULL * 60 * 1000) return;
        ultimoReporte = ahora;
        Reporte r;
        r.reason = "DEBUGGER_TIMING_LENTO"; r.stage = "runtime-file";
        r.fileName = L"LauncherAC.exe";
        wchar_t selfT[MAX_PATH] = { 0 }; GetModuleFileNameW(NULL, selfT, MAX_PATH);
        r.filePath = selfT;
        r.evidence = EvidenciaBase("Anti-debug por tiempos (HeartbeatThread / MonitorLigeroThread)")
            + "Que lo detecto: " + g_motivoDebug + "\n"
            + "IsDebuggerPresent / CheckRemoteDebuggerPresent / NtGlobalFlag: NO detectaron depurador\n"
            + "Decision: SIN BAN (puede ser una PC lenta o trabada; revisar si se repite junto a otras senales)\n";
        ReportFileToAPI(nick, hwid, r);
        return;
    }
    CerrarJuegoSiExiste();
    Reporte r;
    r.reason = "DEBUGGER_DETECTED";
    r.fileName = L"LauncherAC.exe";
    wchar_t self[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    r.filePath = self;
    r.evidence = EvidenciaBase("Anti-debug (HeartbeatThread / MonitorLigeroThread)")
        + "Chequeos: IsDebuggerPresent / CheckRemoteDebuggerPresent / NtGlobalFlag / timing\n"
        + "Que lo detecto: " + (g_motivoDebug.empty() ? std::string("?") : g_motivoDebug) + "\n"
        + "Archivo = el propio launcher (el depurador estaba sobre el launcher, no es que el launcher sea un cheat)\n";
    ReportBanToAPI(nick, hwid, r);
    MostrarAvisoBan();
    TerminarLauncher();
}

static volatile LONG g_challengePending = 0;
// v9.5: 1 = la API no responde (se reintenta sola, el juego NO se cierra)
static volatile LONG g_sinConexionAPI = 0;
// v9.2: "IP:puerto" del servidor que pidio el desafio (lo manda la API en el latido)
static std::string g_challengeServer;
// v10.1: servidor de una scrim en servidor propio (lo manda la API en el latido)
static std::string g_watchServer;
static SRWLOCK g_lockWatch = SRWLOCK_INIT;
static void SetWatchServer(const std::string& s) { AcquireSRWLockExclusive(&g_lockWatch); g_watchServer = s; ReleaseSRWLockExclusive(&g_lockWatch); }
static std::string GetWatchServer() { AcquireSRWLockShared(&g_lockWatch); std::string s = g_watchServer; ReleaseSRWLockShared(&g_lockWatch); return s; }
static SRWLOCK g_lockChSrv = SRWLOCK_INIT;
static void SetChallengeServer(const std::string& s) { AcquireSRWLockExclusive(&g_lockChSrv); g_challengeServer = s; ReleaseSRWLockExclusive(&g_lockChSrv); }
static std::string GetChallengeServer() { AcquireSRWLockShared(&g_lockChSrv); std::string s = g_challengeServer; ReleaseSRWLockShared(&g_lockChSrv); return s; }
static HANDLE g_evChallenge = NULL;
static HANDLE g_evScreenshot = NULL;
static volatile LONG g_shotMode = 0;
static ULONG_PTR g_gdiplusToken = 0;

// v9.5: SHA-256 del propio .exe. La API lo compara con la lista de launchers
// ORIGINALES que el Desarrollador aprueba en el panel: un launcher modificado
// (parcheado para no escanear, etc.) tiene otro hash y se rechaza.
static std::string HashPropioExe() {
    static std::string h;
    static bool hecho = false;
    if (hecho) return h;
    wchar_t ruta[MAX_PATH] = { 0 };
    if (GetModuleFileNameW(NULL, ruta, MAX_PATH)) {
        std::wstring w = CalcularSHA256(ruta, true);
        std::string a = ws2s(w);
        std::transform(a.begin(), a.end(), a.begin(), ::tolower);
        if (a.size() == 64) h = a;
    }
    hecho = true;
    return h;
}
// v9.5: true si en la ultima PeticionAPI (de este hilo) la API CONTESTO algo.
// false = no hubo respuesta (API apagada, reiniciandose o sin internet).
static thread_local bool t_apiContesto = false;
bool PeticionAPI(std::wstring nick, std::string endpoint, std::string& outMsg, std::string& outChallenge, std::string& outSessionToken, std::string extraJson = "") {
    t_apiContesto = false;
    g_pcJustLinked = false;
    g_serverNick = "";
    if (DEBUG_MODE) { outMsg = "Debug"; outChallenge = "debug_challenge_12345"; outSessionToken = "DBGTOKEN"; return true; }
    HINTERNET hS = ForjInternetOpen(); if (!hS) return false;
    HINTERNET hC = InternetConnectW(hS, API_DOMAIN, API_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0); if (!hC) { return false; }
    std::string sNick = ws2s(nick), sHWID = GetHWID(), sMAC = GetMAC(), sIP = GetLocalIP(), tokenResponse;
    if (endpoint == OBFA("/api/heartbeat") && !UltimoDesafio.empty() && !SessionToken.empty()) {
        std::wstring hi = s2ws(UltimoDesafio + sHWID + SessionToken);
        tokenResponse = ws2s(CalcularSHA256(hi, false));
    }
    std::string json = "{\"nickname\":\"" + JsonEscape(sNick) + "\",\"hwid\":\"" + sHWID + "\",\"mac\":\"" + sMAC + "\",\"version\":\"" + LAUNCHER_VERSION + "\",\"ip\":\"" + sIP + "\",\"steamId\":\"" + MySteamID + "\",\"legacyHwid\":\"" + MyHWIDLegacy + "\",\"responseToken\":\"" + tokenResponse + "\",\"exeHash\":\"" + HashPropioExe() + "\"" + extraJson + "}";
    std::wstring wEp(endpoint.begin(), endpoint.end());
    DWORD flags = FORJ_REQ_FLAGS;
    HINTERNET hReq = HttpOpenRequestW(hC, L"POST", wEp.c_str(), NULL, NULL, NULL, flags, 0);
    bool success = false;
    if (hReq) {
        wchar_t head[] = L"Content-Type: application/json; charset=utf-8";
        if (HttpSendRequestW(hReq, head, (DWORD)wcslen(head), (LPVOID)json.c_str(), (DWORD)json.length())) {
            std::string res; char buf[4096]; DWORD read = 0;
            while (InternetReadFile(hReq, buf, sizeof(buf), &read) && read > 0 && res.size() < 65536)
                res.append(buf, read);
            if (!res.empty() && res[0] == '{') {
                t_apiContesto = true;
                if (res.find("\"success\":true") != std::string::npos) success = true;
                outMsg = JsonGetString(res, "message");
                outChallenge = JsonGetString(res, "challenge");
                outSessionToken = JsonGetString(res, "sessionToken");
                std::string sn = JsonGetString(res, "nickname"); if (!sn.empty()) g_serverNick = sn;
                if (res.find("\"pcLinked\":true") != std::string::npos) g_pcJustLinked = true;
                if (endpoint == OBFA("/api/heartbeat")) {
                    SetWatchServer(JsonGetString(res, "watchServer"));   // v10.1: "" = ninguno
                    bool pend = res.find("\"challengePending\":true") != std::string::npos;
                    if (pend) { std::string cs = JsonGetString(res, "challengeServer"); if (!cs.empty()) SetChallengeServer(cs); }
                    LONG antes = InterlockedExchange(&g_challengePending, pend ? 1 : 0);
                    if (pend && !antes && g_evChallenge) SetEvent(g_evChallenge);
                    if (res.find("\"screenshotRequest\":true") != std::string::npos && g_evScreenshot) {
                        LONG modo = 0;
                        if (res.find("\"screenshotScreen\":true") != std::string::npos) modo = 2;
                        else if (res.find("\"screenshotFull\":true") != std::string::npos) modo = 1;
                        InterlockedExchange(&g_shotMode, modo);
                        SetEvent(g_evScreenshot);
                    }
                }
            }
        }
        InternetCloseHandle(hReq);
    }
    InternetCloseHandle(hC); return success;
}

// ============================================================
//  LECTURA DEL SERVIDOR DE JUEGO DESDE LA RAM DE hl.exe (v9.0)
//  El engine de GoldSrc guarda el netadr_t del servidor actual en memoria
//  (estructura con IP (uint32) + puerto (uint16) + tipo). Como el layout
//  exacto depende de la build (steam_legacy, no-steam, etc.), se busca el
//  patron por bytes en las regiones MEM_PRIVATE del proceso:
//    - Se recorre la memoria buscando la firma 0x?? 0x?? 0x?? 0x?? ?? ?? 0x?? 0x00
//      donde los primeros 4 bytes forman una IPv4 publica valida y los dos
//      siguientes son el puerto (big-endian) entre 1 y 65535, y el 7mo byte
//      es el tipo (0=loopback, 1=broadcast, 2=loopback, 3=?, 4=publico).
//  Filtros anti-falsos-positivos:
//    - IP publica (no 0, no 127.*, no 10.*, no 192.168.*, no 169.254.*,
//      no 172.16..31.*, no 224..239.* multicast, no 255.255.255.*).
//    - Puerto entre 1 y 65535, pero no 0, 80, 443, 53, 123 (puertos de
//      servicios muy comunes que aparecen en cualquier buffer).
//    - El byte de tipo debe ser un valor plausible (<= 5).
//  Se prefieren coincidencias cuyo puerto coincida con el puerto del desafio
//  pendiente (si el modulo nos paso uno). Si no hay desafio, se devuelve la
//  primera coincidencia "buena" que pase los filtros.
//  Cache: el server detectado se guarda por sesion. Si el desafio llega
//  antes que el engine tenga la direccion, se reintenta hasta 3 veces.
// ============================================================

static bool IPPublicaValida(unsigned char a, unsigned char b, unsigned char c, unsigned char d) {
    if (a == 0 || a == 127 || a >= 224) return false;
    if (a == 10) return false;
    if (a == 172 && b >= 16 && b <= 31) return false;
    if (a == 192 && b == 168) return false;
    if (a == 169 && b == 254) return false;
    if (a == 100 && b >= 64 && b <= 127) return false; // CGNAT 100.64/10
    if (a == 198 && (b == 18 || b == 19)) return false; // benchmark
    if (c == 0 && d == 0) return false;
    return true;
}

static bool PuertoPlausible(unsigned short p) {
    if (p == 0) return false;
    // Puertos de servicios muy comunes: aparecen en cualquier buffer del
    // engine (DNS, HTTP, NTP). Se excluyen para evitar falsos positivos.
    if (p == 53 || p == 80 || p == 123 || p == 443 || p == 8080) return false;
    return true;
}

static std::string FormatearServidor(unsigned char a, unsigned char b, unsigned char c, unsigned char d, unsigned short port) {
    char buf[32];
    sprintf_s(buf, sizeof(buf), "%u.%u.%u.%u:%u", a, b, c, d, port);
    return std::string(buf);
}

// Busca el netadr_t en un bloque de bytes. Devuelve el "IP:puerto" o "".
// El byte de tipo (7mo byte) se usa solo como filtro: GoldSrc suele poner
// NA_IP = 4 para servidores publicos. Aceptamos 2..5 por compatibilidad con
// builds viejas que usan otros valores.
static std::string BuscarNetAdrEnBloque(const unsigned char* p, size_t n, unsigned short puertoEsperado) {
    if (n < 8) return "";
    std::string primeraCoincidencia;
    for (size_t i = 0; i + 8 <= n; i++) {
        unsigned char a = p[i], b = p[i + 1], c = p[i + 2], d = p[i + 3];
        if (!IPPublicaValida(a, b, c, d)) continue;
        unsigned short port = ((unsigned short)p[i + 4] << 8) | p[i + 5];
        if (!PuertoPlausible(port)) continue;
        unsigned char tipo = p[i + 6];
        if (tipo < 2 || tipo > 5) continue;
        // Coincidencia fuerte: puerto esperado (el desafio ya nos dijo el puerto).
        if (puertoEsperado && port == puertoEsperado) {
            return FormatearServidor(a, b, c, d, port);
        }
        if (primeraCoincidencia.empty()) {
            primeraCoincidencia = FormatearServidor(a, b, c, d, port);
        }
    }
    return primeraCoincidencia;
}

// Escanea la RAM de hl.exe buscando el netadr_t. Devuelve "IP:puerto" o "".
// Si el engine todavia no tiene el server, devuelve "" y se reintenta luego.
static std::string LeerServidorDeMemoria(DWORD pid, unsigned short puertoEsperado) {
    if (!pid) return "";
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return "";
    std::string resultado;
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    LPCVOID addr = si.lpMinimumApplicationAddress;
    std::vector<unsigned char> buf;
    while (addr < si.lpMaximumApplicationAddress) {
        if (!VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi))) break;
        bool legible = (mbi.State == MEM_COMMIT) &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
            !(mbi.Protect & PAGE_GUARD);
        // Solo MEM_PRIVATE: la direccion del server actual la guarda el engine
        // en su heap, no en una DLL cargada. Esto acelera muchisimo el escaneo.
        if (legible && mbi.Type == MEM_PRIVATE && mbi.RegionSize > 0 && mbi.RegionSize <= 8 * 1024 * 1024) {
            if (buf.size() < mbi.RegionSize) buf.resize(mbi.RegionSize);
            SIZE_T leidos = 0;
            if (ReadProcessMemory(hProc, mbi.BaseAddress, buf.data(), mbi.RegionSize, &leidos) && leidos >= 8) {
                std::string s = BuscarNetAdrEnBloque(buf.data(), leidos, puertoEsperado);
                if (!s.empty()) {
                    // Coincidencia fuerte por puerto: cortar ya.
                    if (puertoEsperado && s.find(":" + std::to_string(puertoEsperado)) != std::string::npos) {
                        resultado = s;
                        break;
                    }
                    if (resultado.empty()) resultado = s;
                }
            }
        }
        addr = (LPCVOID)((DWORD_PTR)mbi.BaseAddress + mbi.RegionSize);
    }
    CloseHandle(hProc);
    return resultado;
}

// v9.2: COMPROBAR (no adivinar) que el juego este conectado a 'esperado'
// ("IP:puerto"). Se busca esa direccion EXACTA en la memoria de hl.exe con la
// forma en que el engine GoldSrc la guarda (netadr_t):
//    [tipo NA_IP = 3, 4 bytes] [IP, 4 bytes] [ipx, 10 bytes] [puerto, 2 bytes big-endian]
// y, por compatibilidad con otras builds, IP seguida del puerto (6 bytes).
// Antes se tomaba la PRIMERA cosa que "pareciera" una IP en la memoria, y
// encima al abrir el juego (en el menu): salia basura como 83.0.43.0:11008.
static bool ParsearServidor(const std::string& s, unsigned char ip[4], unsigned short& port) {
    unsigned int a, b, c, d, pt;
    if (sscanf_s(s.c_str(), "%u.%u.%u.%u:%u", &a, &b, &c, &d, &pt) != 5) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255 || pt == 0 || pt > 65535) return false;
    ip[0] = (unsigned char)a; ip[1] = (unsigned char)b; ip[2] = (unsigned char)c; ip[3] = (unsigned char)d;
    port = (unsigned short)pt;
    return true;
}
static bool BloqueTieneServidor(const unsigned char* p, size_t n, const unsigned char ip[4], unsigned char ph, unsigned char pl) {
    for (size_t i = 0; i + 6 <= n; i++) {
        if (p[i] != ip[0] || p[i + 1] != ip[1] || p[i + 2] != ip[2] || p[i + 3] != ip[3]) continue;
        // netadr_t de GoldSrc: tipo (3) 4 bytes antes, puerto 14 bytes despues de la IP
        if (i >= 4 && i + 16 <= n && p[i - 4] == 3 && p[i - 3] == 0 && p[i - 2] == 0 && p[i - 1] == 0 &&
            p[i + 14] == ph && p[i + 15] == pl) return true;
        // otras builds: IP seguida del puerto
        if (p[i + 4] == ph && p[i + 5] == pl) return true;
    }
    return false;
}
static bool JuegoConectadoA(DWORD pid, const std::string& esperado) {
    unsigned char ip[4]; unsigned short port;
    if (!pid || !ParsearServidor(esperado, ip, port)) return false;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return false;
    const unsigned char ph = (unsigned char)(port >> 8), pl = (unsigned char)(port & 0xFF);
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    LPCVOID addr = si.lpMinimumApplicationAddress;
    const SIZE_T CHUNK = 1024 * 1024, SOLAPE = 32;
    std::vector<unsigned char> buf(CHUNK + SOLAPE);
    bool encontrado = false;
    while (!encontrado && addr < si.lpMaximumApplicationAddress) {
        if (!VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi))) break;
        bool legible = (mbi.State == MEM_COMMIT) &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
            !(mbi.Protect & PAGE_GUARD);
        // heap del engine (PRIVATE) y la seccion de datos de hw.dll (IMAGE, escribible)
        bool util = legible && (mbi.Type == MEM_PRIVATE ||
            (mbi.Type == MEM_IMAGE && (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))));
        if (util && mbi.RegionSize <= 256 * 1024 * 1024) {
            for (SIZE_T off = 0; off < mbi.RegionSize && !encontrado; off += CHUNK) {
                SIZE_T want = mbi.RegionSize - off; if (want > CHUNK + SOLAPE) want = CHUNK + SOLAPE;
                SIZE_T leidos = 0;
                if (ReadProcessMemory(hProc, (LPCVOID)((DWORD_PTR)mbi.BaseAddress + off), buf.data(), want, &leidos) && leidos >= 6)
                    encontrado = BloqueTieneServidor(buf.data(), leidos, ip, ph, pl);
            }
        }
        addr = (LPCVOID)((DWORD_PTR)mbi.BaseAddress + mbi.RegionSize);
    }
    CloseHandle(hProc);
    return encontrado;
}

// Cache por sesion del ultimo server detectado. Se resetea al cerrar el juego.
static std::string g_serverDetectado;
static SRWLOCK g_lockServer = SRWLOCK_INIT;

static std::string GetServerDetectado() {
    AcquireSRWLockShared(&g_lockServer);
    std::string s = g_serverDetectado;
    ReleaseSRWLockShared(&g_lockServer);
    return s;
}
static void SetServerDetectado(const std::string& s) {
    AcquireSRWLockExclusive(&g_lockServer);
    g_serverDetectado = s;
    ReleaseSRWLockExclusive(&g_lockServer);
}
// Se llama al terminar la sesion del juego (GameExitWatcher, ban, logout).
static void ResetServerDetectado() { SetServerDetectado(""); }

// Intenta leer el server hasta 3 veces con pausa corta (el engine puede
// tardar en escribir el netadr_t despues del connect).
static std::string ResolverServerConReintentos(DWORD pid, unsigned short puertoEsperado) {
    for (int i = 0; i < 3; i++) {
        std::string s = LeerServidorDeMemoria(pid, puertoEsperado);
        if (!s.empty()) { SetServerDetectado(s); return s; }
        if (i < 2) Sleep(400);
    }
    return "";
}

// ReportarMath v9.0: agrega "server":"IP:puerto" al JSON.
bool ReportarMath(const std::string& nick, const std::string& hwid, int resultado,
    const std::string& token, const std::string& server) {
    if (DEBUG_MODE) return true;
    std::wstring hi = s2ws(std::to_string(resultado) + token + hwid);
    std::string sig = ws2s(CalcularSHA256(hi, false));
    HINTERNET hS = ForjInternetOpen(); if (!hS) return false;
    HINTERNET hC = InternetConnectW(hS, API_DOMAIN, API_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0); if (!hC) { return false; }
    std::string json = "{\"nickname\":\"" + JsonEscape(nick)
        + "\",\"hwid\":\"" + JsonEscape(hwid)
        + "\",\"mac\":\"" + GetMAC()
        + "\",\"result\":" + std::to_string(resultado)
        + ",\"sessionToken\":\"" + JsonEscape(token)
        + "\",\"signature\":\"" + sig
        + "\",\"server\":\"" + JsonEscape(server)
        + "\"}";
    DWORD flags = FORJ_REQ_FLAGS;
    HINTERNET hR = HttpOpenRequestW(hC, L"POST", OBFW(L"/api/integrity/report-math").c_str(), NULL, NULL, NULL, flags, 0);
    bool ok = false;
    if (hR) {
        wchar_t head[] = L"Content-Type: application/json";
        if (HttpSendRequestW(hR, head, (DWORD)wcslen(head), (LPVOID)json.c_str(), (DWORD)json.length())) {
            char buf[2048] = { 0 }; DWORD r;
            if (InternetReadFile(hR, buf, 2047, &r) && r > 0)
                ok = (std::string(buf, r).find("\"success\":true") != std::string::npos);
        }
        InternetCloseHandle(hR);
    }
    InternetCloseHandle(hC); return ok;
}

// ============================================================
//  AUTOEXEC
// ============================================================
// Reescribe un .cfg del juego: borra las lineas viejas que contengan alguna de
// las claves de 'quitar' y agrega 'agregar' al final. Si 'soloSiExiste' es true
// y el archivo no existe, no lo crea (config.cfg lo genera el propio motor).
// ESCRITURA SEGURA: antes se vaciaba el archivo y se reescribia bloqueado,
// justo cuando el motor lo estaba por leer al abrir el CS: el juego arrancaba
// con la configuracion por defecto y al cerrar la guardaba ENCIMA (binds y
// sensibilidad perdidos). Ahora:
//  - si el contenido no cambia, NO se toca el archivo;
//  - se escribe en un temporal y se reemplaza de una sola vez (el motor lee
//    la version vieja completa o la nueva completa, nunca un archivo vacio);
//  - si el motor lo tiene abierto, se reintenta un rato y si no, se deja igual.
static void ActualizarCfg(const std::wstring& ruta, const std::vector<std::string>& quitar,
    const std::string& agregar, bool soloSiExiste) {
    std::string contenidoActual; bool existe = false;
    HANDLE hRead = CreateFileW(ruta.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hRead == INVALID_HANDLE_VALUE) { if (soloSiExiste) return; }
    else {
        existe = true;
        char buf[4096]; DWORD r = 0;
        while (ReadFile(hRead, buf, sizeof(buf), &r, NULL) && r > 0) contenidoActual.append(buf, r);
        CloseHandle(hRead);
    }
    std::istringstream ss(contenidoActual); std::string linea, nuevoContenido;
    while (std::getline(ss, linea)) {
        if (!linea.empty() && linea.back() == '\r') linea.pop_back();
        bool borrar = false;
        for (const auto& q : quitar) if (linea.find(q) != std::string::npos) { borrar = true; break; }
        if (!borrar) nuevoContenido += linea + "\r\n";
    }
    nuevoContenido += agregar;
    if (existe && nuevoContenido == contenidoActual) return;   // ya estaba bien: no se toca
    // 1) temporal al lado del original
    const std::wstring tmp = ruta + L".forjtmp";
    HANDLE hFile = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, nuevoContenido.c_str(), (DWORD)nuevoContenido.length(), &written, NULL) && written == nuevoContenido.length();
    FlushFileBuffers(hFile);
    CloseHandle(hFile);
    if (!ok) { DeleteFileW(tmp.c_str()); return; }
    // 2) reemplazo de una sola vez (si quedo de solo lectura, se le saca el atributo)
    DWORD attr = GetFileAttributesW(ruta.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(ruta.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
    for (int intento = 0; intento < 20; intento++) {   // hasta ~2 s si el motor lo tiene abierto
        if (MoveFileExW(tmp.c_str(), ruta.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return;
        Sleep(100);
    }
    DeleteFileW(tmp.c_str());   // no se pudo: se deja el original como estaba
}
// v9.2: el token se escribe en autoexec.cfg, userconfig.cfg y config.cfg.
// El motor guarda los "setinfo" en config.cfg al cerrar el juego y lo vuelve a
// ejecutar al abrir; si ahi quedaba el token de la sesion anterior, pisaba al de
// autoexec.cfg y habia que poner "exec autoexec.cfg" a mano.
void InyectarTokenEnJuego(const std::wstring& rutaHL, const std::string& token, const std::string& hwid, const std::string& nickStr) {
    if (token.empty() || rutaHL.empty()) return;
    (void)hwid;
    std::wstring carpetaJuego = rutaHL.substr(0, rutaHL.find_last_of(L"\\/"));
    std::wstring cstrike = carpetaJuego + L"\\cstrike";
    CreateDirectoryW(cstrike.c_str(), NULL);
    const std::string lineaToken = "setinfo _forjtoken " + token + "\r\n";
    const std::vector<std::string> claves = { "_forjtoken", "_forjhwid" };
    // autoexec.cfg: token + nombre de la cuenta
    std::vector<std::string> clavesAutoexec = claves; clavesAutoexec.push_back("name \"");
    ActualizarCfg(cstrike + L"\\autoexec.cfg", clavesAutoexec, lineaToken + "name \"" + nickStr + "\"\r\n", false);
    // userconfig.cfg: se ejecuta despues de config.cfg
    ActualizarCfg(cstrike + L"\\userconfig.cfg", claves, lineaToken, false);
    // config.cfg: reemplazar el token que guardo el motor la ultima vez
    ActualizarCfg(cstrike + L"\\config.cfg", claves, lineaToken, true);
}

// Borra el token de los .cfg del juego. Se usa cuando la proteccion se apaga
// (se cerro el juego, se corto la sesion, se cierra el launcher): un CS nuevo
// abierto enseguida arranca SIN token valido, aunque el aviso a la API no
// haya llegado (ej. le bloquearon la red al launcher con el firewall).
void BorrarTokenDeJuego(const std::wstring& rutaHL) {
    if (rutaHL.empty()) return;
    std::wstring cstrike = rutaHL.substr(0, rutaHL.find_last_of(L"\\/")) + L"\\cstrike";
    const std::vector<std::string> claves = { "_forjtoken", "_forjhwid" };
    ActualizarCfg(cstrike + L"\\autoexec.cfg", claves, "", true);
    ActualizarCfg(cstrike + L"\\userconfig.cfg", claves, "", true);
    ActualizarCfg(cstrike + L"\\config.cfg", claves, "", true);
}
// ============================================================
//  ESCANEO
// ============================================================
// ============================================================
//  BUSCADOR DE PALABRAS PROHIBIDAS (comun a TODOS los escaneos)
// ============================================================
// Busca PalabrasProhibidas en un flujo de bytes como texto ASCII y como
// texto UTF-16LE (L"aimbot", lo normal en programas de Windows), en las dos
// alineaciones posibles. Se alimenta por bloques: los textos que quedan
// cortados entre dos bloques se siguen armando. Terminar() revisa lo que
// quedo pendiente al final (antes el ultimo texto del archivo no se miraba).
// Lista de palabras en uso = PalabrasProhibidas (compiladas) + las de la web.
// Se reemplaza entera al bajar la lista nueva; cada escaneo toma una copia
// (shared_ptr) al empezar, asi nunca ve una lista a medio cambiar.
struct ListaPalabras { std::vector<std::wstring> w; std::vector<std::string> low; };
static std::shared_ptr<const ListaPalabras> g_listaPalabras;
static SRWLOCK g_lockPalabras = SRWLOCK_INIT;
static std::shared_ptr<const ListaPalabras> ArmarListaPalabras(const std::vector<std::wstring>& extra) {
    std::shared_ptr<ListaPalabras> l = std::make_shared<ListaPalabras>();
    auto agregar = [&](const std::wstring& pal) {
        std::string lo = ws2s(pal); std::transform(lo.begin(), lo.end(), lo.begin(), ::tolower);
        if (lo.size() < 4 || std::find(l->low.begin(), l->low.end(), lo) != l->low.end()) return;
        l->w.push_back(pal); l->low.push_back(lo);
    };
    for (const auto& pal : PalabrasProhibidas) agregar(pal);   // las de siempre, primero
    for (const auto& pal : extra) agregar(pal);                // + las de la web
    return l;
}
static std::shared_ptr<const ListaPalabras> PalabrasActuales() {
    AcquireSRWLockShared(&g_lockPalabras);
    std::shared_ptr<const ListaPalabras> p = g_listaPalabras;
    ReleaseSRWLockShared(&g_lockPalabras);
    if (p) return p;
    std::shared_ptr<const ListaPalabras> n = ArmarListaPalabras({});
    AcquireSRWLockExclusive(&g_lockPalabras);
    if (!g_listaPalabras) g_listaPalabras = n;
    p = g_listaPalabras;
    ReleaseSRWLockExclusive(&g_lockPalabras);
    return p;
}
struct BuscadorPalabras {
    std::shared_ptr<const ListaPalabras> lista = PalabrasActuales();   // compiladas + web
    int idx = -1;                       // indice en 'lista' (-1 = nada)
    std::string contexto;               // texto donde aparecio (hasta 200 chars)
    unsigned long long offset = 0;      // posicion aproximada del texto
    bool Encontro() const { return idx >= 0; }
    std::wstring Palabra() const { return idx >= 0 ? lista->w[idx] : std::wstring(); }
    // true = encontro una palabra (y deja de buscar)
    bool Alimentar(const BYTE* p, size_t n) {
        for (size_t i = 0; i < n && idx < 0; i++) Byte(p[i]);
        return idx >= 0;
    }
    bool Terminar() {
        if (idx < 0) Revisar(asc, off - asc.size());
        for (int q = 0; q < 2 && idx < 0; q++) Revisar(wide[q], off - 2 * wide[q].size());
        return idx >= 0;
    }
private:
    std::string asc, wide[2];
    BYTE prev = 0; bool hayPrev = false;
    unsigned long long off = 0;
    static bool Imprimible(BYTE c) { return c >= 32 && c <= 126; }
    void Revisar(std::string& s, unsigned long long donde) {
        if (idx < 0 && s.length() >= 4) {
            std::string lo = s; std::transform(lo.begin(), lo.end(), lo.begin(), ::tolower);
            const auto& pals = lista->low;
            for (size_t k = 0; k < pals.size(); k++) {
                if (lo.find(pals[k]) == std::string::npos) continue;
                idx = (int)k; contexto = s.substr(0, 200); offset = donde;
                break;
            }
        }
        s.clear();
    }
    void Byte(BYTE c) {
        // ASCII
        if (Imprimible(c)) { if (asc.size() < 4096) asc += (char)c; }
        else Revisar(asc, off - asc.size());
        // UTF-16LE: el par (prev, c) empieza en off-1; su alineacion es (off-1)&1
        if (hayPrev && idx < 0) {
            std::string& w = wide[(off - 1) & 1];
            if (Imprimible(prev) && c == 0) { if (w.size() < 4096) w += (char)prev; }
            else Revisar(w, off - 1 - 2 * w.size());
        }
        prev = c; hayPrev = true; off++;
    }
};

ResultadoEscaneo EscanearStringsEnDLL(const std::wstring& rutaDLL) {
    ResultadoEscaneo r; r.dllRutaCompleta = rutaDLL;
    size_t pos = rutaDLL.find_last_of(L"\\/"); r.dllNombre = (pos != std::wstring::npos) ? rutaDLL.substr(pos + 1) : rutaDLL;
    HANDLE hFile = CreateFileW(rutaDLL.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return r;
    // SIN limite de tamano: antes un archivo de mas de 15 MB no se escaneaba
    // (bastaba con rellenar el cheat con bytes para que pasara).
    const DWORD BUF = 1024 * 1024;
    std::vector<BYTE> buf(BUF);
    BuscadorPalabras b;
    DWORD leidos = 0;
    while (!b.Encontro() && ReadFile(hFile, buf.data(), BUF, &leidos, NULL) && leidos > 0)
        b.Alimentar(buf.data(), leidos);
    if (!b.Encontro()) b.Terminar();
    CloseHandle(hFile);
    if (b.Encontro()) { r.palabra = b.Palabra(); r.encontrado = true; }
    return r;
}

static std::map<std::wstring, ResultadoEscaneo> g_cacheScanStrings;
static CRITICAL_SECTION g_csScanStrings;
static bool g_csScanInit = false;
static ResultadoEscaneo EscanearStringsCacheado(const std::wstring& ruta, const std::wstring& hash) {
    if (!g_csScanInit) { InitializeCriticalSection(&g_csScanStrings); g_csScanInit = true; }
    EnterCriticalSection(&g_csScanStrings);
    auto it = g_cacheScanStrings.find(hash);
    if (it != g_cacheScanStrings.end()) { ResultadoEscaneo r = it->second; LeaveCriticalSection(&g_csScanStrings); return r; }
    LeaveCriticalSection(&g_csScanStrings);
    ResultadoEscaneo r = EscanearStringsEnDLL(ruta);
    EnterCriticalSection(&g_csScanStrings);
    if (g_cacheScanStrings.size() > 3000) g_cacheScanStrings.clear();
    g_cacheScanStrings[hash] = r;
    LeaveCriticalSection(&g_csScanStrings);
    return r;
}

// ---- Descarga de las listas extra (web) ----
static bool PostJsonRespuesta(const wchar_t* endpoint, const std::string& json, std::string& res) {
    res.clear();
    HINTERNET hS = ForjInternetOpen(); if (!hS) return false;
    HINTERNET hC = InternetConnectW(hS, API_DOMAIN, API_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    bool ok = false;
    if (hC) {
        HINTERNET hR = HttpOpenRequestW(hC, L"POST", endpoint, NULL, NULL, NULL, FORJ_REQ_FLAGS, 0);
        if (hR) {
            wchar_t head[] = L"Content-Type: application/json; charset=utf-8";
            if (HttpSendRequestW(hR, head, (DWORD)wcslen(head), (LPVOID)json.c_str(), (DWORD)json.length())) {
                char buf[4096]; DWORD rd = 0;
                while (InternetReadFile(hR, buf, sizeof(buf), &rd) && rd > 0 && res.size() < 1024 * 1024) res.append(buf, rd);
                ok = !res.empty();
            }
            InternetCloseHandle(hR);
        }
        InternetCloseHandle(hC);
    }
    return ok;
}
// "clave":["a","b",...] -> {a, b}. Solo textos simples (hashes y palabras validadas).
static std::vector<std::string> JsonListaTextos(const std::string& j, const char* clave) {
    std::vector<std::string> out;
    std::string k = std::string("\"") + clave + "\":[";
    size_t p = j.find(k); if (p == std::string::npos) return out;
    p += k.size();
    while (p < j.size() && j[p] != ']') {
        if (j[p] == '"') {
            size_t q = j.find('"', p + 1); if (q == std::string::npos) break;
            out.push_back(j.substr(p + 1, q - p - 1));
            p = q + 1;
        }
        else p++;
    }
    return out;
}
static bool EsHashHex64(const std::string& h) {
    if (h.size() != 64) return false;
    for (char c : h) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}
static bool EsPalabraValida(const std::string& w) {
    if (w.size() < 6 || w.size() > 40) return false;   // igual que la API: una palabra corta banearia a todos
    for (char c : w) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) return false;
    return true;
}
// ============================================================
//  FIRMA DE LAS LISTAS (ECDSA P-256 / SHA-256)
// ============================================================
// El servidor firma cada respuesta de listas con una clave privada que solo
// esta en el servidor. Aca va la clave PUBLICA (X||Y, 64 bytes): sirve para
// comprobar, no para firmar. Si alguien cambia un hash en el camino (proxy,
// certificado falso instalado en la PC), la firma no coincide y la respuesta
// se descarta. El nonce lo genera el launcher en cada pedido: una respuesta
// vieja (grabada antes) no se puede volver a usar.
// Si cambias la clave del servidor (ac_firma_listas.key), pega aca la publica
// nueva que muestra el servidor al arrancar y recompila.
static const BYTE AC_FIRMA_PUB[64] = { 0x17,0x0e,0x6b,0x63,0x86,0xca,0x4f,0xbc,0x53,0x72,0x9d,0xf1,0x4f,0x76,0x20,0x22,0xfc,0xb2,0x32,0xf5,0x90,0xeb,0x6c,0x85,0xed,0x9c,0x84,0xed,0x8e,0xc5,0x88,0x3f,0xa2,0x90,0x96,0xc0,0x52,0xed,0x42,0x26,0xa0,0x65,0x67,0x3b,0x6e,0xef,0x7a,0xf9,0x3f,0x4d,0x92,0x08,0xfc,0x1e,0x39,0x1d,0xc6,0x4e,0x97,0x3d,0x5b,0xf3,0x64,0x47 };
static volatile LONG g_listasFirmaFallos = 0;
static std::string NonceAleatorio() {
    BYTE b[16] = { 0 };
    if (BCryptGenRandom(NULL, b, sizeof(b), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return "";
    std::string h; char hx[3];
    for (BYTE x : b) { sprintf_s(hx, sizeof(hx), "%02x", x); h += hx; }
    return h;
}
static bool HexABytes(const std::string& h, std::vector<BYTE>& out) {
    out.clear(); if (h.size() % 2) return false;
    for (size_t i = 0; i < h.size(); i += 2) {
        int v = 0;
        for (int k = 0; k < 2; k++) {
            char c = h[i + k]; v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0'; else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10; else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10; else return false;
        }
        out.push_back((BYTE)v);
    }
    return true;
}
static bool Sha256Bytes(const std::string& data, BYTE dig[32]) {
    BCRYPT_ALG_HANDLE hA = NULL; BCRYPT_HASH_HANDLE hH = NULL; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hA, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return false;
    if (BCryptCreateHash(hA, &hH, NULL, 0, NULL, 0, 0) == 0) {
        ok = BCryptHashData(hH, (PUCHAR)data.data(), (ULONG)data.size(), 0) == 0 && BCryptFinishHash(hH, dig, 32, 0) == 0;
        BCryptDestroyHash(hH);
    }
    BCryptCloseAlgorithmProvider(hA, 0);
    return ok;
}
static bool VerificarFirmaAC(const std::string& texto, const std::string& firmaHex) {
    std::vector<BYTE> sig;
    if (firmaHex.size() != 128 || !HexABytes(firmaHex, sig)) return false;
    BYTE dig[32];
    if (!Sha256Bytes(texto, dig)) return false;
    BCRYPT_ALG_HANDLE hE = NULL; BCRYPT_KEY_HANDLE hK = NULL; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hE, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) != 0) return false;
    BYTE blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB* hd = (BCRYPT_ECCKEY_BLOB*)blob;
    hd->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC; hd->cbKey = 32;
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB), AC_FIRMA_PUB, 64);
    if (BCryptImportKeyPair(hE, NULL, BCRYPT_ECCPUBLIC_BLOB, &hK, blob, sizeof(blob), 0) == 0) {
        ok = BCryptVerifySignature(hK, NULL, dig, sizeof(dig), sig.data(), (ULONG)sig.size(), 0) == 0;
        BCryptDestroyKey(hK);
    }
    BCryptCloseAlgorithmProvider(hE, 0);
    return ok;
}
static std::string UnirComa(const std::vector<std::string>& v) { std::string r; for (size_t i = 0; i < v.size(); i++) { if (i) r += ','; r += v[i]; } return r; }

// Baja las listas extra y las SUMA a las compiladas. Sin respuesta (o con la
// firma mal): quedan las de siempre (y las ultimas que se bajaron bien).
static void CargarListasWeb() {
    if (DEBUG_MODE || SessionToken.empty() || NickActual.empty()) return;
    const std::string nonce = NonceAleatorio();
    if (nonce.empty()) return;
    std::string json = "{\"nickname\":\"" + JsonEscape(ws2s(NickActual)) + "\",\"hwid\":\"" + JsonEscape(MyHWID.empty() ? GetHWID() : MyHWID)
        + "\",\"sessionToken\":\"" + JsonEscape(SessionToken) + "\",\"nonce\":\"" + nonce + "\"}";
    std::string res;
    if (!PostJsonRespuesta(OBFW(L"/api/launcher/listas").c_str(), json, res) || res.find("\"success\":true") == std::string::npos) return;
    const std::vector<std::string> rawP = JsonListaTextos(res, "permitidos"), rawX = JsonListaTextos(res, "prohibidos"), rawW = JsonListaTextos(res, "palabras");
    // Firma: tiene que ser del servidor y de ESTE pedido (nonce). Si no, se descarta todo.
    if (JsonGetString(res, "nonce") != nonce ||
        !VerificarFirmaAC(std::string("FORJAREX-LISTAS-V1\n") + nonce + "\n" + UnirComa(rawP) + "\n" + UnirComa(rawX) + "\n" + UnirComa(rawW), JsonGetString(res, "firma"))) {
        InterlockedIncrement(&g_listasFirmaFallos);
        return;
    }
    std::unordered_set<std::wstring> perm, proh;
    for (const auto& h : rawP) if (EsHashHex64(h)) perm.insert(s2ws(h));
    for (const auto& h : rawX) if (EsHashHex64(h)) proh.insert(s2ws(h));
    std::vector<std::wstring> pals;
    for (const auto& w : rawW) if (EsPalabraValida(w)) pals.push_back(s2ws(w));
    AcquireSRWLockExclusive(&g_lockListasWeb);
    g_hashesPermitidosWeb.swap(perm);
    g_hashesProhibidosWeb.swap(proh);
    ReleaseSRWLockExclusive(&g_lockListasWeb);
    std::shared_ptr<const ListaPalabras> nueva = ArmarListaPalabras(pals);
    bool cambio;
    AcquireSRWLockExclusive(&g_lockPalabras);
    cambio = !g_listaPalabras || g_listaPalabras->low != nueva->low;
    g_listaPalabras = nueva;
    ReleaseSRWLockExclusive(&g_lockPalabras);
    if (cambio) {
        // Palabras nuevas: lo ya escaneado se vuelve a revisar con la lista nueva
        if (!g_csScanInit) { InitializeCriticalSection(&g_csScanStrings); g_csScanInit = true; }
        EnterCriticalSection(&g_csScanStrings);
        g_cacheScanStrings.clear();
        LeaveCriticalSection(&g_csScanStrings);
    }
}
static unsigned __stdcall HiloCargarListasWeb(void*) { CargarListasWeb(); return 0; }

void InicializarCaches() {
    if (!g_csHashArchivosInit) { InitializeCriticalSection(&g_csHashArchivos); g_csHashArchivosInit = true; }
    if (!g_csFirmasInit) { InitializeCriticalSection(&g_csFirmas); g_csFirmasInit = true; }
    if (!g_csScanInit) { InitializeCriticalSection(&g_csScanStrings); g_csScanInit = true; }
    ForjInternetOpen();
}

// ============================================================
//  RUTA REAL DE UN MODULO (segun el KERNEL, no segun el juego)
// ============================================================
// GetModuleFileNameExW lee la ruta de la lista de modulos que esta DENTRO de
// la memoria del juego: un cheat la puede reescribir para que diga
// "C:\Windows\System32\d3d9.dll". Ademas, con el launcher en 64 bits y hl.exe
// en 32, las DLL de SysWOW64 aparecen como "System32" y se verificaba OTRO
// archivo. GetMappedFileNameW pregunta al kernel que archivo esta mapeado de
// verdad en esa direccion: eso no se puede falsificar desde el juego.
// \Device\HarddiskVolume3\Windows\x.dll -> C:\Windows\x.dll
static bool RutaNtADos(const std::wstring& d, std::wstring& out) {
    wchar_t unidades[512] = { 0 };
    if (!GetLogicalDriveStringsW((DWORD)(sizeof(unidades) / sizeof(unidades[0])) - 1, unidades)) return false;
    for (wchar_t* u = unidades; *u; u += wcslen(u) + 1) {
        wchar_t letra[3] = { u[0], L':', 0 };
        wchar_t nt[MAX_PATH] = { 0 };
        if (!QueryDosDeviceW(letra, nt, MAX_PATH)) continue;
        size_t n = wcslen(nt);
        if (n && d.size() > n && _wcsnicmp(d.c_str(), nt, n) == 0 && d[n] == L'\\') {
            out = std::wstring(letra) + d.substr(n);
            return true;
        }
    }
    return false;
}
static bool RutaRealDeImagen(HANDLE hProc, LPVOID base, std::wstring& out) {
    wchar_t dev[1024] = { 0 };
    if (!GetMappedFileNameW(hProc, base, dev, (DWORD)(sizeof(dev) / sizeof(dev[0])))) return false;
    return RutaNtADos(dev, out);   // ej: \Device\HarddiskVolume3\Windows\SysWOW64\x.dll
}
// Ruta a usar para hash / firma / escaneo: la REAL si se pudo obtener; si no,
// la que reporta el juego (comportamiento anterior). 'rutaJuego' devuelve la
// del juego para poder compararlas.
static std::wstring RutaModulo(HANDLE hProc, HMODULE hMod, std::wstring* rutaJuego = nullptr, bool* esReal = nullptr) {
    WCHAR peb[MAX_PATH] = { 0 };
    GetModuleFileNameExW(hProc, hMod, peb, MAX_PATH);
    if (rutaJuego) *rutaJuego = peb;
    std::wstring real;
    bool ok = RutaRealDeImagen(hProc, (LPVOID)hMod, real);
    if (esReal) *esReal = ok;
    return ok ? real : std::wstring(peb);
}
// Normaliza una ruta para comparar: nombre largo (sin PROGRA~1), minusculas,
// y en procesos de 32 bits System32 -> SysWOW64 (asi la ve el juego).
static std::wstring NormalizarRutaModulo(const std::wstring& ruta, bool juego32) {
    std::wstring r = ruta;
    wchar_t largo[1024] = { 0 };
    DWORD n = GetLongPathNameW(r.c_str(), largo, (DWORD)(sizeof(largo) / sizeof(largo[0])));
    if (n > 0 && n < sizeof(largo) / sizeof(largo[0])) r = largo;
    std::transform(r.begin(), r.end(), r.begin(), ::tolower);
    if (juego32) {
        const std::wstring& s32 = DirSystem32Real();
        wchar_t wow[MAX_PATH] = { 0 };
        if (GetSystemWow64DirectoryW(wow, MAX_PATH)) {
            std::wstring w = wow; std::transform(w.begin(), w.end(), w.begin(), ::tolower);
            if (r.compare(0, s32.size(), s32) == 0 && (r.size() == s32.size() || r[s32.size()] == L'\\'))
                r = w + r.substr(s32.size());
        }
    }
    return r;
}
// Hash SIN cache, para los modulos cargados en el juego. El cache por
// (ruta + tamano + fecha) se podia enganar: cambiar el contenido de una DLL
// aprobada manteniendo el tamano y restaurando la fecha con SetFileTime.
static std::wstring HashArchivoFresco(const std::wstring& ruta) {
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(ruta.c_str(), GetFileExInfoStandard, &fad)) return L"";
    return CalcularSHA256(ruta, true);
}

std::wstring ObtenerNombreDLLDesdeDireccion(HANDLE hProcess, LPCVOID address) {
    HMODULE hMods[1024]; DWORD cb;
    // LIST_MODULES_ALL: con el launcher en 64 bits tambien ve las DLL de 32 bits de hl.exe
    if (EnumProcessModulesEx(hProcess, hMods, sizeof(hMods), &cb, LIST_MODULES_ALL)) {
        for (unsigned int i = 0; i < min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE); i++) {
            MODULEINFO mi;
            if (GetModuleInformation(hProcess, hMods[i], &mi, sizeof(mi))) {
                if (address >= mi.lpBaseOfDll && address < (LPCVOID)((DWORD_PTR)mi.lpBaseOfDll + mi.SizeOfImage)) {
                    std::wstring n = RutaModulo(hProcess, hMods[i]);
                    if (!n.empty()) { size_t p = n.find_last_of(L"\\/"); return (p != std::wstring::npos) ? n.substr(p + 1) : n; }
                }
            }
        }
    }
    return L"<Desconocido>";
}

static std::wstring SHA256Bytes(const BYTE* data, size_t len);

static bool ModuloEnDireccion(HANDLE hProcess, DWORD_PTR addr, std::wstring& nombre, std::wstring& ruta, DWORD_PTR& baseMod) {
    HMODULE hMods[1024]; DWORD cb = 0;
    if (!EnumProcessModulesEx(hProcess, hMods, sizeof(hMods), &cb, LIST_MODULES_ALL)) return false;
    for (unsigned i = 0; i < min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE); i++) {
        MODULEINFO mi;
        if (!GetModuleInformation(hProcess, hMods[i], &mi, sizeof(mi))) continue;
        DWORD_PTR ini = (DWORD_PTR)mi.lpBaseOfDll;
        if (addr >= ini && addr < ini + mi.SizeOfImage) {
            std::wstring rm = RutaModulo(hProcess, hMods[i]);   // ruta real (kernel)
            if (!rm.empty()) {
                ruta = rm;
                size_t p = ruta.find_last_of(L"\\/");
                nombre = (p != std::wstring::npos) ? ruta.substr(p + 1) : ruta;
            }
            baseMod = ini;
            return true;
        }
    }
    return false;
}

ResultadoMemoria EscanearMemoriaProceso(HANDLE hProcess) {
    ResultadoMemoria primeroDatos;
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    LPCVOID addr = si.lpMinimumApplicationAddress;
    while (addr < si.lpMaximumApplicationAddress) {
        if (!VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi))) break;
        bool ejecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        bool interesante = (mbi.State == MEM_COMMIT) && !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
            (ejecutable || mbi.Type == MEM_PRIVATE);
        if (interesante && primeroDatos.encontrado && !ejecutable) interesante = false;
        if (interesante) {
            // Codigo ejecutable: se lee la region COMPLETA por partes de 1 MB
            // (antes solo el primer MB). Datos (chat, consola, heap): primer MB,
            // porque pueden ser enormes y un hallazgo ahi nunca banea.
            const SIZE_T total = ejecutable ? mbi.RegionSize : min(mbi.RegionSize, MAX_SCAN_REGION_BYTES);
            std::vector<char> buf(min(total, MAX_SCAN_REGION_BYTES));
            BuscadorPalabras b;
            SIZE_T hecho = 0, bytesRead = 0;
            bool hallado = false;
            while (hecho < total && !hallado) {
                SIZE_T aLeer = min(total - hecho, (SIZE_T)buf.size());
                bytesRead = 0;
                if (!ReadProcessMemory(hProcess, (LPCVOID)((DWORD_PTR)mbi.BaseAddress + hecho), buf.data(), aLeer, &bytesRead) || bytesRead == 0) break;
                hallado = b.Alimentar((const BYTE*)buf.data(), bytesRead);
                hecho += bytesRead;
            }
            if (!hallado && hecho > 0) hallado = b.Terminar();
            if (hallado) {
                // ASCII y UTF-16 (BuscadorPalabras), igual que el escaneo de archivos.
                ResultadoMemoria r;
                r.encontrado = true;
                r.palabra = b.Palabra();
                r.ejecutable = ejecutable;
                r.base = (DWORD_PTR)mbi.BaseAddress;
                r.allocBase = (DWORD_PTR)mbi.AllocationBase;
                r.size = mbi.RegionSize;
                r.protect = mbi.Protect;
                r.type = mbi.Type;
                r.offset = (DWORD_PTR)b.offset;
                r.contexto = b.contexto;
                r.hashRegion = SHA256Bytes((const BYTE*)buf.data(), bytesRead);   // del bloque donde aparecio
                DWORD_PTR baseMod = 0;
                r.enModulo = ModuloEnDireccion(hProcess, r.base, r.dllNombre, r.dllRutaCompleta, baseMod);
                if (!r.enModulo) { r.dllNombre = L"(sin modulo)"; r.dllRutaCompleta = L""; }
                if (ejecutable) return r;
                primeroDatos = r;
            }
        }
        addr = (LPCVOID)((DWORD_PTR)mbi.BaseAddress + mbi.RegionSize);
    }
    return primeroDatos;
}

// ============================================================
//  MANUAL MAP
// ============================================================
struct Rango { DWORD_PTR ini, fin; };
static std::vector<Rango> RangosDeModulos(HANDLE hProc) {
    std::vector<Rango> v;
    HMODULE hMods[1024]; DWORD cb = 0;
    if (EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &cb, LIST_MODULES_ALL)) {
        for (unsigned i = 0; i < min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE); i++) {
            MODULEINFO mi;
            if (GetModuleInformation(hProc, hMods[i], &mi, sizeof(mi)))
                v.push_back({ (DWORD_PTR)mi.lpBaseOfDll, (DWORD_PTR)mi.lpBaseOfDll + mi.SizeOfImage });
        }
    }
    return v;
}
static bool DentroDeAlgunModulo(const std::vector<Rango>& mods, DWORD_PTR addr) {
    for (const auto& r : mods) if (addr >= r.ini && addr < r.fin) return true;
    return false;
}
static std::wstring SHA256Bytes(const BYTE* data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = NULL; BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD cbObj = 0, cbHash = 0, cbData = 0; std::wstring res;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return res;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PBYTE)&cbObj, sizeof(DWORD), &cbData, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)&cbHash, sizeof(DWORD), &cbData, 0);
    std::vector<BYTE> obj(cbObj), out(cbHash);
    if (BCryptCreateHash(hAlg, &hHash, obj.data(), cbObj, NULL, 0, 0) == 0) {
        BCryptHashData(hHash, (PBYTE)data, (ULONG)len, 0);
        BCryptFinishHash(hHash, out.data(), cbHash, 0);
        for (BYTE b : out) { wchar_t hx[3]; swprintf(hx, 3, L"%02x", b); res += hx; }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return res;
}
static bool TieneCabeceraPE(const std::vector<BYTE>& b) {
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    DWORD lfanew = *(const DWORD*)&b[0x3C];
    return lfanew + 4 <= b.size() && memcmp(&b[lfanew], "PE\0\0", 4) == 0;
}
static std::wstring PalabraProhibidaEn(const std::vector<BYTE>& b) {
    BuscadorPalabras bp;
    if (bp.Alimentar(b.data(), b.size()) || bp.Terminar()) return bp.Palabra();
    return L"";
}

struct RegionSospechosa {
    DWORD_PTR base = 0; SIZE_T size = 0;
    bool cabeceraPE = false;
    std::wstring palabra;
    std::wstring hash;
};
std::vector<RegionSospechosa> DetectarManualMap(HANDLE hProc) {
    std::vector<RegionSospechosa> out;
    std::vector<Rango> mods = RangosDeModulos(hProc);
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    LPCVOID addr = si.lpMinimumApplicationAddress;
    while (addr < si.lpMaximumApplicationAddress && out.size() < 16) {
        if (!VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi))) break;
        bool ejecutable = (mbi.State == MEM_COMMIT) &&
            (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
        if (ejecutable && mbi.Type == MEM_PRIVATE && mbi.RegionSize >= MANUALMAP_MIN_BYTES &&
            !DentroDeAlgunModulo(mods, (DWORD_PTR)mbi.BaseAddress)) {
            RegionSospechosa r;
            r.base = (DWORD_PTR)mbi.BaseAddress; r.size = mbi.RegionSize;
            SIZE_T aLeer = min(mbi.RegionSize, (SIZE_T)(4 * 1024 * 1024));
            std::vector<BYTE> buf(aLeer); SIZE_T leidos = 0;
            if (ReadProcessMemory(hProc, mbi.BaseAddress, buf.data(), aLeer, &leidos) && leidos > 0) {
                buf.resize(leidos);
                r.palabra = PalabraProhibidaEn(buf);
                r.hash = SHA256Bytes(buf.data(), buf.size());
                r.cabeceraPE = TieneCabeceraPE(buf);
            }
            if (!r.cabeceraPE && mbi.AllocationBase && mbi.AllocationBase != mbi.BaseAddress) {
                std::vector<BYTE> hdr(4096); SIZE_T l2 = 0;
                if (ReadProcessMemory(hProc, mbi.AllocationBase, hdr.data(), hdr.size(), &l2) && l2 >= 0x40) {
                    hdr.resize(l2); r.cabeceraPE = TieneCabeceraPE(hdr);
                }
            }
            out.push_back(r);
        }
        addr = (LPCVOID)((DWORD_PTR)mbi.BaseAddress + mbi.RegionSize);
    }
    return out;
}

// ============================================================
//  CHEATS EXTERNOS
// ============================================================
bool EscanearProcesosExternos(DWORD gamePid, std::wstring& outNombre,
    std::wstring& outRuta, std::wstring& outPalabra,
    std::wstring* outHash = nullptr, DWORD* outPid = nullptr) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    bool found = false;
    DWORD selfPid = GetCurrentProcessId();
    if (Process32FirstW(hSnap, &pe)) {
        do {
            DWORD pid = pe.th32ProcessID;
            if (pid == 0 || pid == 4 || pid == selfPid || pid == gamePid) continue;
            // v9.5: se escanean TODOS los procesos que se puedan abrir, sin
            // excepciones por nombre (svchost.exe, conhost.exe...) ni por estar
            // en Windows o firmados: si el ejecutable tiene una palabra de cheat,
            // se banea. Los que no se pueden abrir (protegidos del sistema) se saltean.
            HANDLE hP = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!hP) continue;
            wchar_t ruta[MAX_PATH] = { 0 }; DWORD sz = MAX_PATH;
            if (QueryFullProcessImageNameW(hP, 0, ruta, &sz)) {
                std::wstring rp = ruta;
                // Sin limite de tamano (antes >15 MB se salteaba).
                {
                    std::wstring hash = HashArchivoCacheado(rp);
                    ResultadoEscaneo r = HashProhibido(hash) ? ResultadoEscaneo() : EscanearStringsCacheado(rp, hash);
                    if (HashProhibido(hash)) { r.encontrado = true; r.palabra = L"(hash de cheat conocido)"; }
                    if (r.encontrado) {
                        outNombre = pe.szExeFile; outRuta = rp; outPalabra = r.palabra; found = true;
                        if (outHash) *outHash = hash;
                        if (outPid) *outPid = pid;
                    }
                }
            }
            CloseHandle(hP);
            if (found) break;
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return found;
}

// ============================================================
//  VERIFICACIONES
// ============================================================
bool EsAdministrador() {
    BOOL fRet = FALSE; HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev; DWORD cb = sizeof(elev);
        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &cb)) fRet = elev.TokenIsElevated;
        CloseHandle(hToken);
    }
    return fRet;
}
bool VerificarCSNoAbierto(bool cerrarLauncher = false) {
    DWORD pid = GetProcessIdByName(L"hl.exe");
    if (pid != 0) {
        CerrarJuegoSiExiste();
        std::wstring cuerpo =
            L"Ten\u00E9s que abrir el juego DESPU\u00C9S de activar la protecci\u00F3n.\n\n"
            L"Flujo correcto:\n"
            L"1. Abr\u00ED el launcher FORJAREX\n"
            L"2. Inici\u00E1 sesi\u00F3n\n"
            L"3. Activ\u00E1 la protecci\u00F3n\n"
            L"4. Reci\u00E9n ah\u00ED abr\u00ED Counter-Strike 1.6\n\n";
        cuerpo += cerrarLauncher
            ? L"Se cerr\u00F3 el juego y el launcher. Volv\u00E9 a abrir el launcher y repet\u00ED el orden."
            : L"Cerr\u00E1 el juego e intent\u00E1 de nuevo.";
        ForjMsg(hMainWnd, L"Counter-Strike ya estaba abierto", cuerpo.c_str(), FM_WARN);
        if (cerrarLauncher) TerminarLauncher();
        return false;
    }
    return true;
}

// ============================================================
//  UI v8 - "Clean Slate" (sin cambios)
// ============================================================
#define WND_W        420
#define WND_H        580
#define TITLEBAR_H   44
#define FOOTER_H     28
#define MARGIN       32
#define CONTENT_W    (WND_W - MARGIN * 2)
#define WM_APP_REFRESH (WM_APP + 1)
#define WM_APP_WEBTOKEN (WM_APP + 2)   // v10.0: llego la sesion web para el panel

// ------------------------------------------------------------
//  v10.0: MODOS DE VENTANA
//  COMPACTO   = la ventana de siempre (WND_W x WND_H). Login, registro y todo
//               lo que pasa con la proteccion activa o el CS abierto.
//  PLATAFORMA = ventana grande con el panel web. Solo con la sesion iniciada,
//               la proteccion APAGADA y sin hl.exe corriendo.
// ------------------------------------------------------------
enum class Modo { COMPACTO, PLATAFORMA };
static Modo g_modo = Modo::COMPACTO;
static int  g_cw = WND_W, g_ch = WND_H;     // area cliente actual
static int  g_bufW = 0, g_bufH = 0;         // tamanio del doble buffer
static RECT g_rcPlataforma = { 0, 0, 0, 0 };   // ultima posicion de la ventana grande
static bool g_plataformaMax = false;

#define PLAT_W_DEF   1280
#define PLAT_H_DEF   800
#define PLAT_W_MIN   980
#define PLAT_H_MIN   660
#define SB_W         264      // barra lateral
#define TB_H         44       // barra de herramientas del panel web
#define PLAT_CARD_H  150
#define ID_NAV0      500

static const DWORD ESTILO_COMPACTO = WS_POPUP | WS_CLIPCHILDREN | WS_MINIMIZEBOX | WS_SYSMENU;
static const DWORD ESTILO_PLATAFORMA = ESTILO_COMPACTO | WS_THICKFRAME | WS_MAXIMIZEBOX;

static const std::wstring g_webDomain = OBFW(L"forjarex.com");
static std::wstring WebBase() { return L"https://" + g_webDomain; }

struct NavItem { const wchar_t* texto; const wchar_t* ruta; };
static const NavItem g_nav[] = {
    { L"Inicio",             L"/" },
    { L"Mi panel",           L"/dashboard" },
    { L"Mi perfil",          L"/perfil/me" },
    { L"Buscar jugadores",   L"/jugadores" },
    { L"Equipos",            L"/equipos" },
    { L"Rankings",           L"/rankings" },
    { L"Torneos",            L"/torneos" },
    { L"Scrims",             L"/scrims" },
    { L"Servidores en vivo", L"/en-vivo" },
    { L"Servidores",         L"/servidores" },
    { L"Foro",               L"/foro" },
    { L"Mensajes",           L"/mensajes" },
    { L"Mercado",            L"/mercado" },
    { L"Soporte",            L"/soporte" },
};
#define NAV_N ((int)(sizeof(g_nav) / sizeof(g_nav[0])))
static HWND g_hNav[NAV_N] = { 0 };
static int  g_navSel = 1;   // arranca en "Mi panel"

// Estado del WebView2 (todo se usa SOLO desde el hilo de la ventana)
enum { WV_NADA, WV_CREANDO, WV_LISTO, WV_SIN_RUNTIME, WV_ERROR };
static int     g_wvEstado = WV_NADA;
static HRESULT g_wvError = S_OK;
static UINT    g_wvGen = 0;            // cambia al destruir: invalida callbacks viejos
static ICoreWebView2Environment* g_wvEnv = NULL;
static ICoreWebView2Controller* g_wvCtrl = NULL;
static ICoreWebView2* g_wv = NULL;
static bool    g_wvAtras = false, g_wvAdelante = false;
static bool    g_wvArrancado = false;      // ya se hizo la primera navegacion
static std::wstring g_wvUrl;           // pagina actual
static std::wstring g_wvTitulo;        // titulo de la pagina actual
static std::wstring g_wvPendiente;     // a donde ir cuando se cree el panel
static std::string  g_webToken;        // sesion web emitida para este launcher
static bool    g_webTokenListo = false;
static LONG    g_webTokenGen = 0;

// MODO OPTIMIZADO: el jugador elige quedarse solo con el anti-cheat (ventana
// compacta, sin WebView2) aunque la proteccion este apagada. Se recuerda entre
// aperturas en %APPDATA%\Forjarex\optimizado.txt ("1" / "0").
static bool g_modoOptimizado = false;
static std::wstring RutaModoOptimizado() {
    wchar_t appdata[MAX_PATH] = { 0 };
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, appdata)))
        return std::wstring(appdata) + L"\\Forjarex\\optimizado.txt";
    return L"";
}
static void GuardarModoOptimizado() {
    std::wstring p = RutaModoOptimizado(); if (p.empty()) return;
    CreateDirectoryW(p.substr(0, p.find_last_of(L"\\/")).c_str(), NULL);
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, g_modoOptimizado ? "1" : "0", 1, &w, NULL); CloseHandle(h); }
}
static void CargarModoOptimizado() {
    std::wstring p = RutaModoOptimizado(); if (p.empty()) return;
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    char c = 0; DWORD r = 0;
    ReadFile(h, &c, 1, &r, NULL);
    CloseHandle(h);
    g_modoOptimizado = (r == 1 && c == '1');
}

static void ActualizarModo();
static void LayoutControles();
static void CrearWebView();
static void DestruirWebView();
static void RedibujarTodo();

// Botones de la barra de titulo (dependen del ancho actual)
static RECT RcBtnClose() { RECT r = { g_cw - 44, 0, g_cw, TITLEBAR_H }; return r; }
static RECT RcBtnMax() { RECT r = { g_cw - 88, 0, g_cw - 44, TITLEBAR_H }; return r; }
static RECT RcBtnMin() {
    int d = (g_modo == Modo::PLATAFORMA) ? 132 : 88;
    RECT r = { g_cw - d, 0, g_cw - d + 44, TITLEBAR_H }; return r;
}
static RECT RcContenidoWeb() {   // donde va el WebView2 (deja 4 px a la derecha para redimensionar)
    RECT r = { SB_W + 1, TITLEBAR_H + TB_H + 1, g_cw - 4, g_ch - FOOTER_H };
    if (r.right < r.left) r.right = r.left;
    if (r.bottom < r.top) r.bottom = r.top;
    return r;
}
static int PlatCardY() { return TITLEBAR_H + 16 + 52; }

void UiRefresh() {
    if (hMainWnd) PostMessageW(hMainWnd, WM_APP_REFRESH, 0, 0);
}
static void SetLastScanTime(const std::string& s) {
    EnterCriticalSection(&g_csUi);
    g_lastScanTime = s;
    LeaveCriticalSection(&g_csUi);
}
static std::string GetLastScanTime() {
    EnterCriticalSection(&g_csUi);
    std::string s = g_lastScanTime;
    LeaveCriticalSection(&g_csUi);
    return s;
}

static std::map<COLORREF, HBRUSH> g_brushCache;
static std::map<std::pair<COLORREF, int>, HPEN> g_penCache;

static HBRUSH Br(COLORREF c) {
    auto it = g_brushCache.find(c);
    if (it != g_brushCache.end()) return it->second;
    HBRUSH b = CreateSolidBrush(c);
    g_brushCache[c] = b;
    return b;
}
static HPEN Pn(COLORREF c, int w = 1) {
    auto key = std::make_pair(c, w);
    auto it = g_penCache.find(key);
    if (it != g_penCache.end()) return it->second;
    HPEN p = CreatePen(PS_SOLID, w, c);
    g_penCache[key] = p;
    return p;
}
static void LiberarCacheGDI() {
    for (auto& kv : g_brushCache) DeleteObject(kv.second);
    for (auto& kv : g_penCache) DeleteObject(kv.second);
    g_brushCache.clear(); g_penCache.clear();
}

static RECT RC(int x, int y, int w, int h) { RECT r = { x, y, x + w, y + h }; return r; }

static void FillR(HDC hdc, int x, int y, int w, int h, COLORREF c) {
    RECT r = RC(x, y, w, h);
    FillRect(hdc, &r, Br(c));
}
static void HLine(HDC hdc, int x, int y, int w, COLORREF c) {
    FillR(hdc, x, y, w, 1, c);
}
static void RoundBox(HDC hdc, const RECT& r, COLORREF fill, COLORREF border, int radius) {
    HGDIOBJ ob = SelectObject(hdc, Br(fill));
    HGDIOBJ op = SelectObject(hdc, Pn(border));
    RoundRect(hdc, r.left, r.top, r.right, r.bottom, radius, radius);
    SelectObject(hdc, ob); SelectObject(hdc, op);
}
static void Circle(HDC hdc, int cx, int cy, int r, COLORREF fill, COLORREF border, int pw = 1) {
    HGDIOBJ ob = SelectObject(hdc, Br(fill));
    HGDIOBJ op = SelectObject(hdc, Pn(border, pw));
    Ellipse(hdc, cx - r, cy - r, cx + r + 1, cy + r + 1);
    SelectObject(hdc, ob); SelectObject(hdc, op);
}
static void Txt(HDC hdc, const std::wstring& s, RECT r, COLORREF col, HFONT f,
    UINT flags = DT_LEFT | DT_VCENTER | DT_SINGLELINE) {
    SelectObject(hdc, f);
    SetTextColor(hdc, col);
    SetBkMode(hdc, TRANSPARENT);
    DrawTextW(hdc, s.c_str(), -1, &r, flags | DT_NOPREFIX);
}
static int TxtWidth(HDC hdc, const std::wstring& s, HFONT f) {
    SelectObject(hdc, f);
    SIZE sz = { 0, 0 };
    GetTextExtentPoint32W(hdc, s.c_str(), (int)s.size(), &sz);
    return sz.cx;
}

static const RECT g_frLoginNick = RC(MARGIN, 180, CONTENT_W, 42);
static const RECT g_frLoginPass = RC(MARGIN, 258, CONTENT_W, 42);
static const RECT g_frReg[4] = {
    RC(MARGIN, 160, CONTENT_W, 40),
    RC(MARGIN, 224, CONTENT_W, 40),
    RC(MARGIN, 288, CONTENT_W, 40),
    RC(MARGIN, 352, CONTENT_W, 40),
};
static const RECT g_rcStats = { MARGIN, 344, WND_W - MARGIN, 452 };

static int  g_hoverTB = 0;
static bool g_trackingMouse = false;
static HWND g_hoverBtn = NULL;
static HWND g_focusEdit = NULL;
static WNDPROC g_origBtnProc = NULL;
static WNDPROC g_origEditProc = NULL;

static const RECT* FrameDe(HWND hEdit) {
    if (hEdit == hLoginNickEdit) return &g_frLoginNick;
    if (hEdit == hLoginPassEdit) return &g_frLoginPass;
    if (hEdit == hRegNickEdit)   return &g_frReg[0];
    if (hEdit == hRegEmailEdit)  return &g_frReg[1];
    if (hEdit == hRegPassEdit)   return &g_frReg[2];
    if (hEdit == hRegPass2Edit)  return &g_frReg[3];
    return NULL;
}
static void InvalidarFrame(HWND hEdit) {
    const RECT* fr = FrameDe(hEdit);
    if (!fr) return;
    RECT r = *fr; InflateRect(&r, 2, 2);
    InvalidateRect(hMainWnd, &r, FALSE);
}

static void DrawInput(HDC hdc, const RECT& fr, HWND hEdit) {
    bool foco = (g_focusEdit == hEdit);
    RoundBox(hdc, fr, C_SURFACE2, foco ? C_ACCENT : C_LINE, 10);
}

static void DrawLabel(HDC hdc, const std::wstring& s, const RECT& frameDebajo) {
    RECT r = RC(frameDebajo.left, frameDebajo.top - 22, CONTENT_W, 18);
    Txt(hdc, s, r, C_TEXT2, hFontLabel);
}

static void DrawTitleBar(HDC hdc) {
    RECT logo = RC(16, 12, 20, 20);
    RoundBox(hdc, logo, C_ACCENT, C_ACCENT, 6);
    Txt(hdc, L"F", logo, C_ON_ACCENT, hFontLogo, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    RECT rt = RC(46, 0, 200, TITLEBAR_H);
    Txt(hdc, L"FORJAREX", rt, C_TEXT, hFontH2);
    int w = TxtWidth(hdc, L"FORJAREX", hFontH2);
    RECT rs = RC(46 + w + 8, 1, 140, TITLEBAR_H);
    Txt(hdc, g_modo == Modo::PLATAFORMA ? L"Plataforma" : L"Anti-Cheat", rs, C_TEXT3, hFontSmall);

    const RECT rMin = RcBtnMin(), rMax = RcBtnMax(), rClose = RcBtnClose();
    if (DEBUG_MODE) {
        RECT rd = RC(rMin.left - 62, 13, 52, 18);
        RoundBox(hdc, rd, C_WARN_BG, C_WARN_BG, 6);
        Txt(hdc, L"DEBUG", rd, C_WARN, hFontSmallB, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    if (g_hoverTB == 1) FillR(hdc, rMin.left, 0, 44, TITLEBAR_H, C_SURFACE2);
    int mx = (rMin.left + rMin.right) / 2;
    FillR(hdc, mx - 5, TITLEBAR_H / 2, 10, 1, g_hoverTB == 1 ? C_TEXT : C_TEXT2);

    if (g_modo == Modo::PLATAFORMA) {   // maximizar / restaurar
        if (g_hoverTB == 3) FillR(hdc, rMax.left, 0, 44, TITLEBAR_H, C_SURFACE2);
        int qx = (rMax.left + rMax.right) / 2, qy = TITLEBAR_H / 2;
        COLORREF qc = g_hoverTB == 3 ? C_TEXT : C_TEXT2;
        HGDIOBJ ob2 = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        HGDIOBJ op2 = SelectObject(hdc, Pn(qc));
        if (hMainWnd && IsZoomed(hMainWnd)) {
            Rectangle(hdc, qx - 5, qy - 3, qx + 4, qy + 6);
            MoveToEx(hdc, qx - 3, qy - 5, NULL); LineTo(hdc, qx + 6, qy - 5); LineTo(hdc, qx + 6, qy + 4);
        }
        else Rectangle(hdc, qx - 5, qy - 5, qx + 6, qy + 6);
        SelectObject(hdc, ob2); SelectObject(hdc, op2);
    }

    if (g_hoverTB == 2) FillR(hdc, rClose.left, 0, 44, TITLEBAR_H, C_ERR);
    int cx = (rClose.left + rClose.right) / 2, cy = TITLEBAR_H / 2;
    HGDIOBJ op = SelectObject(hdc, Pn(g_hoverTB == 2 ? C_WHITE : C_TEXT2));
    MoveToEx(hdc, cx - 5, cy - 5, NULL); LineTo(hdc, cx + 6, cy + 6);
    MoveToEx(hdc, cx + 5, cy - 5, NULL); LineTo(hdc, cx - 6, cy + 6);
    SelectObject(hdc, op);
}

static void DrawFooter(HDC hdc) {
    int y = g_ch - FOOTER_H;
    HLine(hdc, 0, y, g_cw, C_LINE);
    RECT rl = RC(16, y, g_cw / 2, FOOTER_H);
    std::wstring izq = L"v" + s2ws(LAUNCHER_VERSION);
    if (g_modo == Modo::PLATAFORMA)
        izq += L"  \u00B7  La plataforma se cierra sola al activar la protecci\u00F3n";
    Txt(hdc, izq, rl, C_TEXT3, hFontSmall);

    COLORREF col = UsuarioAutenticado ? C_OK : C_TEXT3;
    std::wstring s = UsuarioAutenticado ? L"Conectado al servidor" : L"Sin sesi\u00F3n";
    int tw = TxtWidth(hdc, s, hFontSmall);
    int x = g_cw - 16 - tw;
    Circle(hdc, x - 10, y + FOOTER_H / 2, 3, col, col);
    RECT rr = RC(x, y, tw + 2, FOOTER_H);
    Txt(hdc, s, rr, C_TEXT2, hFontSmall);
}

static void DrawLogin(HDC hdc) {
    Txt(hdc, L"Iniciar sesi\u00F3n", RC(MARGIN, 84, CONTENT_W, 28), C_TEXT, hFontTitle);
    Txt(hdc, L"Us\u00E1 tu cuenta de FORJAREX para continuar.", RC(MARGIN, 114, CONTENT_W, 20), C_TEXT2, hFontBody);

    DrawLabel(hdc, L"Usuario o email", g_frLoginNick);
    DrawInput(hdc, g_frLoginNick, hLoginNickEdit);
    DrawLabel(hdc, L"C\u00F3digo de acceso", g_frLoginPass);
    DrawInput(hdc, g_frLoginPass, hLoginPassEdit);
    Txt(hdc, L"Solo n\u00FAmeros, de 4 a 20 d\u00EDgitos.",
        RC(MARGIN, g_frLoginPass.bottom + 6, CONTENT_W, 18), C_TEXT3, hFontSmall);
}

static void DrawRegister(HDC hdc) {
    Txt(hdc, L"Crear cuenta", RC(MARGIN, 72, CONTENT_W, 28), C_TEXT, hFontTitle);
    Txt(hdc, L"Sirve para el launcher y para la web.", RC(MARGIN, 102, CONTENT_W, 20), C_TEXT2, hFontBody);

    const wchar_t* labels[4] = { L"Nombre de usuario", L"Email", L"C\u00F3digo de acceso", L"Confirmar c\u00F3digo" };
    HWND edits[4] = { hRegNickEdit, hRegEmailEdit, hRegPassEdit, hRegPass2Edit };
    for (int i = 0; i < 4; i++) {
        DrawLabel(hdc, labels[i], g_frReg[i]);
        DrawInput(hdc, g_frReg[i], edits[i]);
    }
    Txt(hdc, L"Solo n\u00FAmeros, de 4 a 20 d\u00EDgitos.",
        RC(MARGIN, g_frReg[3].bottom + 6, CONTENT_W, 18), C_TEXT3, hFontSmall);
}

static void DrawUserRow(HDC hdc) {
    int cx = MARGIN + 18, cy = 80;
    Circle(hdc, cx, cy, 18, C_ACCENT_BG, C_ACCENT_BG);
    std::wstring ini = NickActual.empty() ? L"?" : NickActual.substr(0, 1);
    CharUpperW(&ini[0]);
    Txt(hdc, ini, RC(cx - 18, cy - 18, 37, 37), C_ACCENT_H, hFontH2, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    RECT rn = RC(MARGIN + 46, 61, 200, 20);
    Txt(hdc, NickActual.empty() ? L"Usuario" : NickActual, rn, C_TEXT, hFontH2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    Txt(hdc, L"Sesi\u00F3n iniciada", RC(MARGIN + 46, 81, 200, 18), C_TEXT3, hFontSmall);

    RoundBox(hdc, RC(MARGIN, 116, CONTENT_W, 36), C_SURFACE, C_SURFACE, 10);
}

static void DrawEstadoIcono(HDC hdc, int cx, int cy) {
    if (EstadoBoton == 2) {
        Circle(hdc, cx, cy, 28, C_OK_BG, C_OK, 2);
        HGDIOBJ op = SelectObject(hdc, Pn(C_OK, 3));
        MoveToEx(hdc, cx - 10, cy + 1, NULL);
        LineTo(hdc, cx - 3, cy + 8);
        LineTo(hdc, cx + 11, cy - 7);
        SelectObject(hdc, op);
    }
    else if (EstadoBoton == 1) {
        Circle(hdc, cx, cy, 28, C_WARN_BG, C_WARN, 2);
        for (int i = -1; i <= 1; i++) Circle(hdc, cx + i * 9, cy, 3, C_WARN, C_WARN);
    }
    else if (EstadoBoton == 3) {
        Circle(hdc, cx, cy, 28, C_ACCENT_BG, C_ACCENT, 2);
        Circle(hdc, cx - 3, cy - 3, 8, C_ACCENT_BG, C_ACCENT_H, 2);
        HGDIOBJ op = SelectObject(hdc, Pn(C_ACCENT_H, 3));
        MoveToEx(hdc, cx + 3, cy + 3, NULL); LineTo(hdc, cx + 10, cy + 10);
        SelectObject(hdc, op);
    }
    else {
        Circle(hdc, cx, cy, 28, C_SURFACE2, C_LINE2, 2);
        POINT sh[6] = {
            { cx,      cy - 12 }, { cx + 10, cy - 8 }, { cx + 10, cy + 1 },
            { cx,      cy + 12 }, { cx - 10, cy + 1 }, { cx - 10, cy - 8 }
        };
        HGDIOBJ ob = SelectObject(hdc, Br(C_SURFACE2));
        HGDIOBJ op = SelectObject(hdc, Pn(C_TEXT2, 2));
        Polygon(hdc, sh, 6);
        SelectObject(hdc, ob); SelectObject(hdc, op);
    }
}

static void DrawStatTile(HDC hdc, int x, int y, int w, const std::wstring& label,
    const std::wstring& value, COLORREF vc) {
    RoundBox(hdc, RC(x, y, w, 72), C_SURFACE, C_LINE, 10);
    Txt(hdc, label, RC(x + 12, y + 10, w - 24, 18), C_TEXT3, hFontSmall);
    Txt(hdc, value, RC(x + 12, y + 32, w - 24, 28), vc, hFontBig);
}

static void DrawTabEstado(HDC hdc) {
    RECT card = RC(MARGIN, 168, CONTENT_W, 156);
    RoundBox(hdc, card, C_SURFACE, C_LINE, 12);
    DrawEstadoIcono(hdc, WND_W / 2, 218);

    const wchar_t* titulo; const wchar_t* sub;
    if (EstadoBoton == 2 && g_sinConexionAPI) {
        titulo = L"Reconectando con FORJAREX...";
        sub = L"Revis\u00E1 tu conexi\u00F3n o visit\u00E1 www.forjarex.com";
    }
    else if (EstadoBoton == 2) {
        titulo = L"Protecci\u00F3n activa";
        sub = L"Counter-Strike 1.6 est\u00E1 protegido.";
    }
    else if (EstadoBoton == 3) {
        titulo = L"Comprobando archivos";
        sub = L"Verificando la carpeta de Counter-Strike 1.6...";
    }
    else if (EstadoBoton == 1) {
        titulo = L"Esperando Counter-Strike";
        sub = L"Abr\u00ED el juego ahora. La protecci\u00F3n se activa sola.";
    }
    else {
        titulo = L"Protecci\u00F3n desactivada";
        sub = L"Activala antes de abrir Counter-Strike 1.6.";
    }
    Txt(hdc, titulo, RC(MARGIN + 16, 256, CONTENT_W - 32, 24), C_TEXT, hFontH1, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    Txt(hdc, sub, RC(MARGIN + 16, 282, CONTENT_W - 32, 20), C_TEXT2, hFontBody, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    if (EstadoBoton == 2) {
        DWORD el = (GetTickCount() - g_sessionStartTick) / 1000;
        wchar_t t[16];
        swprintf(t, 16, L"%02u:%02u:%02u", el / 3600, (el % 3600) / 60, el % 60);
        int tw = (CONTENT_W - 16) / 3;
        int y = g_rcStats.top;
        DrawStatTile(hdc, MARGIN, y, tw, L"Tiempo activo", t, C_TEXT);
        DrawStatTile(hdc, MARGIN + tw + 8, y, tw, L"Escaneos", std::to_wstring(g_scansTotal), C_TEXT);
        DrawStatTile(hdc, MARGIN + (tw + 8) * 2, y, tw, L"Amenazas",
            std::to_wstring(g_threatsBlocked), g_threatsBlocked > 0 ? C_ERR : C_TEXT);
        Txt(hdc, L"\u00DAltimo escaneo", RC(MARGIN, y + 86, 160, 18), C_TEXT3, hFontSmall);
        Txt(hdc, s2ws(GetLastScanTime()), RC(WND_W - MARGIN - 160, y + 86, 160, 18), C_TEXT2, hFontSmall,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }
    else if (EstadoBoton == 3) {
        Txt(hdc, L"No cierres el juego. Tarda unos segundos.",
            RC(MARGIN, 350, CONTENT_W, 18), C_TEXT3, hFontSmall, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    else if (EstadoBoton == 0) {
        Txt(hdc, L"Asegurate de que el juego est\u00E9 cerrado.",
            RC(MARGIN, 402, CONTENT_W, 18), C_TEXT3, hFontSmall, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

static void DrawFila(HDC hdc, int y, const std::wstring& label, const std::wstring& valor,
    bool mono, bool separador) {
    if (separador) HLine(hdc, MARGIN + 14, y, CONTENT_W - 28, C_LINE);
    Txt(hdc, label, RC(MARGIN + 14, y, 110, 30), C_TEXT2, hFontBody);
    Txt(hdc, valor, RC(MARGIN + 124, y, CONTENT_W - 138, 30), C_TEXT, mono ? hFontMono : hFontBody,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

static void DrawTabDetalles(HDC hdc) {
    Txt(hdc, L"SESI\u00D3N Y EQUIPO", RC(MARGIN + 2, 166, CONTENT_W, 18), C_TEXT3, hFontSmallB);
    RoundBox(hdc, RC(MARGIN, 188, CONTENT_W, 180), C_SURFACE, C_LINE, 12);

    std::wstring mac = s2ws(MyMAC);
    if (mac.size() == 12) {
        std::wstring f;
        for (size_t i = 0; i < 12; i += 2) { if (i) f += L":"; f += mac.substr(i, 2); }
        mac = f;
    }
    std::wstring token = L"Sin sesi\u00F3n";
    if (SessionToken.size() >= 4)
        token = L"\u2022\u2022\u2022\u2022 " + s2ws(SessionToken.substr(SessionToken.size() - 4));

    int y = 188;
    DrawFila(hdc, y + 0, L"Usuario", NickActual.empty() ? L"\u2014" : NickActual, false, false);
    DrawFila(hdc, y + 30, L"HWID", L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022", true, true);
    DrawFila(hdc, y + 60, L"MAC", L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022", true, true);
    DrawFila(hdc, y + 90, L"Versi\u00F3n", s2ws(LAUNCHER_VERSION), false, true);
    DrawFila(hdc, y + 120, L"Servidor", L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022", false, true);
    DrawFila(hdc, y + 150, L"Token", token, true, true);

    Txt(hdc, L"M\u00D3DULOS", RC(MARGIN + 2, 382, CONTENT_W, 18), C_TEXT3, hFontSmallB);
    RoundBox(hdc, RC(MARGIN, 404, CONTENT_W, 104), C_SURFACE, C_LINE, 12);
    struct Mod { const wchar_t* nombre; bool on; };
    Mod mods[6] = {
        { L"Anti-debug",        true },
        { L"Watchdog",          true },
        { L"Heartbeat",         UsuarioAutenticado },
        { L"Escaneo de DLL",    EstadoBoton >= 1 },
        { L"Escaneo de memoria",EstadoBoton == 2 },
        { L"Forj check",        EstadoBoton == 2 },
    };
    int colW = CONTENT_W / 2;
    for (int i = 0; i < 6; i++) {
        int cx = MARGIN + (i % 2) * colW;
        int cy = 412 + (i / 2) * 30;
        COLORREF dot = mods[i].on ? C_OK : C_LINE2;
        Circle(hdc, cx + 20, cy + 15, 4, dot, dot);
        Txt(hdc, mods[i].nombre, RC(cx + 32, cy, colW - 40, 30), mods[i].on ? C_TEXT : C_TEXT3, hFontBody);
    }
}

static void DrawMain(HDC hdc) {
    DrawUserRow(hdc);
    if (g_mainTab == MainTab::STATUS) DrawTabEstado(hdc);
    else                              DrawTabDetalles(hdc);
}

// ------------------------------------------------------------
//  v10.0: MODO PLATAFORMA
//  Izquierda: usuario + tarjeta del anti-cheat (boton Activar) + menu.
//  Derecha:   barra de herramientas + la web (WebView2, ventana hija).
// ------------------------------------------------------------
static void DrawPlataforma(HDC hdc) {
    const int top = TITLEBAR_H, bottom = g_ch - FOOTER_H;

    // --- barra lateral ---
    FillR(hdc, 0, top, SB_W, bottom - top, C_SURFACE);
    FillR(hdc, SB_W, top, 1, bottom - top, C_LINE);
    HLine(hdc, 0, top, g_cw, C_LINE);

    int ay = top + 16, acx = 16 + 20, acy = ay + 20;
    Circle(hdc, acx, acy, 20, C_ACCENT_BG, C_ACCENT_BG);
    std::wstring ini = NickActual.empty() ? L"?" : NickActual.substr(0, 1);
    CharUpperW(&ini[0]);
    Txt(hdc, ini, RC(acx - 20, acy - 20, 41, 41), C_ACCENT_H, hFontH1, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    Txt(hdc, NickActual.empty() ? L"Usuario" : NickActual, RC(68, ay + 1, SB_W - 84, 20), C_TEXT, hFontH2,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    Txt(hdc, L"Sesi\u00F3n iniciada", RC(68, ay + 21, SB_W - 84, 18), C_TEXT3, hFontSmall);

    // --- tarjeta del anti-cheat ---
    RECT card = RC(16, PlatCardY(), SB_W - 32, PLAT_CARD_H);
    RoundBox(hdc, card, C_SURFACE2, C_LINE, 12);
    {   // escudo chico (proteccion apagada)
        int sx = card.left + 30, sy = card.top + 34;
        Circle(hdc, sx, sy, 17, C_BG, C_LINE2, 1);
        POINT sh[6] = { { sx, sy - 9 }, { sx + 8, sy - 6 }, { sx + 8, sy + 1 },
                        { sx, sy + 9 }, { sx - 8, sy + 1 }, { sx - 8, sy - 6 } };
        HGDIOBJ ob = SelectObject(hdc, Br(C_BG));
        HGDIOBJ op = SelectObject(hdc, Pn(C_TEXT2, 2));
        Polygon(hdc, sh, 6);
        SelectObject(hdc, ob); SelectObject(hdc, op);
    }
    Txt(hdc, L"Anti-Cheat", RC(card.left + 58, card.top + 14, card.right - card.left - 70, 20), C_TEXT, hFontH2);
    Txt(hdc, L"Protecci\u00F3n desactivada", RC(card.left + 58, card.top + 34, card.right - card.left - 70, 18), C_TEXT3, hFontSmall);
    Txt(hdc, L"Al activarla se cierra la plataforma.", RC(card.left + 12, card.bottom - 26, card.right - card.left - 24, 18),
        C_TEXT3, hFontSmall, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    Txt(hdc, L"PLATAFORMA", RC(24, card.bottom + 18, SB_W - 48, 18), C_TEXT3, hFontSmallB);

    // --- barra de herramientas del panel web ---
    const int x0 = SB_W + 1;
    FillR(hdc, x0, top + 1, g_cw - x0, TB_H, C_BG);
    HLine(hdc, x0, top + TB_H, g_cw - x0, C_LINE);
    {
        int tx = x0 + 12 + 36 * 3 + 6;
        int tw = (g_cw - 16 - 176 - 12) - tx;
        std::wstring t = g_wvTitulo;
        size_t corte = t.find(L" \u2014 FORJAREX");   // "Rankings \u2014 FORJAREX" -> "Rankings"
        if (corte != std::wstring::npos && corte > 0) t = t.substr(0, corte);
        if (t.empty()) t = (g_navSel >= 0 && g_navSel < NAV_N) ? g_nav[g_navSel].texto : L"FORJAREX";
        if (tw > 40) Txt(hdc, t, RC(tx, top + 1, tw, TB_H), C_TEXT, hFontH2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // --- contenido (queda tapado por el WebView2 cuando ya cargo) ---
    RECT rc = RcContenidoWeb();
    FillR(hdc, x0, rc.top, g_cw - x0, rc.bottom - rc.top, C_BG);
    int cy = (rc.top + rc.bottom) / 2 - 40;
    const wchar_t* titulo = NULL; std::wstring sub;
    if (g_wvEstado == WV_SIN_RUNTIME) {
        titulo = L"Falta Microsoft Edge WebView2";
        sub = L"Es un componente gratuito de Microsoft que usa el launcher para mostrar la plataforma.\n"
            L"El anti-cheat funciona igual sin \u00E9l.";
    }
    else if (g_wvEstado == WV_ERROR) {
        titulo = L"No se pudo cargar la plataforma";
        wchar_t b[96]; swprintf(b, 96, L"Revis\u00E1 tu conexi\u00F3n y volv\u00E9 a intentar. (error %u)", (unsigned)g_wvError);
        sub = b;
    }
    else if (g_wvEstado != WV_LISTO) {
        titulo = L"Cargando la plataforma\u2026";
        sub = L"Tu perfil, estad\u00EDsticas, equipos y torneos en un solo lugar.";
    }
    if (titulo) {
        Txt(hdc, titulo, RC(rc.left + 20, cy - 30, rc.right - rc.left - 40, 28), C_TEXT, hFontH1, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        RECT rs = RC(rc.left + 40, cy + 2, rc.right - rc.left - 80, 60);
        Txt(hdc, sub, rs, C_TEXT2, hFontBody, DT_CENTER | DT_WORDBREAK);
    }
}

static void RenderScene(HDC hdc) {
    FillR(hdc, 0, 0, g_cw, g_ch, C_BG);
    DrawTitleBar(hdc);
    if (g_modo == Modo::PLATAFORMA && g_screen == Screen::MAIN) DrawPlataforma(hdc);
    else switch (g_screen) {
    case Screen::LOGIN:    DrawLogin(hdc);    break;
    case Screen::REGISTER: DrawRegister(hdc); break;
    case Screen::MAIN:     DrawMain(hdc);     break;
    }
    DrawFooter(hdc);
    if (!(hMainWnd && IsZoomed(hMainWnd))) {
        HGDIOBJ ob = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        HGDIOBJ op = SelectObject(hdc, Pn(C_LINE));
        Rectangle(hdc, 0, 0, g_cw, g_ch);
        SelectObject(hdc, ob); SelectObject(hdc, op);
    }
}

static void DrawButton(LPDRAWITEMSTRUCT p) {
    int id = p->CtlID;
    RECT rc = p->rcItem;
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    bool pressed = (p->itemState & ODS_SELECTED) != 0;
    bool disabled = (p->itemState & ODS_DISABLED) != 0;
    bool hover = (g_hoverBtn == p->hwndItem) && !disabled;

    HDC dc = CreateCompatibleDC(p->hDC);
    HBITMAP bmp = CreateCompatibleBitmap(p->hDC, w, h);
    HGDIOBJ oldBmp = SelectObject(dc, bmp);
    RECT r = { 0, 0, w, h };

    bool esTab = (id == 40 || id == 41);
    bool esNav = (id >= ID_NAV0 && id < ID_NAV0 + NAV_N);
    bool plat = (g_modo == Modo::PLATAFORMA);
    // color que queda "detras" de las esquinas redondeadas
    COLORREF detras = C_BG;
    if (esTab || (plat && (esNav || id == 30 || id == 66))) detras = C_SURFACE;
    else if (plat && id == 1) detras = C_SURFACE2;
    FillRect(dc, &r, Br(detras));

    std::wstring txt;
    COLORREF fill = C_BG, border = C_BG, fg = C_TEXT;
    HFONT font = hFontBtn;
    int radius = 10;
    bool caja = true;
    bool alIzquierda = false;

    if (esNav) {   // v10.0: item del menu de la plataforma
        int i = id - ID_NAV0;
        bool activo = (i == g_navSel);
        txt = g_nav[i].texto;
        fill = activo ? C_TAB_ON : hover ? C_SURFACE2 : C_SURFACE; border = fill;
        fg = (activo || hover) ? C_TEXT : C_TEXT2;
        font = activo ? hFontH2 : hFontBody; radius = 8; alIzquierda = true;
        RoundBox(dc, r, fill, border, radius);
        if (activo) FillR(dc, 0, 6, 3, h - 12, C_ACCENT);
        caja = false;
    }
    else if (id == 60 || id == 61 || id == 62) {   // atras / adelante / recargar
        txt = (id == 60) ? L"\u2190" : (id == 61) ? L"\u2192" : L"\u21BB";
        font = hFontSym; radius = 8;
        fill = (hover || pressed) ? C_SURFACE2 : C_BG; border = fill;
        fg = disabled ? C_LINE2 : hover ? C_TEXT : C_TEXT2;
    }
    else if (id == 63 || id == 65) {   // abrir en el navegador / reintentar
        txt = (id == 63) ? L"Abrir en el navegador \u2197" : L"Reintentar";
        font = (id == 63) ? hFontSmall : hFontBtn; radius = 8;
        fill = hover ? C_SURFACE2 : C_BG; border = hover ? C_ACCENT : C_LINE; fg = hover ? C_TEXT : C_TEXT2;
    }
    else if (id == 66) {   // modo optimizado / mostrar panel
        txt = plat ? L"Modo optimizado (solo anti-cheat)" : L"Mostrar panel de la plataforma";
        font = plat ? hFontSmall : hFontBtn; radius = 8;
        fill = hover ? C_SURFACE2 : (plat ? C_SURFACE : C_BG);
        border = hover ? C_ACCENT : C_LINE; fg = hover ? C_TEXT : C_TEXT2;
    }
    else if (id == 64) {   // instalar WebView2
        txt = L"Instalar WebView2";
        fill = pressed ? C_ACCENT_P : hover ? C_ACCENT_H : C_ACCENT; border = fill; fg = C_ON_ACCENT;
    }
    else if (id == 11 || id == 10 || (id == 1 && EstadoBoton == 0)) {
        txt = (id == 11) ? L"Iniciar sesi\u00F3n" : (id == 10) ? L"Crear cuenta" : L"Activar protecci\u00F3n";
        if (disabled) { fill = C_SURFACE2; border = C_SURFACE2; fg = C_TEXT3; }
        else { fill = pressed ? C_ACCENT_P : hover ? C_ACCENT_H : C_ACCENT; border = fill; fg = C_ON_ACCENT; }
    }
    else if (id == 1) {
        if (EstadoBoton == 1) {
            txt = L"Cancelar";
            fill = pressed ? C_SURFACE2 : hover ? C_SURFACE2 : C_SURFACE; border = C_LINE2; fg = C_TEXT;
        }
        else {
            txt = L"Protecci\u00F3n activa";
            fill = C_OK_BG; border = C_OK_BG; fg = C_OK;
        }
    }
    else if (id == 20 || id == 21) {
        txt = (id == 20) ? L"\u00BFNo ten\u00E9s cuenta? Registrate" : L"\u00BFYa ten\u00E9s cuenta? Inici\u00E1 sesi\u00F3n";
        fg = hover ? C_ACCENT_H : C_TEXT2;
        font = hFontBody; caja = false;
    }
    else if (id == 30) {
        txt = L"Cerrar sesi\u00F3n";
        fill = hover ? C_ERR_BG : (plat ? C_SURFACE : C_BG); border = hover ? C_ERR : C_LINE; fg = hover ? C_ERR : C_TEXT2;
        font = hFontSmall; radius = 8;
    }
    else if (esTab) {
        bool activo = (id == 40 && g_mainTab == MainTab::STATUS) || (id == 41 && g_mainTab == MainTab::DETAILS);
        txt = (id == 40) ? L"Estado" : L"Detalles";
        if (activo) { fill = C_TAB_ON; border = C_TAB_ON; fg = C_TEXT; }
        else { fill = C_SURFACE; border = C_SURFACE; fg = hover ? C_TEXT2 : C_TEXT3; }
        radius = 8;
    }

    if (caja) RoundBox(dc, r, fill, border, radius);
    RECT rt = r;
    if (pressed && caja) OffsetRect(&rt, 0, 1);
    if (alIzquierda) { rt.left += 16; Txt(dc, txt, rt, fg, font, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS); }
    else Txt(dc, txt, rt, fg, font, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    BitBlt(p->hDC, rc.left, rc.top, w, h, dc, 0, 0, SRCCOPY);
    SelectObject(dc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(dc);
}

LRESULT CALLBACK BtnSubclassProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_SETCURSOR:
        SetCursor(LoadCursor(NULL, IDC_HAND));
        return TRUE;
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEMOVE:
        if (g_hoverBtn != hWnd) {
            HWND prev = g_hoverBtn;
            g_hoverBtn = hWnd;
            if (prev && IsWindow(prev)) InvalidateRect(prev, NULL, FALSE);
            InvalidateRect(hWnd, NULL, FALSE);
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hWnd, 0 };
            TrackMouseEvent(&tme);
        }
        break;
    case WM_MOUSELEAVE:
        if (g_hoverBtn == hWnd) { g_hoverBtn = NULL; InvalidateRect(hWnd, NULL, FALSE); }
        break;
    }
    return CallWindowProcW(g_origBtnProc, hWnd, msg, wParam, lParam);
}

LRESULT CALLBACK EditSubclassProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_CHAR && (wParam == VK_RETURN || wParam == VK_TAB)) return 0;
    if (msg == WM_KEYDOWN && wParam == VK_RETURN) {
        HWND hBtn = (g_screen == Screen::LOGIN) ? hBtnLogin : hBtnRegister;
        if (hBtn) SendMessageW(GetParent(hWnd), WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(hBtn), BN_CLICKED), (LPARAM)hBtn);
        return 0;
    }
    if (msg == WM_KEYDOWN && wParam == VK_TAB) {
        HWND orden[4] = { 0 }; int n = 0;
        if (g_screen == Screen::LOGIN) { orden[0] = hLoginNickEdit; orden[1] = hLoginPassEdit; n = 2; }
        else { orden[0] = hRegNickEdit; orden[1] = hRegEmailEdit; orden[2] = hRegPassEdit; orden[3] = hRegPass2Edit; n = 4; }
        int idx = 0;
        for (int i = 0; i < n; i++) if (orden[i] == hWnd) idx = i;
        bool atras = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
        idx = atras ? (idx + n - 1) % n : (idx + 1) % n;
        SetFocus(orden[idx]);
        SendMessageW(orden[idx], EM_SETSEL, 0, -1);
        return 0;
    }
    return CallWindowProcW(g_origEditProc, hWnd, msg, wParam, lParam);
}

static void Place(HWND h, int x, int y, int w, int hh) {
    SetWindowPos(h, NULL, x, y, w, hh, SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
}
static void PlaceEdit(HWND h, const RECT& fr) {
    const int eh = 20;
    Place(h, fr.left + 12, fr.top + (fr.bottom - fr.top - eh) / 2, (fr.right - fr.left) - 24, eh);
}

static void LayoutControles() {
    std::vector<HWND> todos = {
        hLoginNickEdit, hLoginPassEdit, hBtnLogin, hBtnGoRegister,
        hRegNickEdit, hRegEmailEdit, hRegPassEdit, hRegPass2Edit, hBtnRegister, hBtnGoLogin,
        hBtnActivar, hBtnLogout, hBtnTabStatus, hBtnTabDetails,
        hBtnAtras, hBtnAdelante, hBtnRecargar, hBtnNavegador, hBtnInstalarWV, hBtnReintentarWV, hBtnModo
    };
    for (int i = 0; i < NAV_N; i++) todos.push_back(g_hNav[i]);
    std::unordered_set<HWND> visibles;

    if (g_modo == Modo::PLATAFORMA && g_screen == Screen::MAIN) {
        const int top = TITLEBAR_H, bottom = g_ch - FOOTER_H;
        const int cardY = PlatCardY();
        Place(hBtnActivar, 28, cardY + 66, SB_W - 56, 42);
        Place(hBtnLogout, 16, bottom - 16 - 32, SB_W - 32, 32);
        Place(hBtnModo, 16, bottom - 16 - 32 - 8 - 32, SB_W - 32, 32);
        visibles = { hBtnActivar, hBtnLogout, hBtnModo };

        // menu: el alto de cada item se adapta al alto de la ventana
        int navTop = cardY + PLAT_CARD_H + 18 + 24;
        int navBottom = bottom - 16 - 32 - 8 - 32 - 12;
        int ih = NAV_N ? (navBottom - navTop) / NAV_N : 30;
        if (ih > 34) ih = 34;
        if (ih < 24) ih = 24;
        for (int i = 0; i < NAV_N; i++) {
            int y = navTop + i * ih;
            if (y + ih - 2 > navBottom) break;   // ventana muy baja: los ultimos no entran
            Place(g_hNav[i], 12, y, SB_W - 24, ih - 2);
            visibles.insert(g_hNav[i]);
        }

        const int x0 = SB_W + 1;
        Place(hBtnAtras, x0 + 12, top + 8, 32, 28);
        Place(hBtnAdelante, x0 + 48, top + 8, 32, 28);
        Place(hBtnRecargar, x0 + 84, top + 8, 32, 28);
        Place(hBtnNavegador, g_cw - 16 - 176, top + 8, 176, 28);
        visibles.insert(hBtnAtras); visibles.insert(hBtnAdelante);
        visibles.insert(hBtnRecargar); visibles.insert(hBtnNavegador);

        RECT rc = RcContenidoWeb();
        int cx = (rc.left + rc.right) / 2, cy = (rc.top + rc.bottom) / 2 - 40;
        if (g_wvEstado == WV_SIN_RUNTIME) {
            Place(hBtnInstalarWV, cx - 176, cy + 70, 200, 42);
            Place(hBtnReintentarWV, cx + 36, cy + 70, 140, 42);
            visibles.insert(hBtnInstalarWV); visibles.insert(hBtnReintentarWV);
        }
        else if (g_wvEstado == WV_ERROR) {
            Place(hBtnReintentarWV, cx - 70, cy + 70, 140, 42);
            visibles.insert(hBtnReintentarWV);
        }
        if (hBtnAtras) EnableWindow(hBtnAtras, g_wv && g_wvAtras);
        if (hBtnAdelante) EnableWindow(hBtnAdelante, g_wv && g_wvAdelante);
        if (hBtnRecargar) EnableWindow(hBtnRecargar, g_wv != NULL);
    }
    else if (g_screen == Screen::LOGIN) {
        PlaceEdit(hLoginNickEdit, g_frLoginNick);
        PlaceEdit(hLoginPassEdit, g_frLoginPass);
        Place(hBtnLogin, MARGIN, 340, CONTENT_W, 44);
        Place(hBtnGoRegister, MARGIN, 398, CONTENT_W, 28);
        visibles = { hLoginNickEdit, hLoginPassEdit, hBtnLogin, hBtnGoRegister };
    }
    else if (g_screen == Screen::REGISTER) {
        PlaceEdit(hRegNickEdit, g_frReg[0]);
        PlaceEdit(hRegEmailEdit, g_frReg[1]);
        PlaceEdit(hRegPassEdit, g_frReg[2]);
        PlaceEdit(hRegPass2Edit, g_frReg[3]);
        Place(hBtnRegister, MARGIN, 428, CONTENT_W, 44);
        Place(hBtnGoLogin, MARGIN, 482, CONTENT_W, 28);
        visibles = { hRegNickEdit, hRegEmailEdit, hRegPassEdit, hRegPass2Edit, hBtnRegister, hBtnGoLogin };
    }
    else {
        int tabW = (CONTENT_W - 6) / 2;
        Place(hBtnTabStatus, MARGIN + 3, 119, tabW, 30);
        Place(hBtnTabDetails, MARGIN + 3 + tabW, 119, tabW, 30);
        Place(hBtnLogout, WND_W - MARGIN - 104, 66, 104, 28);
        visibles = { hBtnTabStatus, hBtnTabDetails, hBtnLogout };
        if (g_mainTab == MainTab::STATUS && (EstadoBoton == 0 || EstadoBoton == 1)) {
            Place(hBtnActivar, MARGIN, 344, CONTENT_W, 46);
            visibles.insert(hBtnActivar);
        }
        // v10.0: en modo optimizado, boton para volver al panel de la plataforma
        if (g_mainTab == MainTab::STATUS && EstadoBoton == 0 && g_modoOptimizado && UsuarioAutenticado) {
            Place(hBtnModo, MARGIN, 436, CONTENT_W, 40);
            visibles.insert(hBtnModo);
        }
    }
    for (HWND h : todos)
        if (h && !visibles.count(h) && IsWindowVisible(h)) ShowWindow(h, SW_HIDE);

    if (hBtnActivar) EnableWindow(hBtnActivar, UsuarioAutenticado && (EstadoBoton == 0 || EstadoBoton == 1));
    if (hBtnLogout) EnableWindow(hBtnLogout, !(EstadoBoton == 2 || EstadoBoton == 3 || AntiCheatActivo || EsperandoHL));
}

// Primero decide el modo (puede cambiar el tamanio de la ventana) y despues
// acomoda los controles. Se llama en cada refresco de la UI.
static void ApplyLayout() {
    ActualizarModo();
    LayoutControles();
}

static void RedibujarTodo() {
    RedrawWindow(hMainWnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

// ------------------------------------------------------------
//  v10.0: WEBVIEW2 (panel de la plataforma)
// ------------------------------------------------------------
// Manejador COM generico para los eventos de WebView2 (sin depender de WRL).
// La firma de Invoke tiene que coincidir con la del header: si no, no compila.
template <class I, class... A>
class FxHandler final : public I {
    volatile LONG m_ref = 1;
    std::function<HRESULT(A...)> m_fn;
public:
    explicit FxHandler(std::function<HRESULT(A...)> f) : m_fn(std::move(f)) {}
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&m_ref); }
    ULONG STDMETHODCALLTYPE Release() override {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(I))) {
            *ppv = static_cast<I*>(this); AddRef(); return S_OK;
        }
        *ppv = NULL; return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE Invoke(A... a) override { return m_fn ? m_fn(a...) : S_OK; }
};
template <class I, class... A, class F>
static I* FxCb(F f) { return new FxHandler<I, A...>(std::function<HRESULT(A...)>(f)); }

static std::wstring TomarCoStr(LPWSTR s) {   // copia y libera un texto que devuelve WebView2
    std::wstring r = s ? s : L"";
    if (s) CoTaskMemFree(s);
    return r;
}

// Separa "https://host:puerto/ruta?x" -> esquema, host (minusculas, sin puerto), resto
static void PartesUrl(const std::wstring& url, std::wstring& esquema, std::wstring& host, std::wstring& resto) {
    esquema.clear(); host.clear(); resto.clear();
    size_t p = url.find(L"://");
    if (p == std::wstring::npos) { esquema = url.substr(0, url.find(L':')); }
    else {
        esquema = url.substr(0, p);
        size_t h0 = p + 3, h1 = url.find_first_of(L"/?#", h0);
        host = url.substr(h0, h1 == std::wstring::npos ? std::wstring::npos : h1 - h0);
        resto = (h1 == std::wstring::npos) ? L"/" : url.substr(h1);
        size_t at = host.rfind(L'@'); if (at != std::wstring::npos) host = host.substr(at + 1);
        size_t dp = host.find(L':');  if (dp != std::wstring::npos) host = host.substr(0, dp);
    }
    std::transform(esquema.begin(), esquema.end(), esquema.begin(), ::towlower);
    std::transform(host.begin(), host.end(), host.begin(), ::towlower);
}
static bool HostPropio(const std::wstring& host) {
    const std::wstring& d = g_webDomain;
    if (host == d) return true;
    return host.size() > d.size() + 1 && host.compare(host.size() - d.size() - 1, d.size() + 1, L"." + d) == 0;
}
// Solo se navega DENTRO del panel por https://forjarex.com (y subdominios).
static bool UrlInterna(const std::wstring& url) {
    if (url == L"about:blank") return true;
    std::wstring e, h, r; PartesUrl(url, e, h, r);
    return e == L"https" && HostPropio(h);
}
// Links de afuera (Mercado Pago, Discord, YouTube...) van al navegador del
// jugador. Solo http/https/mailto y como maximo uno cada 1,5 s (una pagina no
// puede abrir pestanias sin parar).
static void AbrirEnNavegador(const std::wstring& url) {
    std::wstring e, h, r; PartesUrl(url, e, h, r);
    if (e != L"https" && e != L"http" && e != L"mailto") return;
    static ULONGLONG ultimo = 0;
    ULONGLONG ahora = GetTickCount64();
    if (ultimo && ahora - ultimo < 1500) return;
    ultimo = ahora;
    ShellExecuteW(NULL, L"open", url.c_str(), NULL, NULL, SW_SHOWNORMAL);
}

// Que item del menu corresponde a la pagina abierta (-1 = ninguno)
static int NavDeRuta(const std::wstring& resto) {
    std::wstring p = resto.substr(0, resto.find_first_of(L"?#"));
    std::transform(p.begin(), p.end(), p.begin(), ::towlower);
    auto pre = [&](const wchar_t* s) { return p.compare(0, wcslen(s), s) == 0; };
    if (p.empty() || p == L"/") return 0;
    if (pre(L"/dashboard")) return 1;
    if (pre(L"/perfil/")) {
        std::wstring quien = p.substr(8), yo = NickActual;
        std::transform(yo.begin(), yo.end(), yo.begin(), ::towlower);
        return (quien == L"me" || quien == yo) ? 2 : 3;
    }
    if (pre(L"/jugadores")) return 3;
    if (pre(L"/equipo")) return 4;      // /equipos y /equipo/<id>
    if (pre(L"/rankings")) return 5;
    if (pre(L"/torneo")) return 6;      // /torneos y /torneo/<id>
    if (pre(L"/scrims")) return 7;
    if (pre(L"/en-vivo")) return 8;
    if (pre(L"/servidor")) return 9;    // /servidores y /servidor/<id>
    if (pre(L"/foro")) return 10;
    if (pre(L"/mensajes")) return 11;
    if (pre(L"/mercado")) return 12;
    if (pre(L"/soporte") || pre(L"/ticket")) return 13;
    return -1;
}

static std::wstring RutaDatosWeb() {   // perfil del WebView2 (cookies, cache, localStorage)
    wchar_t base[MAX_PATH] = { 0 };
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, base))) return L"";
    std::wstring r = std::wstring(base) + L"\\Forjarex\\WebView2";
    SHCreateDirectoryExW(NULL, r.c_str(), NULL);
    return r;
}

// Script que corre al crearse CADA documento, antes que los scripts de la web:
// deja la sesion web iniciada (forjarex_token, igual que el login de la web) y
// marca la pagina como "dentro del launcher" (clase fx-launcher en <html> y
// window.FORJAREX_LAUNCHER) por si la web quiere ocultar cosas, como el boton
// de descargar el launcher. El token se pone UNA vez por panel: si el jugador
// cierra sesion en la web, no se vuelve a poner hasta reabrir el panel.
static std::wstring ScriptSesionWeb() {
    std::wstring tok;
    for (char c : g_webToken) if (isxdigit((unsigned char)c)) tok += (wchar_t)c;
    return
        L"(function(){try{"
        L"var h=location.hostname.toLowerCase(),d='" + g_webDomain + L"';"
        L"if(h!==d&&h.slice(-(d.length+1))!=='.'+d)return;"
        L"window.FORJAREX_LAUNCHER={version:'" + s2ws(LAUNCHER_VERSION) + L"'};"
        L"var m=function(){if(document.documentElement)document.documentElement.classList.add('fx-launcher');};"
        L"m();document.addEventListener('DOMContentLoaded',m);"
        L"var T='" + tok + L"';"
        L"if(T&&sessionStorage.getItem('fx_launcher_tok')!=='1'){"
        L"localStorage.setItem('forjarex_token',T);sessionStorage.setItem('fx_launcher_tok','1');}"
        L"}catch(e){}})();";
}

static void ColocarWebView() {
    if (g_wvCtrl) g_wvCtrl->put_Bounds(RcContenidoWeb());
}

// Lee la pagina actual, el titulo y si se puede ir atras/adelante.
static void SincronizarWebView() {
    if (!g_wv) return;
    LPWSTR s = NULL;
    if (SUCCEEDED(g_wv->get_Source(&s))) {
        g_wvUrl = TomarCoStr(s);
        std::wstring e, h, r; PartesUrl(g_wvUrl, e, h, r);
        if (HostPropio(h)) { int n = NavDeRuta(r); if (n >= 0) g_navSel = n; }
    }
    LPWSTR t = NULL;
    if (SUCCEEDED(g_wv->get_DocumentTitle(&t))) g_wvTitulo = TomarCoStr(t);
    BOOL a = FALSE, d = FALSE;
    g_wv->get_CanGoBack(&a); g_wv->get_CanGoForward(&d);
    g_wvAtras = a != FALSE; g_wvAdelante = d != FALSE;
    LayoutControles();
    RedibujarTodo();
}

// Libera todo. Close() cierra los procesos msedgewebview2.exe del panel.
static void DestruirWebView() {
    ++g_wvGen;   // cualquier callback que llegue tarde se ignora
    if (g_wvCtrl) g_wvCtrl->Close();
    if (g_wv) { g_wv->Release(); g_wv = NULL; }
    if (g_wvCtrl) { g_wvCtrl->Release(); g_wvCtrl = NULL; }
    if (g_wvEnv) { g_wvEnv->Release(); g_wvEnv = NULL; }
    if (!g_wvUrl.empty() && UrlInterna(g_wvUrl) && g_wvUrl != L"about:blank") g_wvPendiente = g_wvUrl;   // al volver, sigue donde estaba
    g_wvEstado = WV_NADA; g_wvAtras = g_wvAdelante = false;
    g_wvArrancado = false;
}

static void WebViewFallo(HRESULT hr) {
    DestruirWebView();
    g_wvError = hr;
    g_wvEstado = (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) ? WV_SIN_RUNTIME : WV_ERROR;
    LayoutControles();
    RedibujarTodo();
}

// Primero el script de sesion y DESPUES la primera navegacion (una sola vez
// por panel creado).
static void ArrancarNavegacion() {
    if (!g_wv || g_wvArrancado) return;
    g_wvArrancado = true;
    const UINT gen = g_wvGen;
    if (g_wvPendiente.empty()) g_wvPendiente = WebBase() + g_nav[g_navSel >= 0 && g_navSel < NAV_N ? g_navSel : 1].ruta;
    auto* hScript = FxCb<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler, HRESULT, LPCWSTR>(
        [gen](HRESULT, LPCWSTR) -> HRESULT {
            if (gen == g_wvGen && g_wv) g_wv->Navigate(g_wvPendiente.c_str());
            return S_OK;
        });
    std::wstring js = ScriptSesionWeb();
    if (FAILED(g_wv->AddScriptToExecuteOnDocumentCreated(js.c_str(), hScript))) g_wv->Navigate(g_wvPendiente.c_str());
    hScript->Release();
}

static void ConfigurarWebView(ICoreWebView2Controller* ctl, UINT gen) {
    ctl->AddRef(); g_wvCtrl = ctl;
    ICoreWebView2* wv = NULL;
    if (FAILED(ctl->get_CoreWebView2(&wv)) || !wv) { WebViewFallo(E_FAIL); return; }
    g_wv = wv;

    ICoreWebView2Controller2* c2 = NULL;   // fondo oscuro mientras carga (sin "flash" blanco)
    if (SUCCEEDED(ctl->QueryInterface(__uuidof(ICoreWebView2Controller2), (void**)&c2)) && c2) {
        COREWEBVIEW2_COLOR fondo = { 255, 15, 16, 20 };   // A, R, G, B = C_BG
        c2->put_DefaultBackgroundColor(fondo);
        c2->Release();
    }
    ICoreWebView2Settings* st = NULL;
    if (SUCCEEDED(wv->get_Settings(&st)) && st) {
        st->put_AreDevToolsEnabled(DEBUG_MODE ? TRUE : FALSE);
        st->put_IsStatusBarEnabled(FALSE);
        st->put_IsZoomControlEnabled(TRUE);
        st->Release();
    }
    ColocarWebView();
    ctl->put_IsVisible(FALSE);   // se muestra cuando termina de cargar la primera pagina

    EventRegistrationToken tk;
    auto* hNav = FxCb<ICoreWebView2NavigationStartingEventHandler, ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs*>(
        [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* a) -> HRESULT {
            LPWSTR u = NULL; a->get_Uri(&u);
            std::wstring url = TomarCoStr(u);
            if (!UrlInterna(url)) {
                a->put_Cancel(TRUE);
                std::wstring e, h, r; PartesUrl(url, e, h, r);
                if (e == L"http" && HostPropio(h)) { if (g_wv) g_wv->Navigate((L"https" + url.substr(4)).c_str()); }   // forzar https
                else AbrirEnNavegador(url);
            }
            return S_OK;
        });
    wv->add_NavigationStarting(hNav, &tk); hNav->Release();

    auto* hNueva = FxCb<ICoreWebView2NewWindowRequestedEventHandler, ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs*>(
        [](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* a) -> HRESULT {
            LPWSTR u = NULL; a->get_Uri(&u);
            std::wstring url = TomarCoStr(u);
            a->put_Handled(TRUE);   // nunca se abren ventanas sueltas
            if (UrlInterna(url)) { if (g_wv) g_wv->Navigate(url.c_str()); }
            else AbrirEnNavegador(url);
            return S_OK;
        });
    wv->add_NewWindowRequested(hNueva, &tk); hNueva->Release();

    auto* hFuente = FxCb<ICoreWebView2SourceChangedEventHandler, ICoreWebView2*, ICoreWebView2SourceChangedEventArgs*>(
        [](ICoreWebView2*, ICoreWebView2SourceChangedEventArgs*) -> HRESULT { SincronizarWebView(); return S_OK; });
    wv->add_SourceChanged(hFuente, &tk); hFuente->Release();

    auto* hHist = FxCb<ICoreWebView2HistoryChangedEventHandler, ICoreWebView2*, IUnknown*>(
        [](ICoreWebView2*, IUnknown*) -> HRESULT { SincronizarWebView(); return S_OK; });
    wv->add_HistoryChanged(hHist, &tk); hHist->Release();

    auto* hTit = FxCb<ICoreWebView2DocumentTitleChangedEventHandler, ICoreWebView2*, IUnknown*>(
        [](ICoreWebView2*, IUnknown*) -> HRESULT { SincronizarWebView(); return S_OK; });
    wv->add_DocumentTitleChanged(hTit, &tk); hTit->Release();

    auto* hFin = FxCb<ICoreWebView2NavigationCompletedEventHandler, ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs*>(
        [gen](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs* a) -> HRESULT {
            if (gen != g_wvGen || !g_wvCtrl) return S_OK;
            BOOL ok = FALSE; a->get_IsSuccess(&ok);
            COREWEBVIEW2_WEB_ERROR_STATUS es = COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN;
            a->get_WebErrorStatus(&es);
            if (ok) {
                // Cualquier pagina que carga bien muestra el panel (aunque una
                // carga anterior haya fallado o se haya cortado).
                if (g_wvEstado != WV_LISTO) { g_wvEstado = WV_LISTO; g_wvCtrl->put_IsVisible(TRUE); }
            }
            else if (g_wvEstado == WV_CREANDO &&
                es != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED &&
                es != COREWEBVIEW2_WEB_ERROR_STATUS_CONNECTION_ABORTED) {
                // OPERATION_CANCELED / CONNECTION_ABORTED = la pagina redirigio
                // mientras cargaba (ej. /dashboard sin sesion -> /): NO es error.
                // Lo demas (sin internet, DNS, timeout...) si: se muestra el aviso,
                // pero el panel sigue vivo y si despues carga algo, se muestra.
                g_wvEstado = WV_ERROR; g_wvError = (HRESULT)es;
            }
            SincronizarWebView();
            return S_OK;
        });
    wv->add_NavigationCompleted(hFin, &tk); hFin->Release();

    auto* hCaida = FxCb<ICoreWebView2ProcessFailedEventHandler, ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*>(
        [gen](ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs* a) -> HRESULT {
            if (gen != g_wvGen) return S_OK;
            COREWEBVIEW2_PROCESS_FAILED_KIND k = COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED;
            a->get_ProcessFailedKind(&k);
            if (k == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED) WebViewFallo(E_FAIL);
            else if (g_wv) g_wv->Reload();   // se cayo solo la pestania: recargar
            return S_OK;
        });
    wv->add_ProcessFailed(hCaida, &tk); hCaida->Release();

    // Se muestra la pagina apenas empieza a dibujarse (no espera a que termine
    // de bajar todas las imagenes y llamadas a la API).
    auto* hCarga = FxCb<ICoreWebView2ContentLoadingEventHandler, ICoreWebView2*, ICoreWebView2ContentLoadingEventArgs*>(
        [gen](ICoreWebView2*, ICoreWebView2ContentLoadingEventArgs* a) -> HRESULT {
            if (gen != g_wvGen || !g_wvCtrl) return S_OK;
            BOOL errorPage = FALSE; a->get_IsErrorPage(&errorPage);
            if (!errorPage && g_wvEstado != WV_LISTO) {
                g_wvEstado = WV_LISTO; g_wvCtrl->put_IsVisible(TRUE);
                LayoutControles(); RedibujarTodo();
            }
            return S_OK;
        });
    wv->add_ContentLoading(hCarga, &tk); hCarga->Release();

    // El motor ya esta listo. Si la sesion web ya llego, se navega ahora; si no,
    // se navega apenas llegue (WM_APP_WEBTOKEN). Asi las dos cosas van en paralelo.
    if (g_webTokenListo) ArrancarNavegacion();
}

static void CrearWebView() {
    if (g_modo != Modo::PLATAFORMA || !hMainWnd) return;
    if (g_wvEstado == WV_CREANDO || g_wvEstado == WV_LISTO) return;
    LPWSTR ver = NULL;
    HRESULT hv = GetAvailableCoreWebView2BrowserVersionString(NULL, &ver);
    bool hayRuntime = SUCCEEDED(hv) && ver != NULL;
    if (ver) CoTaskMemFree(ver);
    if (!hayRuntime) { g_wvEstado = WV_SIN_RUNTIME; LayoutControles(); RedibujarTodo(); return; }

    const UINT gen = ++g_wvGen;
    g_wvEstado = WV_CREANDO; g_wvError = S_OK; g_wvTitulo.clear();
    std::wstring datos = RutaDatosWeb();
    auto* hEnv = FxCb<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler, HRESULT, ICoreWebView2Environment*>(
        [gen](HRESULT hr, ICoreWebView2Environment* env) -> HRESULT {
            if (gen != g_wvGen) return S_OK;   // se cerro (ej. activo la proteccion) mientras se creaba
            if (FAILED(hr) || !env) { WebViewFallo(FAILED(hr) ? hr : E_FAIL); return S_OK; }
            env->AddRef(); g_wvEnv = env;
            auto* hCtl = FxCb<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT, ICoreWebView2Controller*>(
                [gen](HRESULT hr2, ICoreWebView2Controller* ctl) -> HRESULT {
                    if (gen != g_wvGen) { if (ctl) ctl->Close(); return S_OK; }
                    if (FAILED(hr2) || !ctl) { WebViewFallo(FAILED(hr2) ? hr2 : E_FAIL); return S_OK; }
                    ConfigurarWebView(ctl, gen);
                    return S_OK;
                });
            HRESULT hc = env->CreateCoreWebView2Controller(hMainWnd, hCtl);
            hCtl->Release();
            if (FAILED(hc)) WebViewFallo(hc);
            return S_OK;
        });
    HRESULT h = CreateCoreWebView2EnvironmentWithOptions(NULL, datos.empty() ? NULL : datos.c_str(), NULL, hEnv);
    hEnv->Release();
    if (FAILED(h) && gen == g_wvGen) WebViewFallo(h);
    LayoutControles();
    RedibujarTodo();
}

// ------------------------------------------------------------
//  v10.0: SESION WEB PARA EL PANEL
//  Se pide en segundo plano al iniciar sesion. Si falla, el panel abre igual
//  (el jugador puede entrar a la web a mano).
// ------------------------------------------------------------
struct PedidoTokenWeb { std::string nick, hwid, token; LONG gen; };
static unsigned __stdcall HiloTokenWeb(void* p) {
    std::unique_ptr<PedidoTokenWeb> q((PedidoTokenWeb*)p);
    std::string json = "{\"nickname\":\"" + JsonEscape(q->nick) + "\",\"hwid\":\"" + JsonEscape(q->hwid)
        + "\",\"sessionToken\":\"" + JsonEscape(q->token) + "\"}";
    std::string res, tok;
    if (PostJsonRespuesta(OBFW(L"/api/launcher/web-session").c_str(), json, res) &&
        res.find("\"success\":true") != std::string::npos)
        tok = JsonGetString(res, "token");
    for (char c : tok) if (!isxdigit((unsigned char)c)) { tok.clear(); break; }
    std::string* out = new std::string(tok);
    if (!hMainWnd || !PostMessageW(hMainWnd, WM_APP_WEBTOKEN, (WPARAM)q->gen, (LPARAM)out)) delete out;
    return 0;
}
static void PedirTokenWeb() {
    g_webToken.clear(); g_webTokenListo = false;
    PedidoTokenWeb* q = new PedidoTokenWeb{ ws2s(NickActual), MyHWID, SessionToken, ++g_webTokenGen };
    if (DEBUG_MODE) { delete q; g_webTokenListo = true; return; }
    HANDLE t = (HANDLE)_beginthreadex(NULL, 0, HiloTokenWeb, q, 0, NULL);
    if (t) CloseHandle(t);
    else { delete q; g_webTokenListo = true; }
}
// Cerrar sesion en el launcher: tambien muere la sesion web del panel.
static void CerrarSesionWeb() {
    if (!DEBUG_MODE && UsuarioAutenticado && !SessionToken.empty()) {
        std::string json = "{\"nickname\":\"" + JsonEscape(ws2s(NickActual)) + "\",\"hwid\":\"" + JsonEscape(MyHWID)
            + "\",\"sessionToken\":\"" + JsonEscape(SessionToken) + "\"}";
        PostJsonOK(OBFW(L"/api/launcher/web-logout").c_str(), json);
    }
    ++g_webTokenGen;
    g_webToken.clear(); g_webTokenListo = false;
    g_wvPendiente.clear(); g_wvUrl.clear(); g_wvTitulo.clear(); g_navSel = 1;
}

// ------------------------------------------------------------
//  v10.0: CAMBIO DE MODO
// ------------------------------------------------------------
static bool QuierePlataforma() {
    if (g_screen != Screen::MAIN || !UsuarioAutenticado) return false;
    if (EstadoBoton != 0 || AntiCheatActivo || EsperandoHL) return false;
    if (g_modoOptimizado) return false;   // el jugador eligio solo el anti-cheat
    // Con el CS abierto (aunque sea sin proteccion, o mientras se muestra un
    // aviso de deteccion) la plataforma NO se abre: se juega con lo minimo.
    return GetProcessIdByName(L"hl.exe") == 0;
}

static RECT AreaDeTrabajo() {
    RECT wa = { 0, 0, 1280, 720 };
    MONITORINFO mi = { sizeof(mi) };
    if (hMainWnd && GetMonitorInfoW(MonitorFromWindow(hMainWnd, MONITOR_DEFAULTTONEAREST), &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    return wa;
}

static void AsegurarBuffer(int w, int h) {
    if (!g_memDC || (w <= g_bufW && h <= g_bufH)) return;
    int nw = max(w, g_bufW), nh = max(h, g_bufH);
    HDC screen = GetDC(hMainWnd);
    HBITMAP nb = CreateCompatibleBitmap(screen, nw, nh);
    ReleaseDC(hMainWnd, screen);
    if (!nb) return;
    SelectObject(g_memDC, nb);
    if (g_memBmp) DeleteObject(g_memBmp);
    g_memBmp = nb; g_bufW = nw; g_bufH = nh;
}

// rcNormalPosition de WINDOWPLACEMENT va en coordenadas de "workspace" (origen
// en el area de trabajo del monitor principal), no de pantalla.
static POINT OrigenWorkspace() {
    POINT o = { 0, 0 }, z = { 0, 0 };
    MONITORINFO mi = { sizeof(mi) };
    if (GetMonitorInfoW(MonitorFromPoint(z, MONITOR_DEFAULTTOPRIMARY), &mi)) { o.x = mi.rcWork.left; o.y = mi.rcWork.top; }
    return o;
}
// Mueve/redimensiona SIN activar la ventana y SIN sacarla de minimizada: si el
// jugador la tenia minimizada (por ejemplo con el CS abierto), sigue asi.
static void PonerVentana(const RECT& rPantalla, bool maximizar) {
    POINT o = OrigenWorkspace();
    WINDOWPLACEMENT wp = { sizeof(wp) };
    GetWindowPlacement(hMainWnd, &wp);
    wp.rcNormalPosition = rPantalla;
    OffsetRect(&wp.rcNormalPosition, -o.x, -o.y);
    if (IsIconic(hMainWnd)) {
        wp.showCmd = SW_SHOWMINNOACTIVE;
        if (maximizar) wp.flags |= WPF_RESTORETOMAXIMIZED; else wp.flags &= ~WPF_RESTORETOMAXIMIZED;
    }
    else wp.showCmd = maximizar ? SW_SHOWMAXIMIZED : SW_SHOWNOACTIVATE;
    SetWindowPlacement(hMainWnd, &wp);
    SetWindowPos(hMainWnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}

static void CambiarModo(Modo m) {
    if (!hMainWnd) return;
    LONG_PTR estado = GetWindowLongPtrW(hMainWnd, GWL_STYLE) & (WS_VISIBLE | WS_MINIMIZE | WS_MAXIMIZE);
    RECT wa = AreaDeTrabajo();

    if (m == Modo::COMPACTO) {
        DestruirWebView();   // ANTES de achicar: se cierran los procesos de la web
        if (g_modo == Modo::PLATAFORMA) {   // recordar donde estaba la ventana grande
            WINDOWPLACEMENT wp = { sizeof(wp) };
            if (GetWindowPlacement(hMainWnd, &wp)) {
                POINT o = OrigenWorkspace();
                g_rcPlataforma = wp.rcNormalPosition; OffsetRect(&g_rcPlataforma, o.x, o.y);
                g_plataformaMax = IsIconic(hMainWnd) ? (wp.flags & WPF_RESTORETOMAXIMIZED) != 0 : IsZoomed(hMainWnd) != FALSE;
            }
        }
        g_modo = Modo::COMPACTO;
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
        SetWindowLongPtrW(hMainWnd, GWL_STYLE, (LONG_PTR)ESTILO_COMPACTO | estado);
        int x = wa.left + ((wa.right - wa.left) - WND_W) / 2;
        int y = wa.top + ((wa.bottom - wa.top) - WND_H) / 2;
        RECT r = { x, y, x + WND_W, y + WND_H };
        PonerVentana(r, false);
    }
    else {
        g_modo = Modo::PLATAFORMA;
        SetWindowLongPtrW(hMainWnd, GWL_STYLE, (LONG_PTR)ESTILO_PLATAFORMA | estado);
        RECT r = g_rcPlataforma;
        int ww = (int)(wa.right - wa.left), wh = (int)(wa.bottom - wa.top);
        bool valida = (r.right - r.left >= PLAT_W_MIN && r.bottom - r.top >= PLAT_H_MIN);
        if (valida) {   // que siga entrando en la pantalla (por si cambio la resolucion)
            RECT in; valida = IntersectRect(&in, &r, &wa) && (in.right - in.left) > 200 && (in.bottom - in.top) > 100;
        }
        if (!valida) {
            int w = min(PLAT_W_DEF, ww - 40), h = min(PLAT_H_DEF, wh - 40);
            w = max(w, min(PLAT_W_MIN, ww)); h = max(h, min(PLAT_H_MIN, wh));
            r.left = wa.left + (ww - w) / 2; r.top = wa.top + (wh - h) / 2;
            r.right = r.left + w; r.bottom = r.top + h;
        }
        // El launcher corre en prioridad BAJA (para no robarle CPU al CS) y los
        // procesos de WebView2 la heredan: con la plataforma abierta no hay
        // juego, asi que se usa la NORMAL. Al volver al modo compacto, baja otra vez.
        SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
        PonerVentana(r, g_plataformaMax);
        CrearWebView();   // en paralelo con el pedido de la sesion web
    }
    if (!IsIconic(hMainWnd)) {   // minimizada: lo actualiza WM_SIZE al restaurar
        RECT rc; GetClientRect(hMainWnd, &rc);
        g_cw = rc.right - rc.left; g_ch = rc.bottom - rc.top;
        AsegurarBuffer(g_cw, g_ch);
    }
    else if (m == Modo::COMPACTO) { g_cw = WND_W; g_ch = WND_H; }
    g_hoverTB = 0;
}

static void ActualizarModo() {
    static bool dentro = false;   // CambiarModo dispara WM_SIZE: sin reentrar
    if (dentro || !hMainWnd) return;
    dentro = true;
    Modo quiere = QuierePlataforma() ? Modo::PLATAFORMA : Modo::COMPACTO;
    if (quiere != g_modo) CambiarModo(quiere);
    else if (g_modo == Modo::PLATAFORMA && g_wvEstado == WV_NADA) CrearWebView();
    dentro = false;
}

static void SwitchScreen(Screen s) {
    g_screen = s;
    if (s == Screen::MAIN) g_mainTab = MainTab::STATUS;
    ApplyLayout();
    RedibujarTodo();
    if (s == Screen::LOGIN) SetFocus(hLoginNickEdit);
    else if (s == Screen::REGISTER) SetFocus(hRegNickEdit);
    else SetFocus(hMainWnd);
}

// ============================================================
//  FORJ CHECK v9.0
//  - Un solo hilo (v8.2) que espera el evento g_evChallenge.
//  - Con desafio pendiente:
//       1) Busca en memoria "forj_check N1 + N2" (patron de texto).
//       2) Lee el netadr_t del servidor actual (LeerServidorDeMemoria).
//       3) Manda TODO junto a /api/integrity/report-math (con "server").
//  - Reintenta hasta 2 min. El server detectado se cachea por sesion.
// ============================================================
// Intenta una linea "forj_check N1 + N2". 'probados' evita mandar dos veces el
// mismo desafio viejo (la consola guarda los anteriores) en una misma pasada.
static bool IntentarLineaForj(const char* linea, std::set<long long>& probados, std::string& outServer) {
    int num1 = 0, num2 = 0;
    if (sscanf_s(linea, "forj_check %d + %d", &num1, &num2) != 2) return false;
    long long clave = ((long long)num1 << 32) | (unsigned int)num2;
    if (!probados.insert(clave).second) return false;
    // v9.2: la API dice que servidor pidio el desafio; se COMPRUEBA que el
    // juego este conectado a ese (direccion exacta en la memoria). Si no lo
    // esta se manda vacio y la API lo rechaza (con REQUIRE_GAME_SERVER_MATCH).
    std::string srv;
    const std::string esperado = GetChallengeServer();
    if (!esperado.empty()) {
        DWORD pid = GetGamePid();
        if (pid && JuegoConectadoA(pid, esperado)) srv = esperado;
    }
    else {
        // API vieja (sin challengeServer): metodo anterior
        srv = GetServerDetectado();
        if (srv.empty()) { DWORD pid = GetGamePid(); if (pid) srv = ResolverServerConReintentos(pid, 0); }
    }
    outServer = srv;
    return ReportarMath(ws2s(NickActual), MyHWID, num1 + num2, SessionToken, srv);
}

// v9.1: lee regiones privadas grandes en bloques (el buffer de consola del motor
// vive en el hunk, de decenas de MB) y busca en ASCII y en UTF-16 (VGUI2).
static bool ResolverForjCheck(HANDLE hProc, std::vector<char>& buf,
    std::string& outServer) {
    static const char    PAT[] = "forj_check ";
    static const wchar_t WPAT[] = L"forj_check ";
    const size_t PATLEN = sizeof(PAT) - 1;
    const SIZE_T CHUNK = 1024 * 1024;              // bloque de lectura
    const SIZE_T SOLAPE = 256;                     // para no cortar una linea entre bloques
    const SIZE_T MAX_REGION = 512u * 1024 * 1024;  // regiones mas grandes se ignoran
    std::set<long long> probados;
    outServer.clear();
    if (buf.size() < CHUNK + SOLAPE) buf.resize(CHUNK + SOLAPE);
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    LPCVOID addr = si.lpMinimumApplicationAddress;
    while (addr < si.lpMaximumApplicationAddress) {
        if (!VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi))) break;
        bool rw = (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY)) && !(mbi.Protect & PAGE_GUARD);
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && rw &&
            mbi.RegionSize > 0 && mbi.RegionSize <= MAX_REGION) {
            for (SIZE_T off = 0; off < mbi.RegionSize; off += CHUNK) {
                if (!AntiCheatActivo || !g_challengePending) return false;
                SIZE_T aLeer = min(CHUNK + SOLAPE, mbi.RegionSize - off);
                SIZE_T leidos = 0;
                if (!ReadProcessMemory(hProc, (LPCVOID)((DWORD_PTR)mbi.BaseAddress + off), buf.data(), aLeer, &leidos)
                    || leidos < PATLEN * 2)
                    continue;
                // ASCII (buffer de consola del motor)
                const char* ini = buf.data();
                const char* fin = ini + leidos;
                for (const char* it = ini; (it = std::search(it, fin, PAT, PAT + PATLEN)) != fin; it += PATLEN) {
                    char linea[72] = { 0 }; size_t n = 0;
                    while (it + n < fin && n < sizeof(linea) - 1 && it[n] != 0 && it[n] != '\n') { linea[n] = it[n]; n++; }
                    if (IntentarLineaForj(linea, probados, outServer)) return true;
                }
                // UTF-16 (consola VGUI2). 'off' es multiplo de 1 MB: se conserva la alineacion.
                const wchar_t* wi = (const wchar_t*)ini;
                const wchar_t* wf = wi + leidos / sizeof(wchar_t);
                for (const wchar_t* it = wi; (it = std::search(it, wf, WPAT, WPAT + PATLEN)) != wf; it += PATLEN) {
                    char linea[72] = { 0 }; size_t n = 0;
                    while (it + n < wf && n < sizeof(linea) - 1 && it[n] != 0 && it[n] != L'\n' && it[n] < 128) { linea[n] = (char)it[n]; n++; }
                    if (IntentarLineaForj(linea, probados, outServer)) return true;
                }
            }
        }
        addr = (LPCVOID)((DWORD_PTR)mbi.BaseAddress + mbi.RegionSize);
    }
    return false;
}

void ForjCheckThread(void* p) {
    ModoSegundoPlano();
    std::vector<char> buf;
    while (true) {
        WaitForSingleObject(g_evChallenge, 30000);
        if (!AntiCheatActivo || !g_challengePending) continue;
        DWORD inicio = GetTickCount();
        while (AntiCheatActivo && g_challengePending && GetTickCount() - inicio < 120000) {
            DWORD pid = GetGamePid();
            if (pid) {
                HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
                if (hProc) {
                    std::string server;
                    bool ok = ResolverForjCheck(hProc, buf, server);
                    CloseHandle(hProc);
                    if (ok) { InterlockedExchange(&g_challengePending, 0); break; }
                }
            }
            Sleep(3000);
        }
        std::vector<char>().swap(buf);
    }
}

// ============================================================
//  CAPTURA DE PANTALLA (sin cambios v8.4..v8.6)
// ============================================================
#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif
#define SHOT_MAX_ANCHO 1280
#define SHOT_JPEG_CALIDAD 60

static void IniciarGdiplus() {
    Gdiplus::GdiplusStartupInput in;
    Gdiplus::GdiplusStartup(&g_gdiplusToken, &in, NULL);
}

static int EncoderJpegClsid(CLSID* out) {
    UINT num = 0, size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return -1;
    std::vector<BYTE> buf(size);
    Gdiplus::ImageCodecInfo* info = (Gdiplus::ImageCodecInfo*)buf.data();
    Gdiplus::GetImageEncoders(num, size, info);
    for (UINT i = 0; i < num; i++)
        if (wcscmp(info[i].MimeType, L"image/jpeg") == 0) { *out = info[i].Clsid; return (int)i; }
    return -1;
}

struct BuscarVentana { DWORD pid; HWND hwnd; int area; };
static BOOL CALLBACK EnumVentanasJuego(HWND h, LPARAM lp) {
    BuscarVentana* b = (BuscarVentana*)lp;
    DWORD wpid = 0; GetWindowThreadProcessId(h, &wpid);
    if (wpid != b->pid || !IsWindowVisible(h)) return TRUE;
    RECT r; if (!GetWindowRect(h, &r)) return TRUE;
    int w = r.right - r.left, hh = r.bottom - r.top;
    if (w < 200 || hh < 150) return TRUE;
    int area = w * hh;
    if (area > b->area) { b->area = area; b->hwnd = h; }
    return TRUE;
}

static std::string Base64(const std::string& in) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o; o.reserve(((in.size() + 2) / 3) * 4);
    size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        unsigned n = ((unsigned char)in[i] << 16) | ((unsigned char)in[i + 1] << 8) | (unsigned char)in[i + 2];
        o += T[(n >> 18) & 63]; o += T[(n >> 12) & 63]; o += T[(n >> 6) & 63]; o += T[n & 63];
    }
    if (i < in.size()) {
        unsigned n = ((unsigned char)in[i] << 16);
        bool dos = (i + 1 < in.size());
        if (dos) n |= ((unsigned char)in[i + 1] << 8);
        o += T[(n >> 18) & 63]; o += T[(n >> 12) & 63];
        o += dos ? T[(n >> 6) & 63] : '='; o += '=';
    }
    return o;
}

static bool EncodeJpeg(Gdiplus::Bitmap* bmp, int maxW, std::string& out) {
    if (!bmp || bmp->GetWidth() == 0) return false;
    CLSID clsid; if (EncoderJpegClsid(&clsid) < 0) return false;
    Gdiplus::EncoderParameters ep; ep.Count = 1;
    ep.Parameter[0].Guid = Gdiplus::EncoderQuality;
    ep.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
    ep.Parameter[0].NumberOfValues = 1;
    ULONG q = SHOT_JPEG_CALIDAD; ep.Parameter[0].Value = &q;

    IStream* stream = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stream) != S_OK || !stream) return false;
    Gdiplus::Status st = Gdiplus::GenericError;
    UINT w = bmp->GetWidth(), h = bmp->GetHeight();
    if ((int)w > maxW) {
        int nw = maxW, nh = (int)((long long)h * maxW / w);
        Gdiplus::Bitmap chica(nw, nh, PixelFormat24bppRGB);
        Gdiplus::Graphics gg(&chica);
        gg.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        gg.DrawImage(bmp, 0, 0, nw, nh);
        st = chica.Save(stream, &clsid, &ep);
    }
    else {
        st = bmp->Save(stream, &clsid, &ep);
    }
    bool ok = false;
    if (st == Gdiplus::Ok) {
        STATSTG stat;
        if (stream->Stat(&stat, STATFLAG_NONAME) == S_OK) {
            ULONG n = (ULONG)stat.cbSize.QuadPart;
            LARGE_INTEGER zero; zero.QuadPart = 0;
            stream->Seek(zero, STREAM_SEEK_SET, NULL);
            out.resize(n);
            ULONG leidos = 0;
            if (n && stream->Read(&out[0], n, &leidos) == S_OK) { out.resize(leidos); ok = leidos > 0; }
        }
    }
    stream->Release();
    return ok;
}

static Gdiplus::Bitmap* CapturarVentana(DWORD pid) {
    BuscarVentana bv = { pid, NULL, 0 };
    EnumWindows(EnumVentanasJuego, (LPARAM)&bv);
    if (!bv.hwnd) return NULL;
    RECT rc; if (!GetWindowRect(bv.hwnd, &rc)) return NULL;
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0 || w > 8192 || h > 8192) return NULL;
    Gdiplus::Bitmap* bmp = new Gdiplus::Bitmap(w, h, PixelFormat32bppRGB);
    {
        Gdiplus::Graphics g(bmp);
        HDC hdc = g.GetHDC();
        BOOL pw = PrintWindow(bv.hwnd, hdc, PW_RENDERFULLCONTENT);
        if (!pw) {
            HDC src = GetWindowDC(bv.hwnd);
            if (src) { BitBlt(hdc, 0, 0, w, h, src, 0, 0, SRCCOPY); ReleaseDC(bv.hwnd, src); }
        }
        g.ReleaseHDC(hdc);
    }
    int noNegros = 0;
    for (int yy = 0; yy < h && !noNegros; yy += (h / 8 > 0 ? h / 8 : 1))
        for (int xx = 0; xx < w; xx += (w / 8 > 0 ? w / 8 : 1)) {
            Gdiplus::Color c;
            if (bmp->GetPixel(xx, yy, &c) == Gdiplus::Ok && (c.GetR() | c.GetG() | c.GetB())) { noNegros = 1; break; }
        }
    if (!noNegros) { delete bmp; return NULL; }
    return bmp;
}

#ifndef CAPTUREBLT
#define CAPTUREBLT 0x40000000
#endif
static Gdiplus::Bitmap* CapturarEscritorio() {
    int x = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int y = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (w <= 0 || h <= 0) { w = GetSystemMetrics(SM_CXSCREEN); h = GetSystemMetrics(SM_CYSCREEN); x = 0; y = 0; }
    if (w <= 0 || h <= 0 || w > 16384 || h > 16384) return NULL;
    HDC screen = GetDC(NULL);
    if (!screen) return NULL;
    Gdiplus::Bitmap* bmp = new Gdiplus::Bitmap(w, h, PixelFormat24bppRGB);
    {
        Gdiplus::Graphics g(bmp);
        HDC hdc = g.GetHDC();
        BitBlt(hdc, 0, 0, w, h, screen, x, y, SRCCOPY | CAPTUREBLT);
        g.ReleaseHDC(hdc);
    }
    ReleaseDC(NULL, screen);
    return bmp;
}

static Gdiplus::Bitmap* CapturarFullscreenDXGI(HWND hGame) {
    HMONITOR hMon = hGame ? MonitorFromWindow(hGame, MONITOR_DEFAULTTOPRIMARY)
        : MonitorFromPoint(POINT{ 0,0 }, MONITOR_DEFAULTTOPRIMARY);
    ID3D11Device* dev = NULL; ID3D11DeviceContext* ctx = NULL;
    D3D_FEATURE_LEVEL fl;
    HRESULT hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0,
        D3D11_SDK_VERSION, &dev, &fl, &ctx);
    if (FAILED(hr) || !dev) return NULL;
    Gdiplus::Bitmap* out = NULL;
    IDXGIDevice* dxgiDev = NULL;
    IDXGIAdapter* adapter = NULL;
    if (SUCCEEDED(dev->QueryInterface(__uuidof(IDXGIDevice), (void**)&dxgiDev)) && dxgiDev) {
        if (SUCCEEDED(dxgiDev->GetAdapter(&adapter)) && adapter) {
            IDXGIOutput* output = NULL; IDXGIOutput* elegido = NULL;
            for (UINT i = 0; adapter->EnumOutputs(i, &output) != DXGI_ERROR_NOT_FOUND; i++) {
                DXGI_OUTPUT_DESC od;
                if (SUCCEEDED(output->GetDesc(&od))) {
                    if (!elegido || od.Monitor == hMon) {
                        if (elegido) elegido->Release();
                        elegido = output; output = NULL;
                        if (od.Monitor == hMon) break;
                        continue;
                    }
                }
                output->Release(); output = NULL;
            }
            if (elegido) {
                IDXGIOutput1* out1 = NULL;
                if (SUCCEEDED(elegido->QueryInterface(__uuidof(IDXGIOutput1), (void**)&out1)) && out1) {
                    IDXGIOutputDuplication* dup = NULL;
                    if (SUCCEEDED(out1->DuplicateOutput(dev, &dup)) && dup) {
                        IDXGIResource* resFrame = NULL; DXGI_OUTDUPL_FRAME_INFO fi;
                        for (int intento = 0; intento < 6 && !out; intento++) {
                            if (resFrame) { resFrame->Release(); resFrame = NULL; }
                            dup->ReleaseFrame();
                            hr = dup->AcquireNextFrame(300, &fi, &resFrame);
                            if (FAILED(hr) || !resFrame) continue;
                            ID3D11Texture2D* tex = NULL;
                            if (SUCCEEDED(resFrame->QueryInterface(__uuidof(ID3D11Texture2D), (void**)&tex)) && tex) {
                                D3D11_TEXTURE2D_DESC td; tex->GetDesc(&td);
                                D3D11_TEXTURE2D_DESC cd = td;
                                cd.Usage = D3D11_USAGE_STAGING;
                                cd.BindFlags = 0;
                                cd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                                cd.MiscFlags = 0;
                                ID3D11Texture2D* staging = NULL;
                                if (SUCCEEDED(dev->CreateTexture2D(&cd, NULL, &staging)) && staging) {
                                    ctx->CopyResource(staging, tex);
                                    D3D11_MAPPED_SUBRESOURCE map;
                                    if (SUCCEEDED(ctx->Map(staging, 0, D3D11_MAP_READ, 0, &map))) {
                                        Gdiplus::Bitmap* bmp = new Gdiplus::Bitmap((INT)td.Width, (INT)td.Height, PixelFormat32bppRGB);
                                        Gdiplus::Rect rr(0, 0, (INT)td.Width, (INT)td.Height);
                                        Gdiplus::BitmapData bd;
                                        if (bmp->LockBits(&rr, Gdiplus::ImageLockModeWrite, PixelFormat32bppRGB, &bd) == Gdiplus::Ok) {
                                            BYTE* src = (BYTE*)map.pData; BYTE* dst = (BYTE*)bd.Scan0;
                                            for (UINT y = 0; y < td.Height; y++)
                                                memcpy(dst + (size_t)y * bd.Stride, src + (size_t)y * map.RowPitch, (size_t)td.Width * 4);
                                            bmp->UnlockBits(&bd);
                                            out = bmp;
                                        }
                                        else { delete bmp; }
                                        ctx->Unmap(staging, 0);
                                    }
                                    staging->Release();
                                }
                                tex->Release();
                            }
                        }
                        if (resFrame) resFrame->Release();
                        dup->ReleaseFrame();
                        dup->Release();
                    }
                    out1->Release();
                }
                elegido->Release();
            }
            adapter->Release();
        }
        dxgiDev->Release();
    }
    if (ctx) ctx->Release();
    if (dev) dev->Release();
    return out;
}

static HWND VentanaDelJuego(DWORD pid) {
    BuscarVentana bv = { pid, NULL, 0 };
    EnumWindows(EnumVentanasJuego, (LPARAM)&bv);
    return bv.hwnd;
}

static void SubirCaptura(const std::string& jpeg, char modo) {
    std::string b64 = Base64(jpeg);
    char ms[2] = { modo, 0 };
    std::string json = "{\"nickname\":\"" + JsonEscape(ws2s(NickActual))
        + "\",\"hwid\":\"" + JsonEscape(MyHWID)
        + "\",\"mac\":\"" + GetMAC()
        + "\",\"sessionToken\":\"" + JsonEscape(SessionToken)
        + "\",\"ip\":\"" + GetLocalIP()
        + "\",\"mode\":\"" + ms + "\""
        + ",\"image\":\"" + b64 + "\"}";
    PostJson(OBFW(L"/api/integrity/screenshot").c_str(), json);
}

void ScreenshotThread(void* p) {
    ModoSegundoPlano();
    while (true) {
        WaitForSingleObject(g_evScreenshot, INFINITE);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) continue;
        DWORD pid = GetGamePid(); if (!pid) continue;
        LONG modo = InterlockedExchange(&g_shotMode, 0);
        Gdiplus::Bitmap* bmp = NULL;
        char ch = 'w';
        if (modo == 2) {
            bmp = CapturarFullscreenDXGI(VentanaDelJuego(pid));
            ch = 's';
            if (!bmp) { bmp = CapturarEscritorio(); ch = 'f'; }
        }
        else if (modo == 1) { bmp = CapturarEscritorio(); ch = 'f'; }
        else { bmp = CapturarVentana(pid); ch = 'w'; }
        if (!bmp) continue;
        std::string jpeg;
        if (EncodeJpeg(bmp, (ch == 'w') ? SHOT_MAX_ANCHO : 1600, jpeg) && jpeg.size() > 1024)
            SubirCaptura(jpeg, ch);
        delete bmp;
    }
}

// ============================================================
//  VIGILANCIA DE LA PROPIA PROTECCION (suspension / hilos congelados)
// ============================================================
// Truco: suspender el launcher (o solo sus hilos de escaneo), inyectar el
// cheat sin vigilancia y reanudarlo. Defensa:
//  - LAUNCHER_CONGELADO: un hilo que duerme 1 s tardo > 8 s de tiempo REAL
//    con la PC encendida (no cuenta suspension/hibernacion de Windows).
//  - HILO_CONTROL_CONGELADO: cada hilo de control marca "sigo vivo"; el de
//    latidos revisa que todos lo hayan hecho a tiempo (margen amplio para
//    PCs lentas). Si congelan SOLO los escaneos, se nota igual.
//  - En la API: si los latidos se cortan > 20 s, la sesion se corta.
// En los tres casos: NO banea (una PC muy lenta se puede trabar). Cierra el
// juego y pide REACTIVAR (token nuevo + juego nuevo = el cheat inyectado
// en memoria desaparece) y reporta al staff (suma al riesgo).
// Cuantas veces esta suspendido un hilo (0 = corriendo normal). -1 = no se sabe.
static LONG ConteoSuspension(HANDLE h) {
    typedef LONG(NTAPI* NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static NtQIT q = (NtQIT)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    ULONG c = 0;
    if (q && q(h, 35 /*ThreadSuspendCount, Windows 8.1+*/, &c, sizeof(c), NULL) >= 0) return (LONG)c;
    // Windows mas viejo: suspender y reanudar al instante devuelve el conteo previo
    DWORD prev = SuspendThread(h);
    if (prev == (DWORD)-1) return -1;
    ResumeThread(h);
    return (LONG)prev;
}
// Devuelve los hilos de control SUSPENDIDOS (vacio = todo bien).
// Antes se miraba si "tardaban en marcar", y un hilo LENTO (escaneando DLLs
// grandes con el disco ocupado, PC vieja) parecia congelado. Ahora se le
// pregunta a Windows si el hilo esta SUSPENDIDO: un hilo lento no lo esta.
static std::string HilosCongelados() {
    std::string out; const ULONGLONG ahora = RelojDespiertoMs();
    for (int i = 0; i < HC_TOTAL; i++) {
        if (!g_hHilo[i]) continue;
        LONG c = ConteoSuspension(g_hHilo[i]);
        if (c > 0) {
            ULONGLONG t = (ULONGLONG)InterlockedCompareExchange64(&g_latidoHilo[i], 0, 0);
            out += std::string(g_nombreHilo[i]) + " (SUSPENDIDO, conteo " + std::to_string(c) + "; ultima marca hace "
                + std::to_string((unsigned long long)(t && ahora > t ? (ahora - t) / 1000 : 0)) + " s)\n";
        }
    }
    return out;
}
// Corta la proteccion: cierra el juego y pide reactivar (NO es un ban).
static volatile LONG g_cortandoProteccion = 0;
void ReportDisconnect();   // definida mas abajo
static void CortarProteccion(const char* motivo, const std::string& evidencia, const wchar_t* texto) {
    if (InterlockedExchange(&g_cortandoProteccion, 1)) return;   // ya se esta cortando
    if (motivo) {
        Reporte r;
        r.reason = motivo; r.stage = "runtime-file";
        r.fileName = L"LauncherAC.exe";
        wchar_t self[MAX_PATH] = { 0 }; GetModuleFileNameW(NULL, self, MAX_PATH); r.filePath = self;
        r.fileHash = s2ws(HashPropioExe());
        r.evidence = evidencia;
        ReportFileToAPI(ws2s(NickActual), MyHWID, r);
    }
    CerrarJuegoSiExiste();
    AntiCheatActivo = false; EscaneoPrevioCompletado = false; EstadoBoton = 0;
    InterlockedExchange(&g_sinConexionAPI, 0);
    UiRefresh();
    // El token viejo deja de servir YA: se borra de los .cfg (un CS nuevo arranca
    // sin token) y se avisa a la API (borra la sesion). Para volver a jugar hay
    // que reactivar: token nuevo.
    BorrarTokenDeJuego(RutaJuegoDetectada.empty() ? CargarRutaJuego() : RutaJuegoDetectada);
    ReportDisconnect();
    ForjMsg(hMainWnd, L"Protecci\u00F3n interrumpida", texto, FM_WARN);
    InterlockedExchange(&g_cortandoProteccion, 0);
}

static HANDLE EventoScanModulos();   // definidas mas abajo
static HANDLE EventoCargas();
// Tiempo de CPU (ms) que uso hl.exe en total. 0 si no hay juego.
static ULONGLONG CpuJuegoMs(DWORD pid) {
    if (!pid) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME c, e, k, u; ULONGLONG ms = 0;
    if (GetProcessTimes(h, &c, &e, &k, &u))
        ms = ((((ULONGLONG)k.dwHighDateTime << 32) | k.dwLowDateTime) + (((ULONGLONG)u.dwHighDateTime << 32) | u.dwLowDateTime)) / 10000ULL;
    CloseHandle(h);
    return ms;
}

void AntiSuspendThread(void* p) {
    // Prioridad maxima: duerme el 99,9% del tiempo (no le quita nada al juego)
    // y asi despierta a tiempo aunque el CS use el 100% de la CPU.
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    const DWORD INTERVALO_MS = 1000;
    const ULONGLONG CONGELADO_MS = 8000;
    ULONGLONG antes = RelojDespiertoMs();
    DWORD pidJuegoAntes = 0; ULONGLONG cpuJuegoAntes = 0;
    ULONGLONG ultimoAvisoPC = 0;
    while (true) {
        Sleep(INTERVALO_MS);
        // Reloj "sin suspension": no avanza mientras Windows esta suspendido o
        // hibernando, pero SI mientras este proceso esta suspendido/congelado.
        const ULONGLONG ahora = RelojDespiertoMs();
        const ULONGLONG despierto = ahora - antes;
        antes = ahora;
        LatidoHilo(HC_ANTISUSPEND);
        // CPU que uso el CS desde la vuelta anterior (para saber si la PC entera
        // se congelo o solo el launcher).
        const DWORD pidJuego = (AntiCheatActivo || EsperandoHL) ? GetProcessIdByName(L"hl.exe") : 0;
        const ULONGLONG cpuJuego = CpuJuegoMs(pidJuego);
        const ULONGLONG cpuDuranteHueco = (pidJuego && pidJuego == pidJuegoAntes && cpuJuego >= cpuJuegoAntes) ? cpuJuego - cpuJuegoAntes
            : (pidJuego ? cpuJuego : 0);   // juego nuevo: todo lo que uso desde que arranco
        pidJuegoAntes = pidJuego; cpuJuegoAntes = cpuJuego;
        if (despierto <= CONGELADO_MS || (!AntiCheatActivo && !EsperandoHL)) continue;
        // Hubo un hueco. Si NO hay CS abierto, no hay nada que proteger.
        if (!pidJuego) continue;
        // El CS SIGUIO funcionando (uso CPU al menos 1/4 del hueco) mientras el
        // launcher estaba frenado => frenaron SOLO al launcher: es sospechoso.
        // Si el CS TAMBIEN estuvo frenado => se congelo la PC entera (lag, poca
        // RAM, disco): NO se corta; se re-escanea todo y queda una nota.
        const bool soloLauncher = cpuDuranteHueco * 4 >= despierto;
        if (!soloLauncher) {
            SetEvent(EventoScanModulos()); SetEvent(EventoCargas());
            if (!ultimoAvisoPC || ahora - ultimoAvisoPC > 10ULL * 60 * 1000) {
                ultimoAvisoPC = ahora;
                Reporte r;
                r.reason = "PC_CONGELADA"; r.stage = "runtime-file";
                r.fileName = L"LauncherAC.exe"; r.filePath = L"-";
                r.evidence = EvidenciaBase("AntiSuspendThread")
                    + "La PC entera estuvo congelada " + std::to_string((unsigned long long)despierto) + " ms (el CS tambien: uso solo "
                    + std::to_string((unsigned long long)cpuDuranteHueco) + " ms de CPU en ese tiempo)\n"
                    + "Decision: NO se corto la proteccion (lag de la PC). Se re-escaneo todo. Solo informativo\n";
                ReportFileToAPI(ws2s(NickActual), MyHWID, r);
            }
            continue;
        }
        const std::string detalle = "Un hilo que duerme " + std::to_string(INTERVALO_MS) + " ms tardo " + std::to_string((unsigned long long)despierto)
            + " ms con la PC encendida, mientras el CS siguio funcionando (uso " + std::to_string((unsigned long long)cpuDuranteHueco) + " ms de CPU)\n";
        // Esperando el CS / escaneando la carpeta: un congelamiento ahi tambien
        // deja abrir el juego e inyectar sin vigilancia -> se cancela la activacion.
        if (!AntiCheatActivo && EsperandoHL) {
            EsperandoHL = false;          // WaitForHLThread no activa y cierra el CS si estaba abierto
            CerrarJuegoSiExiste();
            Reporte r;
            r.reason = "LAUNCHER_CONGELADO"; r.stage = "pre";
            r.fileName = L"LauncherAC.exe";
            wchar_t self[MAX_PATH] = { 0 }; GetModuleFileNameW(NULL, self, MAX_PATH); r.filePath = self;
            r.evidence = EvidenciaBase("AntiSuspendThread (esperando el CS / escaneo de carpeta)") + detalle
                + "Decision: SIN BAN. Se cancelo la activacion y se cerro el CS\n";
            ReportFileToAPI(ws2s(NickActual), MyHWID, r);
            EstadoBoton = 0; UiRefresh();
            ForjMsg(hMainWnd, L"Activaci\u00F3n cancelada",
                L"El launcher estuvo congelado varios segundos mientras esperaba el CS.\n"
                L"Se cancel\u00F3 la activaci\u00F3n y se cerr\u00F3 el CS por seguridad (no es un baneo).\n\nVolv\u00E9 a apretar \"Activar protecci\u00F3n\" y abr\u00ED el CS de nuevo.", FM_WARN);
            antes = RelojDespiertoMs();   // el tiempo con el aviso abierto no cuenta
            continue;
        }
        CortarProteccion("LAUNCHER_CONGELADO",
            EvidenciaBase("AntiSuspendThread") + detalle
            + "Causa probable: launcher suspendido desde afuera (para inyectar sin vigilancia)\n"
            + "Decision: SIN BAN. Se cerro el juego y se pidio reactivar\n",
            L"El launcher estuvo congelado varios segundos y la protecci\u00F3n se interrumpi\u00F3.\n"
            L"Se cerr\u00F3 el juego por seguridad (no es un baneo).\n\nVolv\u00E9 a activar la protecci\u00F3n y abr\u00ED el CS de nuevo.");
        antes = RelojDespiertoMs();   // el tiempo con el aviso abierto no cuenta
    }
}

static std::unordered_set<std::wstring> g_sistemaReportados;
static SRWLOCK g_lockSistemaReportados = SRWLOCK_INIT;
static void ReportarSistemaNoVerificable(const std::wstring& ruta, const std::wstring& hash) {
    AcquireSRWLockExclusive(&g_lockSistemaReportados);
    bool yaEstaba = g_sistemaReportados.count(hash) > 0;
    if (!yaEstaba) g_sistemaReportados.insert(hash);
    ReleaseSRWLockExclusive(&g_lockSistemaReportados);
    if (yaEstaba) return;
    std::wstring nombre = ruta.substr(ruta.find_last_of(L"\\/") + 1);
    Reporte r;
    r.reason = "SISTEMA_FIRMA_NO_VERIFICABLE"; r.stage = "runtime-file";
    r.fileName = nombre; r.filePath = ruta; r.fileHash = hash;
    r.evidence = EvidenciaBase("Scanner de modulos / Watchdog") + EvidenciaArchivo(ruta, hash);
    ReportFileToAPI(ws2s(NickActual), MyHWID, r);
}

static bool EsElLauncherMismo(const std::wstring& hash);   // definida mas abajo (RESCAN)

void WatchdogThread(void* p) {
    ModoSegundoPlano();
    std::set<HMODULE> conocidos;
    // FIX: el modulo principal del proceso ES el launcher. Antes se salteaba
    // por NOMBRE ("launcherac.exe"): si el .exe se distribuia renombrado
    // (ej. Forjarex-AC.exe) se detectaba a si mismo como DLL inyectada y
    // se baneaba. Ademas el chequeo por nombre era un bypass (cualquier DLL
    // en una carpeta llamada "launcherac.exe" se salteaba).
    const HMODULE hPropio = GetModuleHandleW(NULL);
    conocidos.insert(hPropio);
    while (!AntiCheatActivo) Sleep(500);
    while (true) {
        Sleep(5000); LatidoHilo(HC_WATCHDOG); if (!AntiCheatActivo) continue;
        if (!IsWindow(hMainWnd)) { CerrarJuegoSiExiste(); TerminarLauncher(); }
        HANDLE hSelf = GetCurrentProcess(); HMODULE hMods[1024]; DWORD cb = 0;
        if (EnumProcessModules(hSelf, hMods, sizeof(hMods), &cb)) {
            unsigned total = (unsigned)(min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE));
            for (unsigned i = 0; i < total; i++) {
                if (conocidos.count(hMods[i])) continue;
                conocidos.insert(hMods[i]);
                std::wstring mp = RutaModulo(hSelf, hMods[i]);   // ruta real (kernel)
                std::wstring hash = HashArchivoFresco(mp);
                if (HashPermitido(hash)) continue;
                // Mismo hash exacto que el .exe que esta corriendo = es el launcher.
                if (EsElLauncherMismo(hash)) continue;
                Confianza conf = NivelConfianzaModulo(mp, hash);
                if (conf == Confianza::SISTEMA_NO_VERIFICABLE) { ReportarSistemaNoVerificable(mp, hash); continue; }
                if (conf == Confianza::NO_CONFIABLE) {
                    CerrarJuegoSiExiste();
                    Reporte r;
                    r.reason = "DLL_INYECTADA_EN_LAUNCHER";
                    r.fileName = mp.substr(mp.find_last_of(L"\\/") + 1);
                    r.filePath = mp; r.fileHash = hash;
                    char base[32]; sprintf_s(base, sizeof(base), "0x%p", (void*)hMods[i]);
                    r.evidence = EvidenciaBase("WatchdogThread (modulos del launcher)")
                        + EvidenciaArchivo(mp, hash)
                        + "Cargada en: LauncherAC.exe @ " + base + "\n";
                    ReportBanToAPI(ws2s(NickActual), MyHWID, r);
                    MostrarAvisoBan(); TerminarLauncher();
                }
            }
        }
    }
}

// ============================================================
//  RESCAN DE CARPETA
// ============================================================
struct ArchivoDetectado { std::wstring nombre, ruta, hash; };

static bool EsElLauncherMismo(const std::wstring& hash) {
    const std::string propio = HashPropioExe();
    if (propio.empty() || hash.size() != 64) return false;
    std::string h = ws2s(hash); std::transform(h.begin(), h.end(), h.begin(), ::tolower);
    return h == propio;
}
static void RecorrerCarpetaImpl(const std::wstring& dir, std::vector<ArchivoDetectado>& out, int depth, std::vector<ArchivoDetectado>* aprobWeb) {
    if (depth > 12 || out.size() >= 200) return;
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW((dir + L"\\*.*").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring nombre = fd.cFileName;
        if (nombre == L"." || nombre == L"..") continue;
        std::wstring rutaCompleta = dir + L"\\" + nombre;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            RecorrerCarpetaImpl(rutaCompleta, out, depth + 1, aprobWeb);
            continue;
        }
        std::wstring ext;
        size_t dot = nombre.find_last_of(L'.');
        if (dot != std::wstring::npos) { ext = nombre.substr(dot); std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower); }
        bool peligrosa = false; for (const auto& e : ExtensionesPeligrosas) if (ext == e) { peligrosa = true; break; }
        if (!peligrosa) continue;
        // Sin excepciones por nombre: TODO archivo se controla por hash. Un archivo
        // renombrado (ej. a launcherac.exe) ya no se saltea el control.
        std::wstring hash = HashArchivoCacheado(rutaCompleta);
        // v9.5: el PROPIO launcher (mismo hash exacto que el .exe que esta
        // corriendo) no es un archivo extraño aunque no este en ListaHashes.
        // Se compara el hash, no el nombre: un cheat renombrado no pasa.
        if (EsElLauncherMismo(hash)) continue;
        if (!HashPermitido(hash))
            out.push_back({ nombre, rutaCompleta, hash });
        else if (aprobWeb && aprobWeb->size() < 200 && HashPermitidoSoloWeb(hash))
            aprobWeb->push_back({ nombre, rutaCompleta, hash });
    } while (FindNextFileW(hFind, &fd) && out.size() < 200);
    FindClose(hFind);
}
static void RecorrerCarpeta(const std::wstring& dir, std::vector<ArchivoDetectado>& out, int depth, std::vector<ArchivoDetectado>* aprobWeb = nullptr) {
    RecorrerCarpetaImpl(dir, out, depth, aprobWeb);
}
// ============================================================
//  VERIFICACION EN EL SERVIDOR de lo aprobado por la lista de la web
// ============================================================
// El launcher NO decide solo: le pregunta al servidor si esos hashes siguen en
// la lista ACTUAL. Asi, un hash inyectado en la memoria del launcher no sirve
// (el servidor no lo tiene) y un hash que el owner saca del panel se rechaza en
// el proximo rescan, aunque el jugador ya este jugando. La respuesta va firmada:
// si viene alterada, se rechaza todo lo aprobado por la web.
// Sin conexion: no se rechaza nada aca (sin latidos el servidor ya corta la sesion).
static void VerificarAprobadosEnServidor(const std::vector<ArchivoDetectado>& aprob,
    std::unordered_set<std::wstring>& rechazados, std::unordered_set<std::wstring>& prohibidos) {
    if (aprob.empty() || DEBUG_MODE || SessionToken.empty() || NickActual.empty()) return;
    const std::string nonce = NonceAleatorio();
    if (nonce.empty()) return;
    std::string arr;
    for (size_t i = 0; i < aprob.size(); i++) {
        std::string h = ws2s(aprob[i].hash); std::transform(h.begin(), h.end(), h.begin(), ::tolower);
        if (i) arr += ",";
        arr += "{\"n\":\"" + JsonEscape(ws2s(aprob[i].nombre)) + "\",\"h\":\"" + h + "\"}";
    }
    std::string json = "{\"nickname\":\"" + JsonEscape(ws2s(NickActual)) + "\",\"hwid\":\"" + JsonEscape(MyHWID.empty() ? GetHWID() : MyHWID)
        + "\",\"sessionToken\":\"" + JsonEscape(SessionToken) + "\",\"nonce\":\"" + nonce + "\",\"archivos\":[" + arr + "]}";
    std::string res;
    if (!PostJsonRespuesta(OBFW(L"/api/launcher/verificar-archivos").c_str(), json, res) || res.find("\"success\":true") == std::string::npos) return;
    const std::vector<std::string> rech = JsonListaTextos(res, "rechazados"), proh = JsonListaTextos(res, "prohibidos");
    if (JsonGetString(res, "nonce") != nonce ||
        !VerificarFirmaAC(std::string("FORJAREX-VERIF-V1\n") + nonce + "\n" + UnirComa(rech) + "\n" + UnirComa(proh), JsonGetString(res, "firma"))) {
        // Respuesta manipulada: nada de lo aprobado por la web vale.
        InterlockedIncrement(&g_listasFirmaFallos);
        for (const auto& a : aprob) rechazados.insert(a.hash);
        return;
    }
    for (const auto& h : rech) if (EsHashHex64(h)) rechazados.insert(s2ws(h));
    for (const auto& h : proh) if (EsHashHex64(h)) prohibidos.insert(s2ws(h));
}

static void BanearEnPartida(Reporte r, const std::wstring& detallePlayer);   // mas abajo
bool EscanearCarpetaJuego(const std::wstring& rutaJuego, const std::string& stage = "pre") {
    if (rutaJuego.empty()) return true;
    std::wstring dir = rutaJuego.substr(0, rutaJuego.find_last_of(L"\\/"));
    UiRefresh();
    std::vector<ArchivoDetectado> detectados, aprobWeb;
    RecorrerCarpeta(dir, detectados, 0, &aprobWeb);
    std::unordered_set<std::wstring> rechServ, prohServ;
    VerificarAprobadosEnServidor(aprobWeb, rechServ, prohServ);
    for (const auto& a : aprobWeb) {
        std::wstring hl = a.hash; std::transform(hl.begin(), hl.end(), hl.begin(), ::towlower);
        if (rechServ.count(hl) || prohServ.count(hl) || rechServ.count(a.hash)) detectados.push_back(a);
    }
    if (detectados.empty()) return true;

    // Cheat conocido (hash PROHIBIDO cargado por el owner) en la carpeta del juego: ban.
    for (const auto& a : detectados) {
        std::wstring hl = a.hash; std::transform(hl.begin(), hl.end(), hl.begin(), ::towlower);
        if (!HashProhibido(a.hash) && !prohServ.count(hl)) continue;
        Reporte r;
        r.reason = "CHEAT_HASH"; r.stage = stage;
        r.fileName = a.nombre; r.filePath = a.ruta; r.fileHash = a.hash;
        r.evidence = EvidenciaBase(stage == "pre" ? "Escaneo de carpeta antes de activar" : "Rescan de carpeta en partida")
            + EvidenciaArchivo(a.ruta, a.hash)
            + "El hash esta en la lista de CHEATS CONOCIDOS (cargada desde el panel)\n";
        BanearEnPartida(r, L"Cheat conocido en la carpeta del juego:\n" + a.nombre);
    }

    for (const auto& a : detectados) {
        Reporte r;
        r.reason = "ARCHIVO_NO_AUTORIZADO"; r.stage = stage;
        r.fileName = a.nombre; r.filePath = a.ruta; r.fileHash = a.hash;
        r.evidence = EvidenciaBase(stage == "pre" ? "Escaneo de carpeta antes de activar" : "Rescan de carpeta en partida")
            + EvidenciaArchivo(a.ruta, a.hash)
            + "Archivos no autorizados en este escaneo: " + std::to_string(detectados.size()) + "\n";
        ReportFileToAPI(ws2s(NickActual), MyHWID, r);
    }
    std::wstring lista;
    for (size_t i = 0; i < detectados.size() && i < 12; i++) {
        lista += L"\n* " + detectados[i].nombre +
            L"\n   Ubicacion: " + detectados[i].ruta +
            L"\n   Hash SHA256: " + detectados[i].hash + L"\n";
    }
    if (detectados.size() > 12) lista += L"\n(y " + std::to_wstring(detectados.size() - 12) + L" mas...)\n";
    std::wstring msg =
        L"ARCHIVO(S) NO AUTORIZADO(S) O CORRUPTO(S)\n\n"
        L"El juego se va a cerrar al aceptar este aviso. NO es un baneo.\n"
        L"Si no reconoces estos archivos, prueba eliminarlos o descarga la version limpia desde:\n"
        L"https://forjarex.com/descargas\n"
        L"Si sos jugador no-steam asegurate de usar el counter strike de nuestra web (NO OTRO)\n"
        L"Si tenes steam asegurate de no tener ningun archivo agregado, solo archivos originales/nativos\n"
        L"Mayor compatibilidad con la version steam_legacy Pre_25th Anniversary Build\n"
        L"Tambien puedes intentar verificando los archivos del juego desde Steam o Re instalarlo.\n" + lista;
    // v9.6: la proteccion (latidos / AntiCheatActivo) se corta ACA, apenas se
    // detecta el archivo no autorizado/corrupto y ANTES de mostrar el cartel,
    // no despues de que el jugador aprieta "Aceptar". Asi, mientras el cartel
    // esta en pantalla (el jugador puede tardar en leerlo/cerrarlo) el
    // HeartbeatThread y el resto de los hilos de control ya dejan de mandar
    // latidos / de considerar la sesion protegida. El JUEGO en si sigue
    // abierto: lo cierra el llamador (CerrarJuegoSiExiste) recien despues de
    // que MessageBoxW retorna, es decir cuando el jugador acepta el aviso.
    AntiCheatActivo = false;
    EscaneoPrevioCompletado = false;
    EstadoBoton = 0;
    UiRefresh();
    // Nota: este aviso se dispara desde hilos de fondo (comprobacion / rescan).
    // Ahi el cartel propio (ForjMsg) se complica, asi que se usa el MessageBox
    // default de Windows a proposito.
    MessageBoxW(NULL, msg.c_str(), L"FORJAREX SECURITY", MB_OK | MB_ICONWARNING);
    return false;
}

static std::string GetTimeStr() {
    SYSTEMTIME st; GetLocalTime(&st);
    char buf[16]; sprintf_s(buf, "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

void GameExitWatcherThread(void* p);

// ESCANEO TEMPRANO: apenas WaitForHLThread ve hl.exe (ANTES del escaneo de
// carpeta, que puede tardar segundos) pone aca su PID y despierta al
// escaneo de modulos. Asi un DLL que se carga al inicio y despues se
// renombra/cambia por el original no tiene una ventana de varios segundos.
static volatile LONG g_pidJuegoTemprano = 0;
static HANDLE EventoScanModulos() {
    static HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);   // auto-reset
    return ev;
}
// Hora actual (FILETIME en unidades de 100 ns)
static ULONGLONG AhoraFT() { FILETIME f; GetSystemTimeAsFileTime(&f); return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
void WaitForHLThread(void* p) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
    const ULONGLONG inicioEspera = AhoraFT();   // momento en que se apreto "Activar"
    EstadoBoton = 1;
    UiRefresh();
    DWORD pid = 0;
    while (pid == 0 && !AntiCheatActivo && EsperandoHL) { pid = GetProcessIdByName(L"hl.exe"); if (pid == 0) Sleep(250); }
    if (pid != 0 && EsperandoHL) {
        EstadoBoton = 3;
        UiRefresh();
        InterlockedExchange(&g_cierreIntencional, 0);
        HANDLE hProc = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
        bool rutaOk = false;
        // Escaneo de modulos YA (no espera al escaneo de carpeta ni a la activacion)
        InterlockedExchange(&g_pidJuegoTemprano, (LONG)pid);
        SetEvent(EventoScanModulos());
        // hl.exe ABIERTO SIN VIGILANCIA: el launcher revisa cada 250 ms, asi que
        // ve el juego casi al instante. Si hl.exe arranco hace mas de 10 s (o antes
        // de apretar "Activar"), estuvo abierto sin que nadie mirara: por ejemplo,
        // suspendieron el launcher, abrieron el CS e inyectaron. No se activa:
        // se cierra el CS y hay que abrirlo de nuevo (NO es un ban).
        {
            FILETIME c, e, k, u;
            if (hProc && GetProcessTimes(hProc, &c, &e, &k, &u)) {
                const ULONGLONG creado = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime;
                const ULONGLONG ahora = AhoraFT();
                const ULONGLONG edadS = ahora > creado ? (ahora - creado) / 10000000ULL : 0;
                const bool antesDeActivar = creado + 20000000ULL < inicioEspera;   // 2 s de margen
                if (edadS > 10 || antesDeActivar) {
                    InterlockedExchange(&g_pidJuegoTemprano, 0);
                    Reporte r;
                    r.reason = "HL_ABIERTO_SIN_VIGILANCIA"; r.stage = "pre";
                    r.fileName = L"hl.exe";
                    WCHAR rp[MAX_PATH] = { 0 }; DWORD rn = MAX_PATH;
                    if (QueryFullProcessImageNameW(hProc, 0, rp, &rn)) r.filePath = rp;
                    r.evidence = EvidenciaBase("WaitForHLThread (inicio del juego)")
                        + "hl.exe arranco " + std::to_string((unsigned long long)edadS) + " s antes de que el launcher lo viera (normal: menos de 1 s)\n"
                        + (antesDeActivar ? "Arranco ANTES de apretar \"Activar proteccion\"\n" : "")
                        + "Causas posibles: launcher suspendido/congelado mientras se abria el CS (para inyectar sin vigilancia)\n"
                        + "Decision: SIN BAN. No se activo la proteccion; se cerro el CS\n";
                    ReportFileToAPI(ws2s(NickActual), MyHWID, r);
                    CloseHandle(hProc);
                    CerrarJuegoSiExiste();
                    EscaneoPrevioCompletado = false; AntiCheatActivo = false; EstadoBoton = 0;
                    UiRefresh();
                    ForjMsg(hMainWnd, L"Abr\u00ED el CS de nuevo",
                        L"El CS estuvo abierto sin que el launcher lo vigilara (el launcher estuvo congelado o el juego se abri\u00F3 antes de activar).\n"
                        L"Se cerr\u00F3 el CS por seguridad (no es un baneo).\n\nApret\u00E1 \"Activar protecci\u00F3n\" y abr\u00ED el CS de nuevo.", FM_WARN);
                    EsperandoHL = false; _endthread();
                }
            }
        }
        if (hProc) {
            // Ruta del .exe segun el KERNEL. GetModuleFileNameExW la lee de la
            // memoria del juego: un hl.exe modificado corriendo desde otra
            // carpeta podia decir que estaba en la instalacion limpia y se
            // escaneaba esa carpeta en vez de la real.
            WCHAR szPath[MAX_PATH] = { 0 }; DWORD szN = MAX_PATH;
            if (QueryFullProcessImageNameW(hProc, 0, szPath, &szN) && szPath[0]) {
                RutaJuegoDetectada = szPath; rutaOk = true;
                // v9.1: el token va ANTES del escaneo de carpeta. El motor ejecuta
                // autoexec.cfg en los primeros segundos; si se escribia despues,
                // el juego quedaba con el token de la sesion anterior.
                InyectarTokenEnJuego(RutaJuegoDetectada, SessionToken, MyHWID, ws2s(NickActual));
                GuardarRutaJuego(RutaJuegoDetectada);
            }
        }
        HANDLE hEspera = NULL;
        if (hProc) DuplicateHandle(GetCurrentProcess(), hProc, GetCurrentProcess(), &hEspera, SYNCHRONIZE, FALSE, 0);
        bool carpetaOk = rutaOk && hEspera && EsperandoHL && EscanearCarpetaJuego(RutaJuegoDetectada);
        bool sigueAbierto = hEspera && WaitForSingleObject(hEspera, 0) == WAIT_TIMEOUT;
        InterlockedExchange(&g_pidJuegoTemprano, 0);
        if (!EsperandoHL) carpetaOk = false;   // se cancelo (ej. launcher congelado) durante el escaneo
        if (carpetaOk && sigueAbierto) {
            SetGameProcess(hProc);
            FijarProcesoJuego(pid, hEspera);
            InyectarTokenEnJuego(RutaJuegoDetectada, SessionToken, MyHWID, ws2s(NickActual));
            g_sessionStartTick = GetTickCount();
            SetLastScanTime(GetTimeStr());
            EscaneoPrevioCompletado = true; AntiCheatActivo = true; EstadoBoton = 2;
            ResetServerDetectado();
            SetChallengeServer("");
            // v9.2: ya NO se "adivina" el servidor al abrir el juego (en el menu
            // salia cualquier cosa y quedaba guardado toda la sesion).
            HANDLE hVigilar = NULL;
            DuplicateHandle(GetCurrentProcess(), hEspera, GetCurrentProcess(), &hVigilar, SYNCHRONIZE, FALSE, 0);
            if (hVigilar) _beginthread(GameExitWatcherThread, 0, (void*)hVigilar);
            SetEvent(EventoScanModulos());   // primera pasada ya activado, sin esperar 4 s
            UiRefresh();
        }
        else {
            if (hProc) CloseHandle(hProc);
            if (hEspera) CloseHandle(hEspera);
            EscaneoPrevioCompletado = false; AntiCheatActivo = false; EstadoBoton = 0;
            if (sigueAbierto || !carpetaOk) CerrarJuegoSiExiste();
            if (!rutaOk && EsperandoHL)
                ForjMsg(hMainWnd, L"No se pudo comprobar el juego",
                    L"No se pudo comprobar Counter-Strike 1.6.\nCerr\u00E1 el juego y volv\u00E9 a activar la protecci\u00F3n.", FM_WARN);
            UiRefresh();
        }
    }
    EsperandoHL = false; _endthread();
}

void ReportDisconnect() {
    if (!UsuarioAutenticado || SessionToken.empty()) return;
    DWORD elapsed = g_sessionStartTick ? (GetTickCount() - g_sessionStartTick) / 1000 : 0;
    std::string json =
        "{\"nickname\":\"" + ws2s(NickActual) +
        "\",\"hwid\":\"" + MyHWID +
        "\",\"mac\":\"" + GetMAC() +
        "\",\"sessionToken\":\"" + SessionToken +
        "\",\"playtimeSeconds\":" + std::to_string(elapsed) + "}";
    HINTERNET hS = ForjInternetOpen(); if (!hS) return;
    HINTERNET hC = InternetConnectW(hS, API_DOMAIN, API_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0); if (!hC) { return; }
    DWORD flags = FORJ_REQ_FLAGS;
    HINTERNET hR = HttpOpenRequestW(hC, L"POST", OBFW(L"/api/player/disconnect").c_str(), NULL, NULL, NULL, flags, 0);
    if (hR) { wchar_t head[] = L"Content-Type: application/json"; HttpSendRequestW(hR, head, (DWORD)wcslen(head), (LPVOID)json.c_str(), (DWORD)json.length()); InternetCloseHandle(hR); }
    InternetCloseHandle(hC);
}

static unsigned __stdcall ReportDisconnectHilo(void*) { ReportDisconnect(); return 0; }

void GameExitWatcherThread(void* p) {
    HANDLE h = (HANDLE)p;
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    ResetServerDetectado();
    if (g_cierreIntencional) return;
    AntiCheatActivo = false;
    EscaneoPrevioCompletado = false;
    // El juego ya termino (y ya guardo su config.cfg): se borra el token de los
    // .cfg para que un CS abierto enseguida no lo pueda usar.
    BorrarTokenDeJuego(RutaJuegoDetectada.empty() ? CargarRutaJuego() : RutaJuegoDetectada);
    if (hMainWnd) ShowWindow(hMainWnd, SW_HIDE);
    HANDLE t = (HANDLE)_beginthreadex(NULL, 0, ReportDisconnectHilo, NULL, 0, NULL);
    if (t) { WaitForSingleObject(t, 2000); CloseHandle(t); }
    TerminarLauncher();
}

// v9.4: ping con la sesion iniciada y la proteccion apagada (cuenta las horas
// con el launcher abierto). Con la proteccion activa ya cuenta el heartbeat.
static void PingSesion() {
    if (DEBUG_MODE || !UsuarioAutenticado || SessionToken.empty() || NickActual.empty()) return;
    std::string json = "{\"nickname\":\"" + JsonEscape(ws2s(NickActual)) + "\",\"hwid\":\"" + JsonEscape(MyHWID)
        + "\",\"sessionToken\":\"" + JsonEscape(SessionToken) + "\"}";
    PostJsonOK(OBFW(L"/api/launcher/ping").c_str(), json);
}

void HeartbeatThread(void* p) {
    const int MAX_FALLOS = 3;
    int fallos = 0;
    int vueltasPing = 0;
    ULONGLONG ultimaVuelta = RelojDespiertoMs();
    bool ultimoSinRespuesta = false;
    while (true) {
        // Si ESTE hilo tambien estuvo frenado (PC congelada), los demas no
        // tuvieron tiempo de marcar: esta vuelta no se juzga a nadie.
        const ULONGLONG ahoraHb = RelojDespiertoMs();
        const bool heartbeatFrenado = ahoraHb - ultimaVuelta > 15000;
        ultimaVuelta = ahoraHb;
        if (UsuarioAutenticado && !AntiCheatActivo) {
            if (vueltasPing++ % 20 == 0) PingSesion();   // 20 x 3 s = cada 60 s
        }
        else vueltasPing = 0;
        if (AntiCheatActivo && UsuarioAutenticado) {
            if (DetectarDebugger()) ReaccionarDebugger(ws2s(NickActual), MyHWID);
            // Algun hilo de control congelado (suspendieron solo los escaneos)?
            std::string congelados = heartbeatFrenado ? std::string() : HilosCongelados();
            if (!congelados.empty()) {
                CortarProteccion("HILO_CONTROL_CONGELADO",
                    EvidenciaBase("HeartbeatThread (vigilancia de hilos propios)")
                    + "Hilos de control SUSPENDIDOS (segun Windows):\n" + congelados
                    + "Causas posibles: hilos suspendidos desde afuera (para escanear menos) o PC muy trabada\n"
                    + "Decision: SIN BAN. Se cerro el juego y se pidio reactivar\n",
                    L"Parte de la protecci\u00F3n dej\u00F3 de responder y se interrumpi\u00F3.\n"
                    L"Se cerr\u00F3 el juego por seguridad (no es un baneo).\n\nVolv\u00E9 a activar la protecci\u00F3n y abr\u00ED el CS de nuevo.");
                Sleep(5000); continue;
            }
            std::string msg2, challenge, tokenOut;
            // v10.1: scrim en servidor propio -> decir si el CS esta conectado ahi.
            // Lee la memoria del juego como mucho cada 30 s (no afecta los FPS).
            std::string extraHb;
            {
                std::string w = GetWatchServer();
                static std::string ultimoW; static ULONGLONG ultimaLectura = 0; static bool conectado = false;
                if (!w.empty()) {
                    ULONGLONG t = GetTickCount64();
                    if (w != ultimoW || t - ultimaLectura > 30000) {
                        ultimoW = w; ultimaLectura = t;
                        DWORD pidJ = GetGamePid();
                        conectado = pidJ != 0 && JuegoConectadoA(pidJ, w);
                    }
                    extraHb = ",\"watchServer\":\"" + JsonEscape(w) + "\",\"watchOk\":" + (conectado ? "true" : "false");
                }
                else { ultimoW.clear(); conectado = false; }
            }
            if (!PeticionAPI(NickActual, OBFA("/api/heartbeat"), msg2, challenge, tokenOut, extraHb)) {
                if (!DEBUG_MODE && t_apiContesto && msg2 == "SESION_INTERRUMPIDA") {
                    // La API corto la sesion (hubo > 20 s sin latidos): reactivar con token nuevo.
                    fallos = 0;
                    CortarProteccion(nullptr, "",
                        L"La protecci\u00F3n estuvo m\u00E1s de 20 segundos sin comunicarse con FORJAREX\n"
                        L"(launcher congelado o corte de internet) y la sesi\u00F3n se cort\u00F3.\n"
                        L"Se cerr\u00F3 el juego por seguridad (no es un baneo).\n\nVolv\u00E9 a activar la protecci\u00F3n y abr\u00ED el CS de nuevo.");
                }
                else if (!DEBUG_MODE && !t_apiContesto) {
                    ultimoSinRespuesta = true;
                    // v9.5: SIN RESPUESTA (API apagada / reiniciandose / sin
                    // internet): ya NO se cierra el juego. La proteccion sigue
                    // escaneando la PC y se reintenta cada 5 s; cuando FORJAREX
                    // vuelve, sigue todo solo. Mientras tanto el servidor de CS
                    // queda "SIN CONEXION" y nadie esta protegido ahi (no hace
                    // falta cerrar nada). Los reportes se guardan y se mandan despues.
                    fallos++;
                    if (fallos == MAX_FALLOS) { InterlockedExchange(&g_sinConexionAPI, 1); UiRefresh(); }
                }
                else if (!DEBUG_MODE) {
                    // La API CONTESTO que no (sesion invalida, cuenta baneada...):
                    // eso si corta la proteccion como antes.
                    fallos++;
                    if (fallos >= MAX_FALLOS) {
                        InterlockedExchange(&g_sinConexionAPI, 0);
                        CerrarJuegoSiExiste();
                        ForjMsg(hMainWnd, L"Sesi\u00F3n rechazada", L"FORJAREX rechaz\u00F3 tu sesi\u00F3n (por ejemplo, si iniciaste sesi\u00F3n en otra PC).\nLa protecci\u00F3n se desactiv\u00F3. Volv\u00E9 a activarla.", FM_ERR);
                        AntiCheatActivo = false; EscaneoPrevioCompletado = false; EstadoBoton = 0;
                        fallos = 0;
                        UiRefresh();
                    }
                }
            }
            else {
                fallos = 0; ultimoSinRespuesta = false;
                if (InterlockedExchange(&g_sinConexionAPI, 0)) UiRefresh();   // volvio la conexion
                if (!challenge.empty()) { UltimoDesafio = challenge; }
                FlushPendientes();
            }
        }
        else { fallos = 0; ultimoSinRespuesta = false; }
        // Latido cada 3 s (antes 5): si suspenden el launcher, el servidor lo
        // marca sin anti-cheat antes (la API corta a los 12 s sin latido).
        // Sin respuesta (lag de red): se reintenta mas rapido.
        Sleep(ultimoSinRespuesta ? 1500 : 3000);
    }
}

// ============================================================
//  BAN EN PARTIDA
// ============================================================
static void BanearEnPartida(Reporte r, const std::wstring& detallePlayer) {
    g_threatsBlocked++;
    CerrarJuegoSiExiste();
    ResetServerDetectado();
    if (r.fileHash.empty() && r.filePath.find_first_of(L"\\/") != std::wstring::npos)
        r.fileHash = HashArchivoCacheado(r.filePath);
    ReportBanToAPI(ws2s(NickActual), MyHWID, r);
    (void)detallePlayer;
    if (hMainWnd) ShowWindow(hMainWnd, SW_HIDE);
    MostrarAvisoBan();
    TerminarLauncher();
}

static const char* NombreConfianza(Confianza c) {
    switch (c) {
    case Confianza::SISTEMA_MS: return "Sistema (Microsoft)";
    case Confianza::FIRMADO: return "Firmado";
    case Confianza::SISTEMA_NO_VERIFICABLE: return "Carpeta de sistema, firma no verificable";
    default: return "NO confiable (sin firma valida)";
    }
}
static std::string Hex(DWORD_PTR v) { char b[32]; sprintf_s(b, sizeof(b), "0x%llX", (unsigned long long)v); return b; }

static std::string EvidenciaRegionMem(const ResultadoMemoria& m) {
    std::ostringstream o;
    o << "Region: " << Hex(m.base) << " | Tamano: " << m.size << " bytes | AllocBase: " << Hex(m.allocBase) << "\n";
    o << "Proteccion: " << ProteccionAStr(m.protect) << " | Tipo: " << TipoMemoriaAStr(m.type)
        << " | Ejecutable: " << (m.ejecutable ? "SI" : "no") << "\n";
    o << "Pertenece a: " << (m.enModulo ? ws2s(m.dllRutaCompleta) : std::string("ningun modulo cargado")) << "\n";
    o << "Offset del texto en la region: " << Hex(m.offset) << "\n";
    o << "Palabra: " << ws2s(m.palabra) << "\n";
    o << "Texto encontrado: \"" << m.contexto << "\"\n";
    if (!m.hashRegion.empty()) o << "SHA256 de la region (primer MB): " << ws2s(m.hashRegion) << "\n";
    return o.str();
}

// ============================================================
//  HILOS DE MONITOREO
// ============================================================
void MonitorLigeroThread(void* p) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    while (true) {
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) { Sleep(1000); continue; }
        if (DetectarDebugger()) ReaccionarDebugger(ws2s(NickActual), MyHWID);
        DWORD pid = GetGamePid();
        if (pid == 0) {
            EnterCriticalSection(&g_csGameProcess);
            if (g_hGameProcess) { CloseHandle(g_hGameProcess); g_hGameProcess = NULL; }
            LeaveCriticalSection(&g_csGameProcess);
            AntiCheatActivo = false;
            EscaneoPrevioCompletado = false;
            InterlockedExchange(&g_challengePending, 0);
            ResetServerDetectado();
            EstadoBoton = 0;
            UiRefresh();
        }
        Sleep(1500);
    }
}

void ScannerModulosThread(void* p) {
    // CPU baja, pero NO el modo "segundo plano" de Windows: ese baja el disco
    // al minimo y un DLL inyectado esperaba minutos detras de los demas.
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    std::wstring gameDir;
    std::set<std::pair<DWORD_PTR, std::wstring>> conocidos;
    DWORD pidConocido = 0;
    while (true) {
        WaitForSingleObject(EventoScanModulos(), 4000);   // cada 4 s, o ya si lo despiertan
        LatidoHilo(HC_MODULOS);
        const DWORD pidTemprano = (DWORD)g_pidJuegoTemprano;
        if ((!AntiCheatActivo || !EscaneoPrevioCompletado) && !pidTemprano) { conocidos.clear(); pidConocido = 0; continue; }
        DWORD pid = pidTemprano ? pidTemprano : GetGamePid(); if (pid == 0) continue;
        if (pid != pidConocido) { conocidos.clear(); pidConocido = pid; gameDir.clear(); }
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;
        // Ruta del .exe del juego segun el KERNEL (QueryFullProcessImageNameW),
        // no la que figura en la memoria del juego.
        std::wstring exeLow;
        {
            WCHAR szPath[MAX_PATH] = { 0 }; DWORD szN = MAX_PATH;
            if (QueryFullProcessImageNameW(hProc, 0, szPath, &szN)) {
                exeLow = NormalizarRutaModulo(szPath, false);
                if (gameDir.empty()) gameDir = exeLow.substr(0, exeLow.find_last_of(L"\\/"));
            }
        }
        BOOL wow = FALSE; IsWow64Process(hProc, &wow);
        HMODULE hMods[1024]; DWORD cb = 0;
        if (EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &cb, LIST_MODULES_ALL)) {
            unsigned total = (unsigned)(min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE));
            bool huboNuevos = false;
            // 1) Juntar SOLO los modulos nuevos (barato: ruta real, sin leer archivos)
            struct Nuevo { unsigned i; std::wstring modPath, rutaJuego, modLow; bool esReal, enWindows; };
            std::vector<Nuevo> nuevos;
            for (unsigned int i = 0; i < total; i++) {
                Nuevo n; n.i = i; n.esReal = false;
                n.modPath = RutaModulo(hProc, hMods[i], &n.rutaJuego, &n.esReal);
                if (n.modPath.empty()) continue;
                auto clave = std::make_pair((DWORD_PTR)hMods[i], n.modPath);
                if (conocidos.count(clave)) continue;
                conocidos.insert(clave);
                n.modLow = NormalizarRutaModulo(n.modPath, false);
                n.enWindows = n.modLow.compare(0, DirWindowsReal().size(), DirWindowsReal()) == 0;
                nuevos.push_back(n);
            }
            // 2) Lo que NO es de Windows primero: un DLL inyectado se revisa en
            //    el acto, no despues de los ~150 DLL de Windows y drivers.
            std::stable_sort(nuevos.begin(), nuevos.end(), [](const Nuevo& a, const Nuevo& b) { return !a.enWindows && b.enWindows; });
            huboNuevos = !nuevos.empty();
            for (const Nuevo& nv : nuevos) {
                const unsigned i = nv.i;
                const std::wstring& modPath = nv.modPath; const std::wstring& rutaJuego = nv.rutaJuego; const std::wstring& modLow = nv.modLow;
                const bool esReal = nv.esReal;
                bool enJuego = (!gameDir.empty() && modLow.compare(0, gameDir.size(), gameDir) == 0);
                // Unica excepcion: el .exe del juego en si (comparado por ruta
                // del kernel). Antes se salteaba cualquier ruta que CONTUVIERA
                // "hl.exe" (ej. C:\juego\hl.exe_cheat.dll).
                bool esExeJuego = !exeLow.empty() && modLow == exeLow;
                // Hash recalculado siempre (sin cache por fecha/tamano).
                std::wstring hash = HashArchivoFresco(modPath);
                Confianza conf = NivelConfianzaModulo(modPath, hash);
                std::wstring nombre = modPath.substr(modPath.find_last_of(L"\\/") + 1);
                bool permitido = HashPermitido(hash);
                if (esExeJuego && !permitido) esExeJuego = false;
                if (conf == Confianza::SISTEMA_NO_VERIFICABLE && !permitido)
                    ReportarSistemaNoVerificable(modPath, hash);
                // La ruta que dice el juego no coincide con el archivo real:
                // posible ruta falsificada. SOLO REPORTA.
                // En un juego de 32 bits, las DLL de 32 bits figuran como "System32" pero
                // estan en SysWOW64; las pocas de 64 bits (ntdll, wow64*) estan DE VERDAD
                // en System32. Coincide con cualquiera de las dos lecturas = no es falsa.
                if (esReal && !rutaJuego.empty() &&
                    NormalizarRutaModulo(rutaJuego, wow != FALSE) != modLow &&
                    NormalizarRutaModulo(rutaJuego, false) != modLow) {
                    Reporte rr;
                    rr.reason = "RUTA_MODULO_NO_COINCIDE"; rr.stage = "runtime-inject";
                    rr.fileName = nombre; rr.filePath = modPath; rr.fileHash = hash;
                    rr.evidence = EvidenciaBase("ScannerModulosThread (ruta del modulo)")
                        + "Ruta que reporta el juego: " + ws2s(rutaJuego) + "\n"
                        + "Ruta real (kernel): " + ws2s(modPath) + "\n"
                        + "Cargada en hl.exe @ " + Hex((DWORD_PTR)hMods[i]) + "\n"
                        + EvidenciaArchivo(modPath, hash);
                    ReportFileToAPI(ws2s(NickActual), MyHWID, rr);
                }

                // 3) Decision rapida (sin leer el archivo entero): sin firma y sin
                //    hash aprobado = ban. El escaneo de palabras (lo mas lento) se
                //    hace solo si el modulo pasaria igual (firmado/aprobado/sistema),
                //    para agarrar cheats firmados o aprobados por error.
                const char* motivo = nullptr; std::wstring aviso;
                ResultadoEscaneo res;
                if (HashProhibido(hash)) {   // cheat conocido (lista cargada por el owner)
                    motivo = "CHEAT_HASH";
                    aviso = L"Cheat conocido detectado:\n" + nombre;
                }
                else if (conf == Confianza::NO_CONFIABLE && enJuego && !esExeJuego && !permitido) {
                    motivo = "ARCHIVO_MODIFICADO";
                    aviso = L"Archivo del juego modificado o no autorizado:\n" + nombre;
                }
                else if (conf == Confianza::NO_CONFIABLE && !enJuego && !permitido) {
                    motivo = "INYECCION_DLL";
                    aviso = L"DLL inyectada en el proceso del juego:\n" + nombre;
                }
                if (!motivo) {
                    // Palabras prohibidas en TODOS los modulos que pasan, sin excepcion
                    res = EscanearStringsCacheado(modPath, hash);
                    if (res.encontrado) {
                        motivo = "CHEAT_STRING";
                        aviso = L"M\u00F3dulo con firma de cheat detectado:\n" + nombre;
                    }
                }
                if (motivo) {
                    Reporte r;
                    r.reason = motivo;
                    r.fileName = nombre; r.filePath = modPath; r.fileHash = hash;
                    if (res.encontrado) r.word = res.palabra;
                    MODULEINFO mi = { 0 };
                    GetModuleInformation(hProc, hMods[i], &mi, sizeof(mi));
                    r.evidence = EvidenciaBase("ScannerModulosThread (DLLs cargadas en hl.exe)")
                        + EvidenciaArchivo(modPath, hash)
                        + "Cargada en hl.exe @ " + Hex((DWORD_PTR)mi.lpBaseOfDll) + " | Tamano en memoria: " + std::to_string(mi.SizeOfImage) + " bytes\n"
                        + "Confianza: " + NombreConfianza(conf) + " | Dentro de la carpeta del juego: " + (enJuego ? "SI" : "no") + "\n"
                        + "En lista de hashes permitidos: " + (permitido ? "SI" : "no") + "\n"
                        + (res.encontrado ? "Palabra de cheat en el archivo: " + ws2s(res.palabra) + "\n" : "")
                        + "Modulos cargados en hl.exe: " + std::to_string(total) + "\n";
                    CloseHandle(hProc);
                    BanearEnPartida(r, aviso);
                }
            }
            (void)huboNuevos;
            g_scansTotal++;
            SetLastScanTime(GetTimeStr());
        }
        CloseHandle(hProc);
    }
}

void ManualMapThread(void* p) {
    ModoSegundoPlano();
    static std::unordered_set<std::wstring> regionesReportadas;
    while (true) {
        Sleep(25000); LatidoHilo(HC_MANUALMAP);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) continue;
        DWORD pid = GetGamePid(); if (pid == 0) continue;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;
        for (const auto& reg : DetectarManualMap(hProc)) {
            wchar_t ub[96]; swprintf(ub, 96, L"hl.exe @ 0x%p (%llu bytes)", (void*)reg.base, (unsigned long long)reg.size);
            MEMORY_BASIC_INFORMATION mbi = { 0 };
            VirtualQueryEx(hProc, (LPCVOID)reg.base, &mbi, sizeof(mbi));
            std::string ev = EvidenciaBase("ManualMapThread (codigo ejecutable sin modulo)")
                + "Region: " + Hex(reg.base) + " | Tamano: " + std::to_string(reg.size) + " bytes | AllocBase: " + Hex((DWORD_PTR)mbi.AllocationBase) + "\n"
                + "Proteccion: " + ProteccionAStr(mbi.Protect) + " | Tipo: " + TipoMemoriaAStr(mbi.Type) + "\n"
                + "Cabecera PE (MZ/PE): " + (reg.cabeceraPE ? "SI" : "no") + "\n"
                + (reg.palabra.empty() ? "" : "Palabra: " + ws2s(reg.palabra) + "\n")
                + "SHA256 de la region (hasta 4 MB): " + ws2s(reg.hash) + "\n";
            Reporte r;
            r.filePath = ub; r.fileHash = reg.hash; r.word = reg.palabra; r.evidence = ev;
            if (!reg.palabra.empty()) {
                r.reason = "MANUAL_MAP";
                r.fileName = L"C\u00F3digo sin m\u00F3dulo (" + reg.palabra + L")";
                CloseHandle(hProc);
                BanearEnPartida(r, L"C\u00F3digo inyectado en el juego sin m\u00F3dulo asociado.\nRegi\u00F3n: " + std::wstring(ub));
            }
            std::wstring clave = std::wstring(ub) + L"|" + reg.hash;
            if (regionesReportadas.count(clave)) continue;
            regionesReportadas.insert(clave);
            r.reason = reg.cabeceraPE ? "MANUAL_MAP_PE_SOSPECHOSO" : "CODIGO_PRIVADO_SOSPECHOSO";
            r.stage = "runtime-memory";
            r.fileName = reg.cabeceraPE ? L"C\u00F3digo sin m\u00F3dulo con cabecera PE" : L"C\u00F3digo sin m\u00F3dulo";
            ReportFileToAPI(ws2s(NickActual), MyHWID, r);
        }
        CloseHandle(hProc);
    }
}

void MemoriaThread(void* p) {
    ModoSegundoPlano();
    std::unordered_set<std::string> reportados;
    while (true) {
        Sleep(60000); LatidoHilo(HC_MEMORIA);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) { reportados.clear(); continue; }
        DWORD pid = GetGamePid(); if (pid == 0) { reportados.clear(); continue; }
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;
        ResultadoMemoria m = EscanearMemoriaProceso(hProc);
        if (!m.encontrado) { CloseHandle(hProc); continue; }

        bool banear = false;
        std::wstring hashModulo;
        Confianza confMod = Confianza::NO_CONFIABLE;
        if (m.enModulo && !m.dllRutaCompleta.empty()) {
            hashModulo = HashArchivoFresco(m.dllRutaCompleta);   // sin cache: modulo cargado en el juego
            confMod = NivelConfianzaModulo(m.dllRutaCompleta, hashModulo);
        }
        if (m.ejecutable && !m.enModulo) banear = true;
        else if (m.ejecutable && m.enModulo && confMod == Confianza::NO_CONFIABLE &&
            !HashPermitido(hashModulo)) banear = true;

        wchar_t ub[160];
        swprintf(ub, 160, L"hl.exe @ 0x%p (%s)", (void*)m.base, m.enModulo ? m.dllNombre.c_str() : L"sin m\u00F3dulo");

        Reporte r;
        r.word = m.palabra;
        r.filePath = m.enModulo && !m.dllRutaCompleta.empty() ? m.dllRutaCompleta : std::wstring(ub);
        r.fileHash = !hashModulo.empty() ? hashModulo : m.hashRegion;
        r.evidence = EvidenciaBase("MemoriaThread (RAM de hl.exe)") + EvidenciaRegionMem(m)
            + (m.enModulo ? std::string("Confianza del modulo: ") + NombreConfianza(confMod) + "\n" + EvidenciaArchivo(m.dllRutaCompleta, hashModulo) : std::string(""))
            + "Decision: " + (banear ? "BAN (codigo ejecutable)" : "SIN BAN (revisar: puede ser chat, consola o nombre de jugador)") + "\n";

        if (banear) {
            r.reason = "MEMORIA_SOSPECHOSA";
            r.fileName = m.enModulo ? m.dllNombre : (L"C\u00F3digo en memoria (" + m.palabra + L")");
            CloseHandle(hProc);
            BanearEnPartida(r, L"Cheat detectado en la memoria del juego:\n" + std::wstring(ub));
        }
        std::string clave = ws2s(m.palabra) + "|" + m.contexto;
        if (!reportados.count(clave) && reportados.size() < 20) {
            reportados.insert(clave);
            r.reason = m.ejecutable ? "MEMORIA_CODIGO_REVISAR" : "MEMORIA_TEXTO_SOSPECHOSO";
            r.stage = "runtime-memory";
            r.fileName = L"Texto en memoria de hl.exe: \"" + m.palabra + L"\"";
            ReportFileToAPI(ws2s(NickActual), MyHWID, r);
        }
        CloseHandle(hProc);
    }
}

// ============================================================
//  ANALISIS DE HILOS DE hl.exe
// ============================================================
// Cada 10 s se listan los hilos de hl.exe y, SOLO para los nuevos, se mira
// en que direccion empezaron a ejecutar (Win32StartAddress):
//  - Memoria privada sin archivo  -> HILO_SIN_MODULO (manual map / shellcode)
//  - LoadLibrary* / LdrLoadDll    -> HILO_LOADLIBRARY (CreateRemoteThread clasico;
//                                    la DLL igual pasa por ScannerModulosThread)
//  - Imagen que NO figura en la lista de modulos -> HILO_MODULO_OCULTO
//                                    (DLL que se borro de la lista para esconderse)
// FASE 1: SOLO REPORTA (no banea). Costo: una foto de hilos cada 10 s y
// un par de lecturas por cada hilo NUEVO (CS 1.6 casi no crea hilos).
typedef LONG(NTAPI* NtQIT_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

// Lee la tabla de exports de un modulo de hl.exe (PE32 o PE32+) y guarda la
// direccion de las funciones pedidas. Una sola lectura de la tabla.
static void ExportsRemotos(HANDLE hProc, DWORD_PTR base, const char* const* nombres, size_t n,
    std::map<DWORD_PTR, std::string>& out) {
    IMAGE_DOS_HEADER dos = { 0 }; SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)base, &dos, sizeof(dos), &rd) || dos.e_magic != IMAGE_DOS_SIGNATURE) return;
    BYTE nt[sizeof(IMAGE_NT_HEADERS64)] = { 0 };
    if (!ReadProcessMemory(hProc, (LPCVOID)(base + dos.e_lfanew), nt, sizeof(nt), &rd)) return;
    if (*(DWORD*)nt != IMAGE_NT_SIGNATURE) return;
    WORD magic = *(WORD*)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    IMAGE_DATA_DIRECTORY dir = { 0 };
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) dir = ((IMAGE_NT_HEADERS32*)nt)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) dir = ((IMAGE_NT_HEADERS64*)nt)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    else return;
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY) || dir.Size > 4 * 1024 * 1024) return;
    std::vector<BYTE> e(dir.Size);
    if (!ReadProcessMemory(hProc, (LPCVOID)(base + dir.VirtualAddress), e.data(), e.size(), &rd) || rd < sizeof(IMAGE_EXPORT_DIRECTORY)) return;
    const IMAGE_EXPORT_DIRECTORY* ed = (const IMAGE_EXPORT_DIRECTORY*)e.data();
    auto enRango = [&](DWORD rva, size_t len) { return rva >= dir.VirtualAddress && (size_t)(rva - dir.VirtualAddress) + len <= rd; };
    auto ptr = [&](DWORD rva) { return e.data() + (rva - dir.VirtualAddress); };
    if (!enRango(ed->AddressOfNames, (size_t)ed->NumberOfNames * 4) ||
        !enRango(ed->AddressOfNameOrdinals, (size_t)ed->NumberOfNames * 2) ||
        !enRango(ed->AddressOfFunctions, (size_t)ed->NumberOfFunctions * 4)) return;
    const DWORD* names = (const DWORD*)ptr(ed->AddressOfNames);
    const WORD* ords = (const WORD*)ptr(ed->AddressOfNameOrdinals);
    const DWORD* funcs = (const DWORD*)ptr(ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (!enRango(names[i], 1)) continue;
        const char* nm = (const char*)ptr(names[i]);
        size_t maxLen = rd - (names[i] - dir.VirtualAddress);
        for (size_t k = 0; k < n; k++) {
            size_t L = strlen(nombres[k]);
            if (L + 1 <= maxLen && memcmp(nm, nombres[k], L + 1) == 0 && ords[i] < ed->NumberOfFunctions)
                out[base + funcs[ords[i]]] = nombres[k];
        }
    }
}

// Direcciones de las funciones "cargadoras" de DLL dentro de hl.exe
// (kernel32 / kernelbase / ntdll, de 32 y de 64 bits).
static void CargadoresDeDLL(HANDLE hProc, std::map<DWORD_PTR, std::string>& out) {
    static const char* const k32[] = { "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW" };
    static const char* const ntd[] = { "LdrLoadDll" };
    HMODULE hMods[1024]; DWORD cb = 0;
    if (!EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &cb, LIST_MODULES_ALL)) return;
    for (unsigned i = 0; i < min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE); i++) {
        std::wstring r = RutaModulo(hProc, hMods[i]);
        std::wstring nom = r.substr(r.find_last_of(L"\\/") + 1);
        std::transform(nom.begin(), nom.end(), nom.begin(), ::tolower);
        if (nom == L"kernel32.dll" || nom == L"kernelbase.dll") ExportsRemotos(hProc, (DWORD_PTR)hMods[i], k32, 4, out);
        else if (nom == L"ntdll.dll") ExportsRemotos(hProc, (DWORD_PTR)hMods[i], ntd, 1, out);
    }
}

static bool InicioDeHilo(DWORD tid, DWORD_PTR& inicio) {
    static NtQIT_t q = (NtQIT_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    if (!q) return false;
    HANDLE hT = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!hT) hT = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!hT) return false;
    PVOID addr = NULL;
    LONG st = q(hT, 9 /*ThreadQuerySetWin32StartAddress*/, &addr, sizeof(addr), NULL);
    CloseHandle(hT);
    if (st < 0) return false;
    inicio = (DWORD_PTR)addr;
    return true;
}

void HilosThread(void* p) {
    ModoSegundoPlano();
    std::unordered_set<DWORD> vistos;                 // TIDs ya analizados
    std::unordered_set<DWORD_PTR> regionesReportadas; // no repetir el mismo origen
    std::map<DWORD_PTR, std::string> cargadores;      // LoadLibrary* de esta instancia
    DWORD pidConocido = 0; int reportesSesion = 0;
    while (true) {
        Sleep(10000); LatidoHilo(HC_HILOS);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) { vistos.clear(); pidConocido = 0; continue; }
        DWORD pid = GetGamePid(); if (pid == 0) continue;
        if (pid != pidConocido) {
            vistos.clear(); regionesReportadas.clear(); cargadores.clear();
            pidConocido = pid; reportesSesion = 0;
        }
        // 1) Foto de hilos: solo los TIDs nuevos de hl.exe
        std::vector<DWORD> nuevos;
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnap == INVALID_HANDLE_VALUE) continue;
        THREADENTRY32 te = { 0 }; te.dwSize = sizeof(te);
        if (Thread32First(hSnap, &te)) {
            do {
                if (te.th32OwnerProcessID == pid && !vistos.count(te.th32ThreadID)) {
                    vistos.insert(te.th32ThreadID);
                    nuevos.push_back(te.th32ThreadID);
                }
            } while (Thread32Next(hSnap, &te));
        }
        CloseHandle(hSnap);
        if (nuevos.empty() || reportesSesion >= 30) continue;

        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;
        if (cargadores.empty()) CargadoresDeDLL(hProc, cargadores);
        // Bases de los modulos que el juego reconoce (solo si hay hilos nuevos)
        std::set<DWORD_PTR> basesModulos;
        {
            HMODULE hMods[1024]; DWORD cb = 0;
            if (EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &cb, LIST_MODULES_ALL))
                for (unsigned i = 0; i < min(cb, (DWORD)sizeof(hMods)) / sizeof(HMODULE); i++) basesModulos.insert((DWORD_PTR)hMods[i]);
        }
        for (DWORD tid : nuevos) {
            DWORD_PTR inicio = 0;
            if (!InicioDeHilo(tid, inicio) || inicio == 0) continue;
            MEMORY_BASIC_INFORMATION mbi = { 0 };
            if (!VirtualQueryEx(hProc, (LPCVOID)inicio, &mbi, sizeof(mbi))) continue;
            const char* motivo = nullptr; std::wstring nombre, ruta;
            std::string detalle;
            auto itLL = cargadores.find(inicio);
            if (itLL != cargadores.end()) {
                motivo = "HILO_LOADLIBRARY";
                nombre = L"Hilo remoto en " + std::wstring(itLL->second.begin(), itLL->second.end());
                detalle = "Funcion de inicio: " + itLL->second + " (inyeccion por CreateRemoteThread)\n";
            }
            else if (mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE) {
                motivo = "HILO_SIN_MODULO";
                nombre = L"Hilo en memoria sin m\u00F3dulo";
                // Cabecera PE al inicio de la reserva = DLL mapeada a mano
                std::vector<BYTE> cab(0x400); SIZE_T rd = 0;
                bool pe = ReadProcessMemory(hProc, mbi.AllocationBase, cab.data(), cab.size(), &rd) && rd == cab.size() && TieneCabeceraPE(cab);
                detalle = std::string("Cabecera PE en la reserva: ") + (pe ? "SI" : "no") + "\n";
            }
            else if (mbi.Type == MEM_IMAGE && !basesModulos.count((DWORD_PTR)mbi.AllocationBase)) {
                RutaRealDeImagen(hProc, mbi.AllocationBase, ruta);
                // Las DLL de 64 bits de Windows dentro de un proceso de 32 bits
                // (ntdll, wow64*) no figuran en la lista: no son "ocultas".
                if (!ruta.empty() && NivelConfianzaModulo(ruta, HashArchivoFresco(ruta)) == Confianza::SISTEMA_MS) continue;
                motivo = "HILO_MODULO_OCULTO";
                nombre = ruta.empty() ? std::wstring(L"Imagen oculta") : ruta.substr(ruta.find_last_of(L"\\/") + 1);
                detalle = "Imagen mapeada que NO figura en la lista de modulos del juego\n";
            }
            if (!motivo) continue;
            DWORD_PTR clave = itLL != cargadores.end() ? inicio : (DWORD_PTR)mbi.AllocationBase;
            if (regionesReportadas.count(clave)) continue;
            regionesReportadas.insert(clave);
            wchar_t ub[128];
            swprintf(ub, 128, L"hl.exe @ 0x%p (hilo %lu)", (void*)inicio, (unsigned long)tid);
            Reporte r;
            r.reason = motivo; r.stage = "runtime-inject";
            r.fileName = nombre; r.filePath = ruta.empty() ? std::wstring(ub) : ruta;
            if (!ruta.empty()) r.fileHash = HashArchivoFresco(ruta);
            r.evidence = EvidenciaBase("HilosThread (hilos nuevos de hl.exe)")
                + "Hilo: " + std::to_string(tid) + " | Inicio: " + Hex(inicio) + "\n"
                + "Region: " + Hex((DWORD_PTR)mbi.BaseAddress) + " | AllocBase: " + Hex((DWORD_PTR)mbi.AllocationBase)
                + " | Tamano: " + std::to_string(mbi.RegionSize) + " bytes\n"
                + "Proteccion: " + ProteccionAStr(mbi.Protect) + " | Tipo: " + TipoMemoriaAStr(mbi.Type) + "\n"
                + detalle
                + "Decision: SIN BAN (fase de prueba: revisar)\n";
            ReportFileToAPI(ws2s(NickActual), MyHWID, r);
            if (++reportesSesion >= 30) break;
        }
        CloseHandle(hProc);
    }
}

// ============================================================
//  DRIVERS VULNERABLES / DE CHEAT (System Trust)
// ============================================================
// Los cheats de kernel necesitan cargar su driver. Como Windows exige firma,
// usan drivers LEGITIMOS con fallas conocidas (o herramientas como Cheat
// Engine). Al activar y despues cada 5 min se listan los drivers cargados:
//  - DRIVER_CHEAT: drivers que casi solo se usan para cheats/mapear drivers.
//  - DRIVER_VULNERABLE: drivers con fallas conocidas que TAMBIEN instalan
//    programas normales (MSI Afterburner, RGB, monitores de temperatura).
//  - DRIVER_RUTA_SOSPECHOSA: cualquier driver cargado desde Usuarios, Temp o
//    Descargas (los legitimos viven en Windows o Archivos de programa).
//    Esta senal NO depende del nombre.
// SOLO REPORTA (no banea): suma al riesgo de la API. Costo: una lista de
// ~200 nombres cada 5 minutos.
// Limite honesto: kdmapper descarga su driver apenas termina; si se usa
// ANTES de abrir el launcher, ya no esta cargado y no se ve.
struct DriverConocido { const wchar_t* nombre; bool cheat; const char* que; };
static const DriverConocido g_driversConocidos[] = {
    // Casi exclusivos de cheats / mapeo de drivers
    { L"dbk64.sys", true, "Cheat Engine (driver del kernel)" },
    { L"dbk32.sys", true, "Cheat Engine (driver del kernel)" },
    { L"iqvw64e.sys", true, "Intel NAL: lo usa kdmapper para cargar drivers sin firma" },
    { L"capcom.sys", true, "Capcom: ejecuta codigo en el kernel" },
    { L"blackbonedrv10.sys", true, "BlackBone: inyeccion desde el kernel" },
    { L"blackbone.sys", true, "BlackBone: inyeccion desde el kernel" },
    // Vulnerables que tambien instalan programas comunes
    { L"rtcore64.sys", false, "MSI Afterburner / RivaTuner" },
    { L"gdrv.sys", false, "Gigabyte (herramientas de placa/RGB)" },
    { L"winring0x64.sys", false, "WinRing0 (control de ventiladores, RGB)" },
    { L"winring0.sys", false, "WinRing0 (control de ventiladores, RGB)" },
    { L"dbutil_2_3.sys", false, "Dell BIOS Utility" },
    { L"atillk64.sys", false, "ATI/AMD (utilidad vieja)" },
    { L"asio64.sys", false, "ASUS AI Suite" },
    { L"asio.sys", false, "ASUS AI Suite" },
    { L"ntiolib_x64.sys", false, "MSI (utilidades de placa)" },
    { L"eneio64.sys", false, "ENE (RGB)" },
    { L"inpoutx64.sys", false, "InpOut (acceso directo a hardware)" },
    { L"phymemx64.sys", false, "Acceso a memoria fisica" },
    { L"mhyprot2.sys", false, "Anti-cheat de Genshin (abusado para matar procesos)" },
    { L"kprocesshacker.sys", false, "Process Hacker (herramienta de sistema)" },
    { L"procexp152.sys", false, "Process Explorer (Sysinternals)" },
};

static std::wstring RutaDriverLegible(const std::wstring& r) {
    std::wstring x = r, low = r;
    std::transform(low.begin(), low.end(), low.begin(), ::tolower);
    if (low.rfind(L"\\systemroot\\", 0) == 0) {
        wchar_t win[MAX_PATH] = { 0 }; GetWindowsDirectoryW(win, MAX_PATH);
        x = std::wstring(win) + x.substr(11);
    }
    else if (low.rfind(L"\\??\\", 0) == 0) x = x.substr(4);
    else if (low.rfind(L"system32\\", 0) == 0) {
        wchar_t win[MAX_PATH] = { 0 }; GetWindowsDirectoryW(win, MAX_PATH);
        x = std::wstring(win) + L"\\" + x;
    }
    return x;
}

void DriversThread(void* p) {
    ModoSegundoPlano();
    std::unordered_set<std::wstring> reportados;   // por sesion del launcher
    DWORD ultimo = 0;
    while (true) {
        Sleep(5000);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) { ultimo = 0; continue; }
        if (ultimo != 0 && GetTickCount() - ultimo < 5 * 60 * 1000) continue;
        ultimo = GetTickCount(); if (!ultimo) ultimo = 1;
        LPVOID bases[1024]; DWORD cb = 0;
        if (!EnumDeviceDrivers(bases, sizeof(bases), &cb)) continue;
        unsigned total = (unsigned)(min(cb, (DWORD)sizeof(bases)) / sizeof(LPVOID));
        for (unsigned i = 0; i < total; i++) {
            if (!bases[i]) continue;   // sin permisos para ver la direccion
            wchar_t nom[MAX_PATH] = { 0 }, ruta[MAX_PATH] = { 0 };
            if (!GetDeviceDriverBaseNameW(bases[i], nom, MAX_PATH)) continue;
            GetDeviceDriverFileNameW(bases[i], ruta, MAX_PATH);
            std::wstring n = nom; std::transform(n.begin(), n.end(), n.begin(), ::tolower);
            std::wstring rl = RutaDriverLegible(ruta);
            std::wstring rlow = rl; std::transform(rlow.begin(), rlow.end(), rlow.begin(), ::tolower);
            const char* motivo = nullptr; std::string que;
            for (const auto& d : g_driversConocidos)
                if (n == d.nombre) { motivo = d.cheat ? "DRIVER_CHEAT" : "DRIVER_VULNERABLE"; que = d.que; break; }
            if (!motivo && (rlow.find(L"\\users\\") != std::wstring::npos || rlow.find(L"\\temp\\") != std::wstring::npos ||
                rlow.find(L"\\downloads\\") != std::wstring::npos || rlow.find(L"\\descargas\\") != std::wstring::npos)) {
                motivo = "DRIVER_RUTA_SOSPECHOSA"; que = "Driver cargado desde una carpeta de usuario/temporal";
            }
            if (!motivo) continue;
            std::wstring clave = n + L"|" + rlow;
            if (reportados.count(clave)) continue;
            reportados.insert(clave);
            std::wstring hash = HashArchivoFresco(rl);
            Reporte r;
            r.reason = motivo; r.stage = "runtime-file";
            r.fileName = nom; r.filePath = rl; r.fileHash = hash;
            r.evidence = EvidenciaBase("DriversThread (drivers cargados en Windows)")
                + "Driver: " + ws2s(nom) + " | " + que + "\n"
                + "Ruta: " + ws2s(rl) + "\n"
                + "Direccion en el kernel: " + Hex((DWORD_PTR)bases[i]) + "\n"
                + EvidenciaArchivo(rl, hash)
                + "Decision: SIN BAN (senal de confianza del sistema: revisar)\n";
            ReportFileToAPI(ws2s(NickActual), MyHWID, r);
        }
    }
}

// ============================================================
//  PROCESS INTELLIGENCE (procesos externos que tocan el juego)
// ============================================================
// Los cheats EXTERNOS no se inyectan en hl.exe: leen/escriben su memoria
// desde otro programa y dibujan el ESP con una ventana transparente encima
// del juego. Cada 30 s (todo en segundo plano, SOLO REPORTA):
//  - OVERLAY_SOBRE_JUEGO: ventana transparente/siempre-visible de otro
//    programa que tapa al menos la mitad del juego.
//  - HANDLE_ESCRITURA_JUEGO / HANDLE_LECTURA_JUEGO: otro programa tiene
//    abierto hl.exe con permiso de escribir / leer su memoria (cada 60 s).
//  - PADRE_SOSPECHOSO / PADRE_CERRADO: quien abrio hl.exe (una vez).
// Programas firmados (Windows, Steam, Discord, NVIDIA, OBS, antivirus) o
// aprobados por hash NO se reportan.
static std::wstring ImagenDeProceso(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t ruta[MAX_PATH] = { 0 }; DWORD n = MAX_PATH;
    std::wstring r = QueryFullProcessImageNameW(h, 0, ruta, &n) ? ruta : L"";
    CloseHandle(h);
    return r;
}
// true = programa confiable (firmado, aprobado o el propio launcher)
static bool ProgramaConfiable(const std::wstring& ruta, std::wstring& hash, Confianza& conf) {
    hash.clear(); conf = Confianza::NO_CONFIABLE;
    if (ruta.empty()) return false;
    hash = HashArchivoCacheado(ruta);
    if (EsElLauncherMismo(hash) || HashPermitido(hash)) return true;
    conf = NivelConfianzaModulo(ruta, hash);
    return conf == Confianza::SISTEMA_MS || conf == Confianza::FIRMADO;
}
static void ReportarProcesoExterno(const char* motivo, DWORD pid, const std::wstring& ruta, const std::wstring& hash,
    Confianza conf, const std::string& detalle) {
    std::wstring nombre = ruta.empty() ? (L"PID " + std::to_wstring(pid)) : ruta.substr(ruta.find_last_of(L"\\/") + 1);
    Reporte r;
    r.reason = motivo; r.stage = "runtime-inject";
    r.fileName = nombre; r.filePath = ruta.empty() ? std::wstring(L"(no se pudo leer la ruta)") : ruta; r.fileHash = hash;
    r.evidence = EvidenciaBase("ProcesoIntelThread (programas externos al juego)")
        + "Proceso: " + ws2s(nombre) + " | PID " + std::to_string(pid) + "\n"
        + detalle
        + "Confianza del programa: " + NombreConfianza(conf) + "\n"
        + (ruta.empty() ? std::string("") : EvidenciaArchivo(ruta, hash))
        + "Decision: SIN BAN (fase de prueba: revisar)\n";
    ReportFileToAPI(ws2s(NickActual), MyHWID, r);
}

// --- Ventanas encima del juego ---
struct CtxOverlay { DWORD pidJuego, pidPropio; RECT rj; std::vector<std::pair<HWND, DWORD>> v; };
static BOOL CALLBACK EnumOverlays(HWND h, LPARAM lp) {
    CtxOverlay* c = (CtxOverlay*)lp;
    if (!IsWindowVisible(h)) return TRUE;
    DWORD wpid = 0; GetWindowThreadProcessId(h, &wpid);
    if (!wpid || wpid == c->pidJuego || wpid == c->pidPropio) return TRUE;
    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    if (!(ex & WS_EX_TOPMOST) || !(ex & (WS_EX_LAYERED | WS_EX_TRANSPARENT))) return TRUE;
    RECT r, in;
    if (!GetWindowRect(h, &r) || !IntersectRect(&in, &r, &c->rj)) return TRUE;
    long long ai = (long long)(in.right - in.left) * (in.bottom - in.top);
    long long aj = (long long)(c->rj.right - c->rj.left) * (c->rj.bottom - c->rj.top);
    if (aj <= 0 || ai * 2 < aj) return TRUE;     // tapa menos de la mitad del juego
    if (c->v.size() < 16) c->v.push_back({ h, wpid });
    return TRUE;
}

// --- Accesos abiertos a hl.exe (tabla de handles del sistema) ---
typedef struct {
    PVOID Object; ULONG_PTR UniqueProcessId; ULONG_PTR HandleValue; ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex; USHORT ObjectTypeIndex; ULONG HandleAttributes; ULONG Reserved;
} FORJ_HANDLE_EX;
typedef struct { ULONG_PTR NumberOfHandles; ULONG_PTR Reserved; FORJ_HANDLE_EX Handles[1]; } FORJ_HANDLES_EX;

static void HabilitarSeDebug() {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp = { 0 }; tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(tok);
}
// Devuelve (pid -> permisos sumados) de los procesos con hl.exe abierto.
// false = Windows no permite verlo (se saltea sin reportar).
static bool AccesosAlJuego(HANDLE hJuego, DWORD pidJuego, std::map<DWORD, ULONG>& out) {
    typedef LONG(NTAPI* NtQSI)(ULONG, PVOID, ULONG, PULONG);
    static NtQSI q = (NtQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    static std::vector<BYTE> buf(4 * 1024 * 1024);   // se reutiliza (no pide memoria cada vez)
    if (!q) return false;
    LONG st = -1; ULONG len = 0;
    for (int i = 0; i < 4; i++) {
        st = q(64 /*SystemExtendedHandleInformation*/, buf.data(), (ULONG)buf.size(), &len);
        if (st != (LONG)0xC0000004) break;           // STATUS_INFO_LENGTH_MISMATCH
        size_t nuevo = max((size_t)len + 1024 * 1024, buf.size() * 2);
        if (nuevo > 64 * 1024 * 1024) return false;
        buf.resize(nuevo);
    }
    if (st < 0) return false;
    const FORJ_HANDLES_EX* t = (const FORJ_HANDLES_EX*)buf.data();
    size_t cap = (buf.size() - offsetof(FORJ_HANDLES_EX, Handles)) / sizeof(FORJ_HANDLE_EX);
    size_t n = min((size_t)t->NumberOfHandles, cap);
    const DWORD yo = GetCurrentProcessId();
    PVOID obj = NULL;
    for (size_t i = 0; i < n; i++)
        if (t->Handles[i].UniqueProcessId == yo && t->Handles[i].HandleValue == (ULONG_PTR)hJuego) { obj = t->Handles[i].Object; break; }
    if (!obj) return false;
    for (size_t i = 0; i < n; i++) {
        const FORJ_HANDLE_EX& e = t->Handles[i];
        if (e.Object != obj) continue;
        DWORD pid = (DWORD)e.UniqueProcessId;
        if (pid == yo || pid == pidJuego || pid == 0 || pid == 4) continue;
        out[pid] |= e.GrantedAccess;
    }
    return true;
}

// --- Maquina virtual (System Trust) ---
// Hyper-V propio de Windows ("Microsoft Hv", lo usa la Integridad de memoria
// / VBS en PCs normales) NO cuenta como maquina virtual.
static std::string HipervisorDeVM() {
    int r[4] = { 0 };
    __cpuid(r, 1);
    if (!(r[2] & (1 << 31))) return "";
    __cpuid(r, 0x40000000);
    char v[13] = { 0 };
    memcpy(v, &r[1], 4); memcpy(v + 4, &r[2], 4); memcpy(v + 8, &r[3], 4);
    std::string s = v;
    static const char* const vms[] = { "VMwareVMware", "VBoxVBoxVBox", "KVMKVMKVM", "XenVMMXenVMM", "prl hyperv", "TCGTCGTCGTCG", "bhyve bhyve", "QNXQVMBSQG", "ACRNACRNACRN" };
    for (const char* x : vms) if (s.find(x) != std::string::npos) return s;
    return "";
}

void ProcesoIntelThread(void* p) {
    ModoSegundoPlano();
    HabilitarSeDebug();   // el launcher ya corre como administrador
    std::set<std::wstring> reportados;
    DWORD pidConocido = 0; int vuelta = 0; bool vmRevisada = false;
    while (true) {
        Sleep(30000); LatidoHilo(HC_PROCESOS);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) { pidConocido = 0; vmRevisada = false; continue; }
        DWORD pid = GetGamePid(); if (pid == 0) continue;
        const bool nuevoJuego = (pid != pidConocido);
        if (nuevoJuego) { pidConocido = pid; reportados.clear(); vuelta = 0; }
        vuelta++;
        const DWORD yo = GetCurrentProcessId();
        auto yaReportado = [&](const char* m, DWORD p2, const std::wstring& h) {
            std::wstring k = std::wstring(m, m + strlen(m)) + L"|" + std::to_wstring(p2) + L"|" + h;
            if (reportados.count(k)) return true;
            reportados.insert(k); return false;
        };

        // 0) Maquina virtual: una vez por activacion
        if (!vmRevisada) {
            vmRevisada = true;
            std::string hv = HipervisorDeVM();
            if (!hv.empty()) {
                Reporte r;
                r.reason = "MAQUINA_VIRTUAL"; r.stage = "pre";
                r.fileName = L"Maquina virtual"; r.filePath = L"-";
                r.evidence = EvidenciaBase("ProcesoIntelThread (entorno)") + "Hipervisor detectado (CPUID): " + hv + "\nDecision: SIN BAN (senal de confianza del sistema)\n";
                ReportFileToAPI(ws2s(NickActual), MyHWID, r);
            }
        }

        // 1) Quien abrio hl.exe: una vez por juego
        if (nuevoJuego) {
            DWORD ppid = 0;
            HANDLE hs = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hs != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W pe = { 0 }; pe.dwSize = sizeof(pe);
                if (Process32FirstW(hs, &pe)) do { if (pe.th32ProcessID == pid) { ppid = pe.th32ParentProcessID; break; } } while (Process32NextW(hs, &pe));
                CloseHandle(hs);
            }
            if (ppid && ppid != yo) {
                // El padre tiene que haber nacido ANTES que el juego (si no, el PID se reutilizo)
                bool vivo = false;
                HANDLE hP = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid), hJ = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (hP && hJ) {
                    FILETIME c1, e1, k1, u1, c2, e2, k2, u2;
                    if (GetProcessTimes(hP, &c1, &e1, &k1, &u1) && GetProcessTimes(hJ, &c2, &e2, &k2, &u2))
                        vivo = CompareFileTime(&c1, &c2) <= 0;
                }
                if (hP) CloseHandle(hP);
                if (hJ) CloseHandle(hJ);
                std::wstring ruta = vivo ? ImagenDeProceso(ppid) : L"";
                std::wstring hash; Confianza conf;
                if (!vivo) {
                    if (!yaReportado("PADRE_CERRADO", ppid, L""))
                        ReportarProcesoExterno("PADRE_CERRADO", ppid, L"", L"", Confianza::NO_CONFIABLE,
                            "El programa que abrio hl.exe ya se cerro (tipico de un loader que abre el juego, inyecta y sale).\n");
                }
                else if (!ProgramaConfiable(ruta, hash, conf) && !yaReportado("PADRE_SOSPECHOSO", ppid, hash))
                    ReportarProcesoExterno("PADRE_SOSPECHOSO", ppid, ruta, hash, conf,
                        "Este programa abrio hl.exe (lo normal: el launcher, Steam o el Explorador de Windows).\n");
            }
        }

        // 2) Ventanas transparentes encima del juego (cada 30 s)
        HWND hJ = VentanaDelJuego(pid);
        if (hJ) {
            CtxOverlay c; c.pidJuego = pid; c.pidPropio = yo;
            if (GetWindowRect(hJ, &c.rj)) {
                EnumWindows(EnumOverlays, (LPARAM)&c);
                for (auto& w : c.v) {
                    std::wstring ruta = ImagenDeProceso(w.second), hash; Confianza conf;
                    if (ProgramaConfiable(ruta, hash, conf) || yaReportado("OVERLAY_SOBRE_JUEGO", w.second, hash)) continue;
                    wchar_t titulo[128] = { 0 }, clase[128] = { 0 };
                    GetWindowTextW(w.first, titulo, 128); GetClassNameW(w.first, clase, 128);
                    RECT r; GetWindowRect(w.first, &r);
                    ReportarProcesoExterno("OVERLAY_SOBRE_JUEGO", w.second, ruta, hash, conf,
                        "Ventana transparente y siempre visible encima del juego (asi dibujan los ESP externos)\n"
                        "Titulo: \"" + ws2s(titulo) + "\" | Clase: " + ws2s(clase) + "\n"
                        "Ventana: " + std::to_string(r.left) + "," + std::to_string(r.top) + " " + std::to_string(r.right - r.left) + "x" + std::to_string(r.bottom - r.top)
                        + " | Juego: " + std::to_string(c.rj.right - c.rj.left) + "x" + std::to_string(c.rj.bottom - c.rj.top) + "\n");
                }
            }
        }

        // 3) Programas con hl.exe abierto (cada 60 s)
        if (vuelta % 2 == 1) {
            HANDLE hJuego = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (hJuego) {
                std::map<DWORD, ULONG> accesos;
                if (AccesosAlJuego(hJuego, pid, accesos)) {
                    for (auto& a : accesos) {
                        const ULONG ESCRIBE = PROCESS_VM_WRITE | PROCESS_CREATE_THREAD;
                        const bool escribe = (a.second & ESCRIBE) != 0;
                        const bool lee = (a.second & PROCESS_VM_READ) != 0;
                        if (!escribe && !lee) continue;
                        std::wstring ruta = ImagenDeProceso(a.first), hash; Confianza conf;
                        if (ProgramaConfiable(ruta, hash, conf)) continue;
                        const char* m = escribe ? "HANDLE_ESCRITURA_JUEGO" : "HANDLE_LECTURA_JUEGO";
                        if (yaReportado(m, a.first, hash)) continue;
                        char perm[64]; sprintf_s(perm, sizeof(perm), "0x%08lX", (unsigned long)a.second);
                        ReportarProcesoExterno(m, a.first, ruta, hash, conf,
                            std::string("Tiene abierto hl.exe con permiso de ") + (escribe ? "ESCRIBIR memoria / crear hilos" : "LEER memoria")
                            + " (permisos " + perm + ")\n");
                    }
                }
                CloseHandle(hJuego);
            }
        }
    }
}

// ============================================================
//  CARGA DE DLLs EN TIEMPO REAL (ETW) - escucha desde ANTES de abrir el juego
// ============================================================
// Windows avisa (ETW, eventos del kernel "Image Load") cada vez que un proceso
// carga o descarga un DLL, con la ruta EN ESE MOMENTO y datos de la cabecera
// del archivo (fecha de compilacion, checksum, tamano). El launcher escucha
// desde que arranca: ve TODOS los DLL de hl.exe desde el primer milisegundo,
// incluso los que se cargan y descargan rapido.
//  - DLL_CARGADA_Y_DESCARGADA: un DLL NO confiable (sin firma y sin hash
//    aprobado, o con palabra de cheat) se cargo en hl.exe y despues se
//    descargo (tipico: parchea el juego y se va antes del escaneo).
//  - ARCHIVO_CAMBIADO_TRAS_CARGA: el archivo que esta HOY en la ruta desde
//    donde se cargo el DLL no es el mismo que se cargo (otra fecha de
//    compilacion / checksum / tamano): lo renombraron y pusieron el original.
// SOLO REPORTA (fase de prueba). Costo: solo eventos de carga de DLLs; los
// de otros procesos se descartan al instante.
static const wchar_t* ETW_SESION = L"ForjarexCargaDLL";
// GUID de la sesion (propio) y de la clase de eventos Image del kernel
static const GUID ETW_GUID_SESION = { 0x6b1f3a52, 0x9c4d, 0x4e7a, { 0x8f, 0x21, 0x3d, 0x5b, 0x7c, 0x90, 0xa4, 0x1e } };
static const GUID ETW_GUID_IMAGE = { 0x2cb15d1d, 0x5fc1, 0x11d2, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 } };

struct CargaDLL {
    ULONGLONG base = 0, tam = 0;
    std::wstring rutaNt, ruta;            // ruta al momento de cargar
    DWORD tds = 0, chk = 0;               // fecha de compilacion y checksum de la cabecera cargada
    ULONGLONG tCarga = 0, tDescarga = 0;  // GetTickCount64
    bool evaluada = false, confiable = true, enWindows = false;
    std::wstring hash, palabra; Confianza conf = Confianza::NO_CONFIABLE;
    bool repDescarga = false, repCambio = false;
    std::string motivoBan;                // ban decidido al cargar (se aplica si el juego esta protegido)
    std::wstring avisoBan;
};
static SRWLOCK g_lockCargas = SRWLOCK_INIT;
static std::map<DWORD, std::vector<CargaDLL>> g_cargas;   // solo PIDs de hl.exe
static HANDLE EventoCargas() { static HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL); return ev; }

static bool TerminaEnHlExe(const wchar_t* p, size_t n) {
    static const wchar_t suf[] = L"\\hl.exe";
    const size_t L = 7;
    return n >= L && _wcsnicmp(p + n - L, suf, L) == 0;
}
static VOID WINAPI EtwCallback(PEVENT_RECORD e) {
    if (!IsEqualGUID(e->EventHeader.ProviderId, ETW_GUID_IMAGE)) return;
    const UCHAR op = e->EventHeader.EventDescriptor.Opcode;   // 10 = carga, 2 = descarga
    if (op != 10 && op != 2) return;
    const bool p64 = !(e->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER);
    const size_t P = p64 ? 8 : 4;
    // Image_Load: ImageBase(P) ImageSize(P) ProcessId(4) ImageCheckSum(4) TimeDateStamp(4)
    //             Reserved0(4) DefaultBase(P) Reserved1..4(16) FileName(wstring)
    const size_t offNombre = 2 * P + 16 + P + 16;
    const BYTE* d = (const BYTE*)e->UserData; const size_t n = e->UserDataLength;
    if (!d || n < offNombre + 2) return;
    ULONGLONG base = p64 ? *(const ULONGLONG*)d : *(const DWORD*)d;
    ULONGLONG tam = p64 ? *(const ULONGLONG*)(d + P) : *(const DWORD*)(d + P);
    DWORD pid = *(const DWORD*)(d + 2 * P);
    DWORD chk = *(const DWORD*)(d + 2 * P + 4);
    DWORD tds = *(const DWORD*)(d + 2 * P + 8);
    const wchar_t* nom = (const wchar_t*)(d + offNombre);
    size_t maxCh = (n - offNombre) / 2, lenNom = 0;
    while (lenNom < maxCh && nom[lenNom]) lenNom++;
    if (lenNom == 0 || lenNom >= maxCh || nom[0] != L'\\') return;   // formato inesperado: se ignora
    AcquireSRWLockExclusive(&g_lockCargas);
    if (op == 10) {
        if (TerminaEnHlExe(nom, lenNom)) {
            // Proceso nuevo de hl.exe: su primer "DLL" es el propio .exe
            auto& v = g_cargas[pid]; v.clear();
            if (g_cargas.size() > 8) { for (auto it = g_cargas.begin(); it != g_cargas.end();) { if (it->first != pid) it = g_cargas.erase(it); else ++it; } }
        }
        auto it = g_cargas.find(pid);
        if (it != g_cargas.end() && it->second.size() < 1000) {
            CargaDLL c; c.base = base; c.tam = tam; c.rutaNt.assign(nom, lenNom); c.tds = tds; c.chk = chk; c.tCarga = GetTickCount64();
            it->second.push_back(c);
            SetEvent(EventoCargas());
            SetEvent(EventoScanModulos());   // el escaneo de modulos tambien mira YA
        }
    }
    else {
        auto it = g_cargas.find(pid);
        if (it != g_cargas.end()) {
            for (auto& c : it->second) if (c.base == base && c.tDescarga == 0) { c.tDescarga = GetTickCount64(); SetEvent(EventoCargas()); break; }
        }
    }
    ReleaseSRWLockExclusive(&g_lockCargas);
}

static std::vector<BYTE> PropsSesionEtw() {
    size_t tam = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(ETW_SESION) + 1) * sizeof(wchar_t);
    std::vector<BYTE> b(tam, 0);
    EVENT_TRACE_PROPERTIES* p = (EVENT_TRACE_PROPERTIES*)b.data();
    p->Wnode.BufferSize = (ULONG)tam;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    return b;
}
void DetenerSesionEtw() {
    std::vector<BYTE> b = PropsSesionEtw();
    ControlTraceW(0, ETW_SESION, (EVENT_TRACE_PROPERTIES*)b.data(), EVENT_TRACE_CONTROL_STOP);
}
static volatile LONG g_etwApagadoPropio = 0;   // la detuvo el launcher al cerrarse (no es ataque)
void ApagarEtwAlSalir() { InterlockedExchange(&g_etwApagadoPropio, 1); DetenerSesionEtw(); }
// Hilo que recibe los eventos (ProcessTrace bloquea mientras la sesion vive).
// Si alguien DETIENE la sesion (con permisos de admin se puede), ProcessTrace
// vuelve: con la proteccion activa se reporta ETW_DETENIDO y se reinicia.
static bool IniciarSesionEtw() {
    DetenerSesionEtw();   // por si quedo una sesion de un launcher que se cerro mal
    std::vector<BYTE> b = PropsSesionEtw();
    EVENT_TRACE_PROPERTIES* pr = (EVENT_TRACE_PROPERTIES*)b.data();
    pr->Wnode.Guid = ETW_GUID_SESION;
    pr->Wnode.ClientContext = 1;                 // reloj QPC
    pr->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pr->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;   // sesion propia (Windows 8+), no pisa la de otros programas
    pr->EnableFlags = EVENT_TRACE_FLAG_IMAGE_LOAD;
    pr->FlushTimer = 1; pr->BufferSize = 64; pr->MinimumBuffers = 4; pr->MaximumBuffers = 16;
    TRACEHANDLE ses = 0;
    return StartTraceW(&ses, ETW_SESION, pr) == ERROR_SUCCESS;
}
void EtwCargasThread(void* p) {
    int fallosInicio = 0;
    while (true) {
        if (!IniciarSesionEtw()) {
            // Sin ETW (Windows viejo, sin permisos): siguen los demas controles.
            if (++fallosInicio >= 3) return;
            Sleep(30000); continue;
        }
        fallosInicio = 0;
        EVENT_TRACE_LOGFILEW lf = { 0 };
        lf.LoggerName = (LPWSTR)ETW_SESION;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = EtwCallback;
        TRACEHANDLE h = OpenTraceW(&lf);
        if (h == (TRACEHANDLE)INVALID_HANDLE_VALUE) { DetenerSesionEtw(); Sleep(30000); continue; }
        const ULONGLONG desde = GetTickCount64();
        ProcessTrace(&h, 1, NULL, NULL);   // bloquea hasta que la sesion se detiene
        CloseTrace(h);
        if (g_etwApagadoPropio) return;   // el launcher se esta cerrando
        if (AntiCheatActivo) {
            Reporte r;
            r.reason = "ETW_DETENIDO"; r.stage = "runtime-file";
            r.fileName = L"Sesion de eventos de carga de DLL"; r.filePath = ETW_SESION;
            r.evidence = EvidenciaBase("EtwCargasThread")
                + "La sesion de eventos de Windows que vigila las cargas de DLL se detuvo desde afuera con la proteccion activa\n"
                + "Estuvo activa: " + std::to_string((unsigned long long)((GetTickCount64() - desde) / 1000)) + " s\n"
                + "Decision: SIN BAN (se reinicio la vigilancia)\n";
            ReportFileToAPI(ws2s(NickActual), MyHWID, r);
        }
        Sleep(1000);
    }
}

// Cabecera PE del archivo en disco (fecha de compilacion, checksum, tamano en memoria)
static bool CabeceraPEArchivo(const std::wstring& ruta, DWORD& tds, DWORD& chk, DWORD& tamImg) {
    HANDLE f = CreateFileW(ruta.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    std::vector<BYTE> b(4096); DWORD rd = 0;
    BOOL ok = ReadFile(f, b.data(), (DWORD)b.size(), &rd, NULL);
    CloseHandle(f);
    if (!ok || rd < sizeof(IMAGE_DOS_HEADER)) return false;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)b.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > rd) return false;
    const BYTE* nt = b.data() + dos->e_lfanew;
    if (*(const DWORD*)nt != IMAGE_NT_SIGNATURE) return false;
    const IMAGE_FILE_HEADER* fh = (const IMAGE_FILE_HEADER*)(nt + 4);
    const WORD magic = *(const WORD*)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    tds = fh->TimeDateStamp;
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) { const IMAGE_NT_HEADERS32* h = (const IMAGE_NT_HEADERS32*)nt; chk = h->OptionalHeader.CheckSum; tamImg = h->OptionalHeader.SizeOfImage; }
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= rd) { const IMAGE_NT_HEADERS64* h = (const IMAGE_NT_HEADERS64*)nt; chk = h->OptionalHeader.CheckSum; tamImg = h->OptionalHeader.SizeOfImage; }
    else return false;
    return true;
}
static std::string Ms(ULONGLONG a, ULONGLONG b) { return std::to_string((unsigned long long)(b >= a ? b - a : 0)) + " ms"; }

// Evalua cada DLL apenas se carga (hash + firma + palabras, en el momento) y
// revisa descargas y archivos cambiados. Se despierta con cada evento y
// cada 30 s revisa si cambiaron los archivos de los DLL ya cargados.
void EtwEvaluadorThread(void* p) {
    // CPU baja pero disco normal (ver ScannerModulosThread)
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    ULONGLONG ultimaRevision = 0;
    // Juego abierto? (al CERRAR hl.exe Windows "descarga" todos sus DLL: eso no cuenta)
    auto vivo = [](DWORD pid) {
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
        if (!h) return false;
        bool v = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
        CloseHandle(h);
        return v;
    };
    while (true) {
        WaitForSingleObject(EventoCargas(), 2000);
        LatidoHilo(HC_ETW);
        const ULONGLONG ahora = GetTickCount64();
        const bool revisarArchivos = ahora - ultimaRevision >= 30000;
        if (revisarArchivos) ultimaRevision = ahora;
        // 1) copia de trabajo (se evalua FUERA del lock: el callback nunca espera)
        std::vector<DWORD> pids;
        AcquireSRWLockShared(&g_lockCargas);
        for (auto& kv : g_cargas) pids.push_back(kv.first);
        ReleaseSRWLockShared(&g_lockCargas);
        std::set<DWORD> abiertos;
        for (DWORD pd : pids) if (vivo(pd)) abiertos.insert(pd);
        struct Item { DWORD pid; size_t idx; CargaDLL c; std::wstring exeNt; };
        std::vector<Item> trabajo;
        AcquireSRWLockShared(&g_lockCargas);
        for (auto& kv : g_cargas) {
            const bool abierto = abiertos.count(kv.first) > 0;
            for (size_t i = 0; i < kv.second.size(); i++) {
                const CargaDLL& c = kv.second[i];
                // Descarga: cuenta solo si 3 s despues el juego SIGUE abierto
                const bool descargaLista = c.tDescarga && !c.repDescarga && ahora - c.tDescarga >= 3000 && abierto;
                bool falta = (!c.evaluada && abierto) || (descargaLista && (!c.evaluada || !c.confiable)) ||
                    (revisarArchivos && abierto && !c.repCambio && !c.enWindows) ||
                    (!c.motivoBan.empty() && abierto);   // ban pendiente (el juego aun no estaba protegido)
                // el primer "DLL" de cada juego es el propio hl.exe
                if (falta) trabajo.push_back({ kv.first, i, c, kv.second.empty() ? std::wstring() : kv.second[0].rutaNt });
            }
        }
        ReleaseSRWLockShared(&g_lockCargas);
        if (trabajo.empty()) continue;
        // Ruta (barato) para ordenar: lo que NO es de Windows primero. Asi un DLL
        // inyectado se evalua en el acto aunque el juego este cargando ~150 DLLs.
        for (auto& it : trabajo) {
            if (!it.c.evaluada && it.c.ruta.empty() && RutaNtADos(it.c.rutaNt, it.c.ruta)) {
                std::wstring low = it.c.ruta; std::transform(low.begin(), low.end(), low.begin(), ::tolower);
                it.c.enWindows = low.compare(0, DirWindowsReal().size(), DirWindowsReal()) == 0;
            }
        }
        std::stable_sort(trabajo.begin(), trabajo.end(), [](const Item& a, const Item& b) {
            return (!a.c.evaluada && !a.c.enWindows) && !(!b.c.evaluada && !b.c.enWindows);
            });
        // El juego esta protegido (o en el escaneo temprano)?
        auto protegiendo = [](DWORD pd) {
            return (DWORD)g_pidJuegoTemprano == pd || (AntiCheatActivo && EscaneoPrevioCompletado && GetGamePid() == pd);
        };
        for (auto& it : trabajo) {
            CargaDLL& c = it.c;
            if (!c.evaluada) {
                c.evaluada = true;
                if (!c.ruta.empty()) {
                    std::wstring low = c.ruta; std::transform(low.begin(), low.end(), low.begin(), ::tolower);
                    c.hash = HashArchivoFresco(c.ruta);
                    c.conf = NivelConfianzaModulo(c.ruta, c.hash);
                    const bool permitido = HashPermitido(c.hash) || EsElLauncherMismo(c.hash);
                    // Carpeta del juego y el propio hl.exe (mismas reglas que el escaneo de modulos)
                    std::wstring exeLow;
                    if (RutaNtADos(it.exeNt, exeLow)) std::transform(exeLow.begin(), exeLow.end(), exeLow.begin(), ::tolower);
                    const std::wstring dir = exeLow.substr(0, exeLow.find_last_of(L"\\/") == std::wstring::npos ? 0 : exeLow.find_last_of(L"\\/"));
                    const bool esExe = !exeLow.empty() && low == exeLow;
                    const bool enJuego = !dir.empty() && low.size() > dir.size() && low.compare(0, dir.size(), dir) == 0 && low[dir.size()] == L'\\';
                    const std::wstring nombre = c.ruta.substr(c.ruta.find_last_of(L"\\/") + 1);
                    // Decision rapida: sin firma y sin hash aprobado = ban (como el escaneo de modulos)
                    if (HashProhibido(c.hash)) {   // cheat conocido (lista cargada por el owner)
                        c.motivoBan = "CHEAT_HASH";
                        c.avisoBan = L"Cheat conocido detectado:\n" + nombre;
                    }
                    else if (c.conf == Confianza::NO_CONFIABLE && !permitido && !esExe) {
                        c.motivoBan = enJuego ? "ARCHIVO_MODIFICADO" : "INYECCION_DLL";
                        c.avisoBan = (enJuego ? L"Archivo del juego modificado o no autorizado:\n" : L"DLL inyectada en el proceso del juego:\n") + nombre;
                    }
                    else {
                        ResultadoEscaneo res = EscanearStringsCacheado(c.ruta, c.hash);
                        if (res.encontrado) { c.palabra = res.palabra; c.motivoBan = "CHEAT_STRING"; c.avisoBan = L"M\u00F3dulo con firma de cheat detectado:\n" + nombre; }
                    }
                    c.confiable = c.motivoBan.empty() && (permitido || esExe || c.conf == Confianza::SISTEMA_MS || c.conf == Confianza::FIRMADO);
                }
                else c.confiable = true;   // ruta no convertible (red, etc.): no se puede afirmar nada
            }
            // 1b) BAN en el momento de la carga (aunque el DLL se descargue enseguida
            //     y el escaneo de modulos nunca llegue a verlo)
            if (!c.motivoBan.empty() && protegiendo(it.pid)) {
                Reporte r;
                r.reason = c.motivoBan;
                r.fileName = c.ruta.substr(c.ruta.find_last_of(L"\\/") + 1); r.filePath = c.ruta; r.fileHash = c.hash; r.word = c.palabra;
                r.evidence = EvidenciaBase("EtwEvaluadorThread (DLL detectado al cargarse en hl.exe)")
                    + EvidenciaArchivo(c.ruta, c.hash)
                    + "Cargado en hl.exe @ " + Hex((DWORD_PTR)c.base) + " | Tamano en memoria: " + std::to_string((unsigned long long)c.tam) + " bytes\n"
                    + "Confianza: " + NombreConfianza(c.conf) + " | Hash aprobado: no\n"
                    + (c.palabra.empty() ? std::string("") : "Palabra de cheat en el archivo: " + ws2s(c.palabra) + "\n")
                    + (c.tDescarga ? "El DLL ya se descargo (" + Ms(c.tCarga, c.tDescarga) + " despues de cargarse)\n" : std::string(""));
                BanearEnPartida(r, c.avisoBan);
            }
            // 2) Se cargo y se descargo un DLL no confiable (con el juego abierto)
            if (c.tDescarga && !c.repDescarga && !c.confiable && ahora - c.tDescarga >= 3000 && abiertos.count(it.pid)) {
                c.repDescarga = true;
                Reporte r;
                r.reason = "DLL_CARGADA_Y_DESCARGADA"; r.stage = "runtime-inject";
                r.fileName = c.ruta.substr(c.ruta.find_last_of(L"\\/") + 1); r.filePath = c.ruta; r.fileHash = c.hash; r.word = c.palabra;
                r.evidence = EvidenciaBase("EtwEvaluadorThread (cargas de DLL en tiempo real)")
                    + "DLL: " + ws2s(c.ruta) + "\n"
                    + "Cargado en hl.exe @ " + Hex((DWORD_PTR)c.base) + " | Tamano: " + std::to_string((unsigned long long)c.tam) + " bytes\n"
                    + "Estuvo cargado: " + Ms(c.tCarga, c.tDescarga) + " y se DESCARGO\n"
                    + "Al cargarse: confianza " + NombreConfianza(c.conf) + " | Hash aprobado: no"
                    + (c.palabra.empty() ? std::string("") : " | Palabra de cheat: " + ws2s(c.palabra)) + "\n"
                    + "Decision: SIN BAN (fase de prueba: revisar)\n";
                ReportFileToAPI(ws2s(NickActual), MyHWID, r);
            }
            // 3) El archivo de esa ruta ya no es el que se cargo
            if (revisarArchivos && abiertos.count(it.pid) && !c.repCambio && !c.enWindows && !c.ruta.empty()) {
                DWORD tds = 0, chk = 0, tamImg = 0;
                const bool existe = CabeceraPEArchivo(c.ruta, tds, chk, tamImg);
                const bool distinto = !existe || tds != c.tds || chk != c.chk || (c.tam && tamImg != (DWORD)c.tam);
                if (distinto) {
                    c.repCambio = true;
                    char b1[160];
                    sprintf_s(b1, sizeof(b1), "Al cargar: fecha 0x%08lX | checksum 0x%08lX | tamano %llu\n", (unsigned long)c.tds, (unsigned long)c.chk, (unsigned long long)c.tam);
                    char b2[160];
                    if (existe) sprintf_s(b2, sizeof(b2), "Archivo hoy: fecha 0x%08lX | checksum 0x%08lX | tamano %lu\n", (unsigned long)tds, (unsigned long)chk, (unsigned long)tamImg);
                    else sprintf_s(b2, sizeof(b2), "Archivo hoy: NO EXISTE en esa ruta (lo movieron o borraron)\n");
                    Reporte r;
                    r.reason = "ARCHIVO_CAMBIADO_TRAS_CARGA"; r.stage = "runtime-inject";
                    r.fileName = c.ruta.substr(c.ruta.find_last_of(L"\\/") + 1); r.filePath = c.ruta;
                    r.fileHash = existe ? HashArchivoFresco(c.ruta) : L"";
                    r.evidence = EvidenciaBase("EtwEvaluadorThread (cargas de DLL en tiempo real)")
                        + "El archivo que esta HOY en la ruta no es el que cargo hl.exe (lo cambiaron despues de cargarlo)\n"
                        + "Ruta: " + ws2s(c.ruta) + "\n" + b1 + b2
                        + "Hash del archivo que se cargo (calculado al cargar): " + ws2s(c.hash) + "\n"
                        + (c.tDescarga ? "El DLL ya se descargo (" + Ms(c.tCarga, c.tDescarga) + " despues de cargarse)\n" : std::string("El DLL sigue cargado\n"))
                        + "Decision: SIN BAN (fase de prueba: revisar)\n";
                    ReportFileToAPI(ws2s(NickActual), MyHWID, r);
                }
            }
        }
        // 4) guardar resultados (solo los campos que calcula este hilo)
        AcquireSRWLockExclusive(&g_lockCargas);
        for (auto& it : trabajo) {
            auto f = g_cargas.find(it.pid);
            if (f == g_cargas.end() || it.idx >= f->second.size()) continue;
            CargaDLL& dst = f->second[it.idx];
            if (dst.base != it.c.base || dst.tCarga != it.c.tCarga) continue;   // la lista cambio
            dst.evaluada = it.c.evaluada; dst.confiable = it.c.confiable; dst.enWindows = it.c.enWindows;
            dst.ruta = it.c.ruta; dst.hash = it.c.hash; dst.palabra = it.c.palabra; dst.conf = it.c.conf;
            dst.repDescarga = dst.repDescarga || it.c.repDescarga; dst.repCambio = dst.repCambio || it.c.repCambio;
            dst.motivoBan = it.c.motivoBan; dst.avisoBan = it.c.avisoBan;
        }
        ReleaseSRWLockExclusive(&g_lockCargas);
    }
}

void ProcesosExternosThread(void* p) {
    ModoSegundoPlano();
    std::unordered_set<std::wstring> reportados;
    while (true) {
        Sleep(60000);
        if (!AntiCheatActivo || !EscaneoPrevioCompletado) continue;
        DWORD pid = GetGamePid(); if (pid == 0) continue;
        std::wstring pn, pr, pw, ph; DWORD extPid = 0;
        if (!EscanearProcesosExternos(pid, pn, pr, pw, &ph, &extPid)) continue;
        InfoFirma f = ObtenerFirma(pr, ph);
        Reporte r;
        r.fileName = pn; r.filePath = pr; r.fileHash = ph; r.word = pw;
        r.evidence = EvidenciaBase("ProcesosExternosThread")
            + "Proceso: " + ws2s(pn) + " | PID: " + std::to_string(extPid) + "\n"
            + EvidenciaArchivo(pr, ph)
            + "Palabra de cheat en el ejecutable: " + ws2s(pw) + "\n"
            + "Firma digital: " + (f.valida ? std::string(f.microsoft ? "Microsoft" : "valida") + " (" + ws2s(f.firmante) + ")" : std::string("sin firma valida")) + "\n";
        // v9.5: SIN excepciones: cualquier proceso (aunque sea svchost.exe o este
        // firmado) con una palabra de cheat en su ejecutable -> ban + historial al staff.
        (void)reportados;
        r.reason = f.valida ? "CHEAT_EXTERNO_FIRMADO" : "CHEAT_EXTERNO";
        r.stage = "runtime-file";
        BanearEnPartida(r, L"Proceso externo sospechoso detectado:\n" + pn);
    }
}

void RescanFolderThread(void* p) {
    ModoSegundoPlano();
    HANDLE hCambio = INVALID_HANDLE_VALUE;
    std::wstring dirVigilado;
    DWORD ultimoScan = GetTickCount();
    bool pendiente = false;
    while (true) {
        if (!AntiCheatActivo || !EscaneoPrevioCompletado || EstadoBoton != 2 || RutaJuegoDetectada.empty()) {
            if (hCambio != INVALID_HANDLE_VALUE) { FindCloseChangeNotification(hCambio); hCambio = INVALID_HANDLE_VALUE; dirVigilado.clear(); }
            pendiente = false;
            Sleep(1000);
            continue;
        }
        std::wstring dir = RutaJuegoDetectada.substr(0, RutaJuegoDetectada.find_last_of(L"\\/"));
        if (hCambio == INVALID_HANDLE_VALUE || dir != dirVigilado) {
            if (hCambio != INVALID_HANDLE_VALUE) FindCloseChangeNotification(hCambio);
            hCambio = FindFirstChangeNotificationW(dir.c_str(), TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE);
            dirVigilado = dir;
            ultimoScan = GetTickCount();
            if (hCambio == INVALID_HANDLE_VALUE) { Sleep(60000); }
        }
        bool hayCambio = false;
        if (hCambio != INVALID_HANDLE_VALUE) {
            DWORD w = WaitForSingleObject(hCambio, 5000);
            if (w == WAIT_OBJECT_0) {
                hayCambio = true;
                Sleep(3000);
                FindNextChangeNotification(hCambio);
            }
        }
        else hayCambio = true;
        if (hayCambio) pendiente = true;
        bool seguridad = (GetTickCount() - ultimoScan) > 10 * 60 * 1000;
        if (!pendiente && !seguridad) continue;
        if (!seguridad && (GetTickCount() - ultimoScan) < 20000) continue;
        if (!AntiCheatActivo || EstadoBoton != 2 || GetGamePid() == 0) continue;
        ultimoScan = GetTickCount();
        pendiente = false;
        if (!EscanearCarpetaJuego(RutaJuegoDetectada, "runtime-file")) {
            CerrarJuegoSiExiste();
            ResetServerDetectado();
            AntiCheatActivo = false; EscaneoPrevioCompletado = false; EstadoBoton = 0;
            UiRefresh();
        }
    }
}

// ============================================================
//  WndProc
// ============================================================
// v9.3: pide un token nuevo para esta activacion. El anterior queda invalidado
// en la API. Se escribe enseguida en los .cfg del juego (ultima ruta conocida);
// WaitForHLThread lo vuelve a escribir apenas detecta hl.exe.
// ============================================================
//  v9.5: WINDOWS EN MODO PRUEBA / SIN FIRMA DE DRIVERS
//  Con "modo de prueba" (test signing), la integridad de codigo apagada
//  (nointegritychecks) o la depuracion del kernel activada, Windows deja
//  cargar drivers SIN firma: es lo que usan muchos cheats de kernel.
//  En ese caso NO se activa la proteccion (no es un ban) y se avisa al staff.
// ============================================================
static bool WindowsSeguro(std::wstring& motivo, std::wstring& solucion, std::string& tecnico) {
    typedef LONG(NTAPI* NtQSI)(ULONG, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NtQSI q = ntdll ? (NtQSI)GetProcAddress(ntdll, "NtQuerySystemInformation") : NULL;
    if (!q) return true;   // no se puede consultar: no se bloquea
    struct { ULONG Length; ULONG Options; } ci = { sizeof(ci), 0 };
    struct { BOOLEAN Enabled; BOOLEAN NotPresent; } kd = { 0, 1 };
    const bool ciOk = q(103 /*SystemCodeIntegrityInformation*/, &ci, sizeof(ci), NULL) >= 0;
    const bool kdOk = q(35 /*SystemKernelDebuggerInformation*/, &kd, sizeof(kd), NULL) >= 0;
    char b[96]; sprintf_s(b, sizeof(b), "CodeIntegrityOptions=0x%08lX KernelDebugger=%d/%d", ci.Options, (int)kd.Enabled, (int)kd.NotPresent);
    tecnico = b;
    if (ciOk && (ci.Options & 0x02)) {          // CODEINTEGRITY_OPTION_TESTSIGN
        motivo = L"Windows est\u00E1 en MODO DE PRUEBA (permite drivers sin firma).";
        solucion = L"bcdedit /set testsigning off";
        return false;
    }
    if (ciOk && !(ci.Options & 0x01)) {         // CODEINTEGRITY_OPTION_ENABLED apagado
        motivo = L"La verificaci\u00F3n de firmas de Windows est\u00E1 DESACTIVADA (permite drivers sin firma).";
        solucion = L"bcdedit /set nointegritychecks off";
        return false;
    }
    if ((kdOk && kd.Enabled) || (ciOk && (ci.Options & 0x80))) {   // depuracion del kernel
        motivo = L"Windows tiene la DEPURACI\u00D3N DEL KERNEL activada.";
        solucion = L"bcdedit /debug off";
        return false;
    }
    return true;
}
static bool VerificarWindowsSeguro(HWND owner) {
    std::wstring motivo, solucion; std::string tecnico;
    if (WindowsSeguro(motivo, solucion, tecnico)) return true;
    // Aviso al staff (queda en el historial, NO banea)
    Reporte r;
    r.reason = "WINDOWS_INSEGURO"; r.stage = "pre";
    r.fileName = L"Windows"; r.filePath = L"-";
    r.evidence = EvidenciaBase("Chequeo de Windows al activar") + ws2s(motivo) + "\n" + tecnico + "\n";
    ReportFileToAPI(ws2s(NickActual), MyHWID, r);
    std::wstring msg = motivo +
        L"\n\nAs\u00ED no se puede activar la protecci\u00F3n (no es un baneo).\n\n"
        L"C\u00F3mo arreglarlo:\n"
        L"1) Abr\u00ED \"S\u00EDmbolo del sistema\" COMO ADMINISTRADOR.\n"
        L"2) Escrib\u00ED:  " + solucion + L"\n"
        L"3) Reinici\u00E1 la PC y volv\u00E9 a activar la protecci\u00F3n.\n\n"
        L"Gu\u00EDa paso a paso: www.forjarex.com/recomendaciones";
    ForjMsg(owner, L"Windows no seguro", msg.c_str(), FM_ERR);
    return false;
}

static bool RenovarTokenSesion(HWND owner) {
    if (DEBUG_MODE) return true;
    std::string m, c, tok;
    HCURSOR oldCur = SetCursor(LoadCursor(NULL, IDC_WAIT));
    bool ok = PeticionAPI(NickActual, OBFA("/api/launcher/renew-token"), m, c, tok,
        ",\"sessionToken\":\"" + JsonEscape(SessionToken) + "\"");
    SetCursor(oldCur);
    if (!ok || tok.empty()) {
        MensajeServidor(owner, m,
            "No se pudo activar la protecci\xC3\xB3n. Revis\xC3\xA1 tu conexi\xC3\xB3n o visit\xC3\xA1 www.forjarex.com",
            L"No se pudo activar", FM_ERR);
        return false;
    }
    SessionToken = tok;
    if (!c.empty()) UltimoDesafio = c;
    CargarListasWeb();   // listas extra al dia ANTES de abrir el CS
    InterlockedExchange(&g_challengePending, 0);
    ResetServerDetectado();
    std::wstring rj = CargarRutaJuego();
    if (!rj.empty()) InyectarTokenEnJuego(rj, SessionToken, MyHWID, ws2s(NickActual));
    UiRefresh();
    return true;
}

static HWND CrearEdit(HWND parent, int id, DWORD extra) {
    HWND h = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | extra,
        0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, NULL, NULL);
    SendMessageW(h, WM_SETFONT, (WPARAM)hFontInput, FALSE);
    SendMessageW(h, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(0, 0));
    WNDPROC prev = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)EditSubclassProc);
    if (!g_origEditProc) g_origEditProc = prev;
    return h;
}
static HWND CrearBoton(HWND parent, int id) {
    HWND h = CreateWindowW(L"BUTTON", L"", WS_CHILD | BS_OWNERDRAW,
        0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, NULL, NULL);
    WNDPROC prev = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)BtnSubclassProc);
    if (!g_origBtnProc) g_origBtnProc = prev;
    return h;
}
static HFONT CrearFuente(int px, int peso, const wchar_t* face) {
    return CreateFontW(-px, 0, 0, 0, peso, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, face);
}

LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {

    case WM_NCHITTEST: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hWnd, &pt);
        const RECT rMin = RcBtnMin(), rMax = RcBtnMax(), rClose = RcBtnClose();
        const bool plat = (g_modo == Modo::PLATAFORMA);
        if (plat && !IsZoomed(hWnd)) {   // v10.0: bordes para redimensionar
            const int B = 6;
            bool l = pt.x < B, r = pt.x >= g_cw - B, t = pt.y < B, b = pt.y >= g_ch - B;
            if (t && l) return HTTOPLEFT;
            if (t && r) return HTTOPRIGHT;
            if (b && l) return HTBOTTOMLEFT;
            if (b && r) return HTBOTTOMRIGHT;
            if (l) return HTLEFT;
            if (r) return HTRIGHT;
            if (b) return HTBOTTOM;
            if (t && !PtInRect(&rClose, pt) && !PtInRect(&rMax, pt) && !PtInRect(&rMin, pt)) return HTTOP;
        }
        if (pt.y >= 0 && pt.y < TITLEBAR_H && !PtInRect(&rMin, pt) && !PtInRect(&rClose, pt) &&
            !(plat && PtInRect(&rMax, pt)))
            return HTCAPTION;
        return HTCLIENT;
    }

                     // v10.0: en modo plataforma la ventana tiene WS_THICKFRAME (para poder
                     // redimensionar y usar Aero Snap) pero sin borde visible.
    case WM_NCCALCSIZE:
        if (wParam && g_modo == Modo::PLATAFORMA) {
            if (IsZoomed(hWnd)) {   // maximizada: que no se salga del area de trabajo
                NCCALCSIZE_PARAMS* p = (NCCALCSIZE_PARAMS*)lParam;
                MONITORINFO mi = { sizeof(mi) };
                if (GetMonitorInfoW(MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST), &mi)) p->rgrc[0] = mi.rcWork;
            }
            return 0;
        }
        return DefWindowProcW(hWnd, msg, wParam, lParam);

    case WM_GETMINMAXINFO:
        if (g_modo == Modo::PLATAFORMA) {
            MINMAXINFO* mm = (MINMAXINFO*)lParam;
            mm->ptMinTrackSize.x = PLAT_W_MIN;
            mm->ptMinTrackSize.y = PLAT_H_MIN;
            return 0;
        }
        return DefWindowProcW(hWnd, msg, wParam, lParam);

    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) {
            g_cw = LOWORD(lParam); g_ch = HIWORD(lParam);
            AsegurarBuffer(g_cw, g_ch);
            LayoutControles();
            ColocarWebView();
            RedibujarTodo();
        }
        return 0;

    case WM_MOVE:
        if (g_wvCtrl) g_wvCtrl->NotifyParentWindowPositionChanged();
        return 0;

    case WM_APP_WEBTOKEN: {   // v10.0: llego (o fallo) la sesion web del panel
        std::string* tok = (std::string*)lParam;
        if ((LONG)wParam == g_webTokenGen && UsuarioAutenticado) {
            g_webToken = tok ? *tok : "";
            g_webTokenListo = true;
            if (g_wv) ArrancarNavegacion();   // el motor ya estaba listo esperando la sesion
            else if (g_modo == Modo::PLATAFORMA && g_wvEstado == WV_NADA) CrearWebView();
        }
        delete tok;
        return 0;
    }

    case WM_MOUSEMOVE: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        const RECT rMin = RcBtnMin(), rMax = RcBtnMax(), rClose = RcBtnClose();
        int h = PtInRect(&rClose, pt) ? 2 : PtInRect(&rMin, pt) ? 1 :
            (g_modo == Modo::PLATAFORMA && PtInRect(&rMax, pt)) ? 3 : 0;
        if (h != g_hoverTB) {
            g_hoverTB = h;
            RECT r = { rMin.left, 0, g_cw, TITLEBAR_H };
            InvalidateRect(hWnd, &r, FALSE);
        }
        if (!g_trackingMouse) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hWnd, 0 };
            TrackMouseEvent(&tme);
            g_trackingMouse = true;
        }
        break;
    }

    case WM_MOUSELEAVE:
        g_trackingMouse = false;
        if (g_hoverTB != 0) {
            g_hoverTB = 0;
            RECT r = { RcBtnMin().left, 0, g_cw, TITLEBAR_H };
            InvalidateRect(hWnd, &r, FALSE);
        }
        break;

    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        const RECT rMin = RcBtnMin(), rMax = RcBtnMax(), rClose = RcBtnClose();
        if (PtInRect(&rClose, pt)) { PostMessageW(hWnd, WM_CLOSE, 0, 0); return 0; }
        if (PtInRect(&rMin, pt)) {
            g_hoverTB = 0;
            ShowWindow(hWnd, SW_MINIMIZE);
            return 0;
        }
        if (g_modo == Modo::PLATAFORMA && PtInRect(&rMax, pt)) {
            g_hoverTB = 0;
            ShowWindow(hWnd, IsZoomed(hWnd) ? SW_RESTORE : SW_MAXIMIZE);
            return 0;
        }
        break;
    }

    case WM_TIMER:
        if (g_modo == Modo::COMPACTO && EstadoBoton == 2 && g_screen == Screen::MAIN && g_mainTab == MainTab::STATUS &&
            !IsIconic(hWnd) && IsWindowVisible(hWnd))
            InvalidateRect(hWnd, &g_rcStats, FALSE);
        // v10.0: con la proteccion apagada se revisa cada 1 s si hay que mostrar
        // u ocultar la plataforma (por ejemplo, el jugador abrio o cerro el CS).
        if (g_screen == Screen::MAIN && UsuarioAutenticado && EstadoBoton == 0 && !AntiCheatActivo && !EsperandoHL) {
            Modo antes = g_modo;
            ActualizarModo();
            if (g_modo != antes) { LayoutControles(); RedibujarTodo(); }
        }
        break;

    case WM_APP_REFRESH:
        ApplyLayout();
        RedibujarTodo();
        break;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        if (g_memDC) {
            RenderScene(g_memDC);
            BitBlt(hdc, ps.rcPaint.left, ps.rcPaint.top,
                ps.rcPaint.right - ps.rcPaint.left, ps.rcPaint.bottom - ps.rcPaint.top,
                g_memDC, ps.rcPaint.left, ps.rcPaint.top, SRCCOPY);
        }
        EndPaint(hWnd, &ps);
        return 0;
    }

    case WM_CREATE: {
        hMainWnd = hWnd;

        hFontTitle = CrearFuente(22, FW_SEMIBOLD, L"Segoe UI");
        hFontH1 = CrearFuente(17, FW_SEMIBOLD, L"Segoe UI");
        hFontH2 = CrearFuente(14, FW_SEMIBOLD, L"Segoe UI");
        hFontBody = CrearFuente(14, FW_NORMAL, L"Segoe UI");
        hFontLabel = CrearFuente(13, FW_SEMIBOLD, L"Segoe UI");
        hFontSmall = CrearFuente(12, FW_NORMAL, L"Segoe UI");
        hFontSmallB = CrearFuente(11, FW_BOLD, L"Segoe UI");
        hFontBtn = CrearFuente(14, FW_SEMIBOLD, L"Segoe UI");
        hFontInput = CrearFuente(15, FW_NORMAL, L"Segoe UI");
        hFontBig = CrearFuente(20, FW_SEMIBOLD, L"Segoe UI");
        hFontMono = CrearFuente(13, FW_NORMAL, L"Consolas");
        hFontLogo = CrearFuente(13, FW_BOLD, L"Segoe UI");
        hFontSym = CrearFuente(17, FW_NORMAL, L"Segoe UI Symbol");

        HDC screen = GetDC(hWnd);
        g_memDC = CreateCompatibleDC(screen);
        g_memBmp = CreateCompatibleBitmap(screen, WND_W, WND_H);
        g_memOldBmp = SelectObject(g_memDC, g_memBmp);
        g_bufW = WND_W; g_bufH = WND_H;
        ReleaseDC(hWnd, screen);

        hLoginNickEdit = CrearEdit(hWnd, 101, 0);
        hLoginPassEdit = CrearEdit(hWnd, 102, ES_PASSWORD | ES_NUMBER);
        hBtnLogin = CrearBoton(hWnd, 11);
        hBtnGoRegister = CrearBoton(hWnd, 20);

        hRegNickEdit = CrearEdit(hWnd, 201, 0);
        hRegEmailEdit = CrearEdit(hWnd, 202, 0);
        hRegPassEdit = CrearEdit(hWnd, 203, ES_PASSWORD | ES_NUMBER);
        hRegPass2Edit = CrearEdit(hWnd, 204, ES_PASSWORD | ES_NUMBER);
        hBtnRegister = CrearBoton(hWnd, 10);
        hBtnGoLogin = CrearBoton(hWnd, 21);

        hBtnActivar = CrearBoton(hWnd, 1);
        hBtnLogout = CrearBoton(hWnd, 30);
        hBtnTabStatus = CrearBoton(hWnd, 40);
        hBtnTabDetails = CrearBoton(hWnd, 41);

        // v10.0: modo plataforma
        hBtnAtras = CrearBoton(hWnd, 60);
        hBtnAdelante = CrearBoton(hWnd, 61);
        hBtnRecargar = CrearBoton(hWnd, 62);
        hBtnNavegador = CrearBoton(hWnd, 63);
        hBtnInstalarWV = CrearBoton(hWnd, 64);
        hBtnReintentarWV = CrearBoton(hWnd, 65);
        hBtnModo = CrearBoton(hWnd, 66);
        CargarModoOptimizado();
        for (int i = 0; i < NAV_N; i++) g_hNav[i] = CrearBoton(hWnd, ID_NAV0 + i);

        SendMessageW(hLoginNickEdit, EM_LIMITTEXT, 127, 0);
        SendMessageW(hLoginPassEdit, EM_LIMITTEXT, 20, 0);
        SendMessageW(hRegNickEdit, EM_LIMITTEXT, 63, 0);
        SendMessageW(hRegEmailEdit, EM_LIMITTEXT, 127, 0);
        SendMessageW(hRegPassEdit, EM_LIMITTEXT, 20, 0);
        SendMessageW(hRegPass2Edit, EM_LIMITTEXT, 20, 0);

        g_uiTimer = SetTimer(hWnd, 1, 1000, NULL);

        g_evChallenge = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_evScreenshot = CreateEventW(NULL, FALSE, FALSE, NULL);
        _beginthread(EtwCargasThread, 0, NULL);      // escucha cargas de DLL desde ya
        _beginthread(EtwEvaluadorThread, 0, NULL);
        _beginthread(ForjCheckThread, 0, NULL);
        _beginthread(ScreenshotThread, 0, NULL);
        _beginthread(MonitorLigeroThread, 0, NULL);
        _beginthread(ScannerModulosThread, 0, NULL);
        _beginthread(ManualMapThread, 0, NULL);
        _beginthread(MemoriaThread, 0, NULL);
        _beginthread(HilosThread, 0, NULL);
        _beginthread(DriversThread, 0, NULL);
        _beginthread(ProcesoIntelThread, 0, NULL);
        _beginthread(ProcesosExternosThread, 0, NULL);
        _beginthread(HeartbeatThread, 0, NULL);
        _beginthread(AntiSuspendThread, 0, NULL);
        _beginthread(WatchdogThread, 0, NULL);
        _beginthread(RescanFolderThread, 0, NULL);

        {
            std::string savedNick, savedPassPlain;
            if (LoadCredentials(savedNick, savedPassPlain)) {
                SetWindowTextW(hLoginNickEdit, s2ws(savedNick).c_str());
                SetWindowTextW(hLoginPassEdit, s2ws(savedPassPlain).c_str());
                g_savedPassPlain = savedPassPlain;
            }
        }

        g_screen = Screen::LOGIN;
        ApplyLayout();
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);

        if (code == EN_SETFOCUS) { g_focusEdit = (HWND)lParam; InvalidarFrame(g_focusEdit); break; }
        if (code == EN_KILLFOCUS) {
            HWND h = (HWND)lParam;
            if (g_focusEdit == h) g_focusEdit = NULL;
            InvalidarFrame(h);
            break;
        }

        if (id == 40 || id == 41) {
            MainTab nuevo = (id == 40) ? MainTab::STATUS : MainTab::DETAILS;
            if (g_mainTab != nuevo) { g_mainTab = nuevo; ApplyLayout(); RedibujarTodo(); }
            break;
        }

        if (id == 20) { SwitchScreen(Screen::REGISTER); break; }
        if (id == 21) { SwitchScreen(Screen::LOGIN);    break; }

        // v10.0: menu de la plataforma
        if (id >= ID_NAV0 && id < ID_NAV0 + NAV_N) {
            g_navSel = id - ID_NAV0;
            std::wstring url = WebBase() + g_nav[g_navSel].ruta;
            if (g_wv) g_wv->Navigate(url.c_str());
            else g_wvPendiente = url;
            for (int i = 0; i < NAV_N; i++) if (g_hNav[i]) InvalidateRect(g_hNav[i], NULL, FALSE);
            break;
        }
        if (id == 60) { if (g_wv) g_wv->GoBack();    break; }
        if (id == 61) { if (g_wv) g_wv->GoForward(); break; }
        if (id == 62) { if (g_wv) g_wv->Reload();    break; }
        if (id == 63) {
            AbrirEnNavegador(UrlInterna(g_wvUrl) && g_wvUrl != L"about:blank" ? g_wvUrl : WebBase());
            break;
        }
        if (id == 64) {   // instalador oficial de Microsoft (Evergreen Bootstrapper)
            AbrirEnNavegador(L"https://go.microsoft.com/fwlink/p/?LinkId=2124703");
            break;
        }
        if (id == 66) {   // v10.0: alternar modo optimizado
            g_modoOptimizado = (g_modo == Modo::PLATAFORMA);
            GuardarModoOptimizado();
            if (!g_modoOptimizado && GetProcessIdByName(L"hl.exe") != 0)
                ForjMsg(hWnd, L"Panel de la plataforma",
                    L"El panel se abre solo cuando cierres Counter-Strike 1.6.", FM_INFO);
            ApplyLayout(); RedibujarTodo();
            break;
        }
        if (id == 65) {
            DestruirWebView();
            g_wvEstado = WV_NADA;
            if (!g_webTokenListo) PedirTokenWeb();
            CrearWebView();
            LayoutControles(); RedibujarTodo();
            break;
        }

        if (id == 30) {
            if (EstadoBoton == 2 || EstadoBoton == 3 || AntiCheatActivo || EsperandoHL) {
                ForjMsg(hWnd, L"No pod\u00E9s cerrar sesi\u00F3n ahora",
                    L"Cerr\u00E1 Counter-Strike 1.6 antes de cerrar sesi\u00F3n.", FM_WARN);
                break;
            }
            DestruirWebView();
            if (UsuarioAutenticado) CerrarSesionWeb();   // v10.0: antes de ReportDisconnect (usa el token de sesion)
            if (UsuarioAutenticado) ReportDisconnect();
            EsperandoHL = false;
            AntiCheatActivo = false; EscaneoPrevioCompletado = false;
            UsuarioAutenticado = false; EstadoBoton = 0;
            NickActual = L""; SessionToken = ""; UltimoDesafio = "";
            ResetServerDetectado();
            g_scansTotal = 0; g_threatsBlocked = 0; SetLastScanTime("Nunca");
            ClearSavedCredentials(); g_savedPassPlain = "";
            CerrarJuegoSiExiste();
            SetWindowTextW(hLoginNickEdit, L"");
            SetWindowTextW(hLoginPassEdit, L"");
            SwitchScreen(Screen::LOGIN);
            break;
        }

        if (id == 11) {
            if (!VerificarCSNoAbierto()) break;
            wchar_t bufNick[128] = { 0 };
            GetWindowTextW(hLoginNickEdit, bufNick, 128);
            if (wcslen(bufNick) == 0) { ForjMsg(hWnd, L"Falta tu usuario", L"Ingres\u00E1 tu usuario o email.", FM_WARN); break; }
            wchar_t bufPassW[32] = { 0 };
            GetWindowTextW(hLoginPassEdit, bufPassW, 32);
            std::string sPass = ws2s(bufPassW);
            SecureZeroMemory(bufPassW, sizeof(bufPassW));
            bool passValida = (sPass.length() >= 4 && sPass.length() <= 20);
            if (passValida) for (char c : sPass) if (c < '0' || c > '9') { passValida = false; break; }
            if (!passValida) {
                ForjMsg(hWnd, L"C\u00F3digo inv\u00E1lido", L"El c\u00F3digo de acceso debe ser solo n\u00FAmeros (4 a 20 d\u00EDgitos).", FM_WARN);
                SecureZeroMemory((void*)sPass.data(), sPass.size()); break;
            }
            std::string extraJson = ",\"password\":\"" + sPass + "\"";
            std::string passToSave = sPass;
            std::string m, c, tokenOut;
            HCURSOR oldCur = SetCursor(LoadCursor(NULL, IDC_WAIT));
            bool ok = PeticionAPI(bufNick, OBFA("/api/validate-secure"), m, c, tokenOut, extraJson);
            SetCursor(oldCur);
            if (ok) {
                UsuarioAutenticado = true;
                NickActual = g_serverNick.empty() ? std::wstring(bufNick) : s2ws(g_serverNick);
                UltimoDesafio = c;
                SessionToken = tokenOut;
                {   // v9.1: dejar el token nuevo escrito antes de que se abra el juego
                    std::wstring rj = CargarRutaJuego();
                    if (!rj.empty()) InyectarTokenEnJuego(rj, SessionToken, GetHWID(), ws2s(NickActual));
                }
                MyHWIDLegacy = GetHWIDLegacy();
                MyHWID = GetHWID();
                MyMAC = GetMAC();
                MySteamID = GetSteamID64();
                EstadoBoton = 0;
                SaveCredentials(ws2s(NickActual), passToSave);
                g_savedPassPlain = passToSave;
                {   // listas extra del anticheat (web): en segundo plano, no traba la pantalla
                    HANDLE hl = (HANDLE)_beginthreadex(NULL, 0, HiloCargarListasWeb, NULL, 0, NULL);
                    if (hl) CloseHandle(hl);
                }
                SecureZeroMemory((void*)sPass.data(), sPass.size());
                SecureZeroMemory((void*)passToSave.data(), passToSave.size());
                if (g_pcJustLinked) {
                    ForjMsg(hWnd, L"PC vinculada",
                        L"Tu PC se vincul\u00F3 correctamente a tu cuenta.\n\n"
                        L"Se guardaron tu HWID y MAC. Ya pod\u00E9s activar la protecci\u00F3n.", FM_OK);
                }
                g_navSel = 1; g_wvPendiente.clear(); g_wvUrl.clear(); g_wvTitulo.clear();
                PedirTokenWeb();   // v10.0: sesion web del panel (en segundo plano)
                SwitchScreen(Screen::MAIN);
            }
            else {
                SecureZeroMemory((void*)sPass.data(), sPass.size());
                SecureZeroMemory((void*)passToSave.data(), passToSave.size());
                MensajeServidor(hWnd, m, "El servidor no responde. Revis\xC3\xA1 tu conexi\xC3\xB3n o visit\xC3\xA1 www.forjarex.com",
                    L"Acceso denegado", FM_ERR);
            }
            break;
        }

        if (id == 10) {
            wchar_t bufNick[64] = { 0 }; GetWindowTextW(hRegNickEdit, bufNick, 64);
            wchar_t bufEmail[128] = { 0 }; GetWindowTextW(hRegEmailEdit, bufEmail, 128);
            wchar_t bufP1[32] = { 0 }; GetWindowTextW(hRegPassEdit, bufP1, 32);
            wchar_t bufP2[32] = { 0 }; GetWindowTextW(hRegPass2Edit, bufP2, 32);
            if (wcslen(bufNick) == 0) { ForjMsg(hWnd, L"Falta el usuario", L"Ingres\u00E1 un nombre de usuario.", FM_WARN); break; }
            std::string sEmail = ws2s(bufEmail);
            if (sEmail.empty() || sEmail.find('@') == std::string::npos) { ForjMsg(hWnd, L"Email inv\u00E1lido", L"Ingres\u00E1 un correo electr\u00F3nico v\u00E1lido.", FM_WARN); break; }
            if (wcscmp(bufP1, bufP2) != 0) {
                ForjMsg(hWnd, L"No coinciden", L"Los c\u00F3digos de acceso no coinciden.", FM_WARN);
                SecureZeroMemory(bufP1, sizeof(bufP1)); SecureZeroMemory(bufP2, sizeof(bufP2)); break;
            }
            std::string sPass = ws2s(bufP1);
            SecureZeroMemory(bufP1, sizeof(bufP1)); SecureZeroMemory(bufP2, sizeof(bufP2));
            bool passValida = (sPass.length() >= 4 && sPass.length() <= 20);
            if (passValida) for (char c2 : sPass) if (c2 < '0' || c2 > '9') { passValida = false; break; }
            if (!passValida) {
                ForjMsg(hWnd, L"C\u00F3digo inv\u00E1lido", L"El c\u00F3digo de acceso debe ser solo n\u00FAmeros (4 a 20 d\u00EDgitos).", FM_WARN);
                SecureZeroMemory((void*)sPass.data(), sPass.size()); break;
            }
            std::string m2, c2, tokenOut;
            std::string extraJson = ",\"password\":\"" + sPass + "\",\"email\":\"" + JsonEscape(sEmail) + "\"";
            SecureZeroMemory((void*)sPass.data(), sPass.size()); sPass.clear();
            HCURSOR oldCur = SetCursor(LoadCursor(NULL, IDC_WAIT));
            bool ok = PeticionAPI(bufNick, OBFA("/api/register-launcher"), m2, c2, tokenOut, extraJson);
            SetCursor(oldCur);
            if (ok) {
                MensajeServidor(hWnd, m2, "Registro exitoso. Ya pod\xC3\xA9s iniciar sesi\xC3\xB3n ac\xC3\xA1 o en la web.",
                    L"Registro exitoso", FM_OK);
                SetWindowTextW(hRegNickEdit, L""); SetWindowTextW(hRegEmailEdit, L"");
                SetWindowTextW(hRegPassEdit, L""); SetWindowTextW(hRegPass2Edit, L"");
                SwitchScreen(Screen::LOGIN);
            }
            else {
                MensajeServidor(hWnd, m2, "El servidor no responde. Revis\xC3\xA1 tu conexi\xC3\xB3n o visit\xC3\xA1 www.forjarex.com",
                    L"Error", FM_ERR);
            }
            break;
        }

        if (id == 1) {
            if (EstadoBoton == 1) {
                EsperandoHL = false; EstadoBoton = 0;
                ApplyLayout(); RedibujarTodo();
                break;
            }
            if (!AntiCheatActivo && UsuarioAutenticado && !EsperandoHL) {
                if (!VerificarCSNoAbierto(true)) break;
                if (!VerificarWindowsSeguro(hWnd)) break;   // v9.5: modo prueba / drivers sin firma
                if (!RenovarTokenSesion(hWnd)) break;   // v9.3: token nuevo por activacion
                EsperandoHL = true;
                EstadoBoton = 1;
                // v10.0: se cierra la plataforma (WebView2 y sus procesos) y la
                // ventana vuelve a la compacta ANTES de esperar el CS.
                ActualizarModo();
                _beginthread(WaitForHLThread, 0, NULL);
                ApplyLayout(); RedibujarTodo();
            }
            break;
        }
        break;
    }

    case WM_DRAWITEM:
        DrawButton((LPDRAWITEMSTRUCT)lParam);
        return TRUE;

    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, C_TEXT);
        SetBkColor(hdc, C_SURFACE2);
        return (LRESULT)Br(C_SURFACE2);
    }

    case WM_DESTROY:
        DestruirWebView();
        ApagarEtwAlSalir();
        if (UsuarioAutenticado) {
            BorrarTokenDeJuego(RutaJuegoDetectada.empty() ? CargarRutaJuego() : RutaJuegoDetectada);
            ReportDisconnect();
        }
        if (g_uiTimer) { KillTimer(hWnd, g_uiTimer); g_uiTimer = 0; }
        if (g_hMutex) { ReleaseMutex(g_hMutex); CloseHandle(g_hMutex); g_hMutex = NULL; }
        if (g_memDC) { SelectObject(g_memDC, g_memOldBmp); DeleteObject(g_memBmp); DeleteDC(g_memDC); g_memDC = NULL; }
        {
            HFONT fonts[] = { hFontTitle, hFontH1, hFontH2, hFontBody, hFontLabel, hFontSmall,
                              hFontSmallB, hFontBtn, hFontInput, hFontBig, hFontMono, hFontLogo, hFontSym };
            for (HFONT f : fonts) if (f) DeleteObject(f);
        }
        LiberarCacheGDI();
        PostQuitMessage(0);
        return 0;

    default:
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
    return 0;
}

// ============================================================
//  WinMain
// ============================================================
int WINAPI WinMain(HINSTANCE hI, HINSTANCE hP, LPSTR lp, int nS) {
    HashPropioExe();   // v9.5: se calcula una vez al arrancar (antes de los hilos)

    g_hMutex = CreateMutexW(NULL, TRUE, L"ForjarexAntiCheat_SingleInstance_v5");
    if (!g_hMutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        ForjMsg(NULL, L"Ya est\u00E1 abierto", L"FORJAREX Anti-Cheat ya se est\u00E1 ejecutando.", FM_WARN);
        if (g_hMutex) CloseHandle(g_hMutex);
        return 0;
    }

    if (DetectarDebugger() && !g_debugSoloTiempo) {   // solo por tiempos (PC lenta): deja iniciar
        ForjMsg(NULL, L"No se puede iniciar", L"El launcher no puede iniciarse en este equipo en este momento.\nCerr\u00E1 otros programas e intent\u00E1 de nuevo.", FM_ERR);
        ReleaseMutex(g_hMutex); CloseHandle(g_hMutex); return 0;
    }

    InitializeCriticalSection(&g_csGameProcess);
    InitializeCriticalSection(&g_csUi);
    InicializarCaches();
    IniciarGdiplus();
    g_LauncherPID = GetCurrentProcessId();
    InitWinsock();
    srand(GetTickCount());

    MyHWIDLegacy = GetHWIDLegacy();
    MyHWID = GetHWID();
    MyMAC = GetMAC();
    MySteamID = GetSteamID64();

    if (!EsAdministrador()) {
        ForjMsg(NULL, L"Falta administrador", L"Ten\u00E9s que ejecutar el launcher como ADMINISTRADOR.", FM_ERR);
        CleanupWinsock(); ReleaseMutex(g_hMutex); CloseHandle(g_hMutex);
        return 0;
    }

    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);

    // v10.0: WebView2 (panel de la plataforma) necesita COM en modo STA en el
    // hilo de la ventana. Si fallara, el panel muestra el error y el
    // anti-cheat sigue funcionando igual.
    HRESULT hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpszClassName = L"Forjarex_AC_v8";
    wc.lpfnWndProc = WndProc;
    wc.hbrBackground = NULL;
    wc.hInstance = hI;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    // v9.5: si el .exe tiene un icono propio (agregado en Visual Studio como
    // recurso .ico), se usa ese en la ventana y en la barra de tareas. Si no
    // tiene, queda el escudo de Windows como antes.
    {
        HICON icG = NULL, icC = NULL; wchar_t self[MAX_PATH] = { 0 };
        if (GetModuleFileNameW(NULL, self, MAX_PATH)) ExtractIconExW(self, 0, &icG, &icC, 1);
        wc.hIcon = icG ? icG : LoadIcon(NULL, IDI_SHIELD);
        wc.hIconSm = icC ? icC : (icG ? icG : LoadIcon(NULL, IDI_SHIELD));
    }
    wc.style = CS_DROPSHADOW;
    RegisterClassExW(&wc);

    RECT wa; SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int px = wa.left + ((wa.right - wa.left) - WND_W) / 2;
    int py = wa.top + ((wa.bottom - wa.top) - WND_H) / 2;

    hMainWnd = CreateWindowExW(
        0, wc.lpszClassName, L"FORJAREX Anti-Cheat",
        WS_POPUP | WS_CLIPCHILDREN | WS_MINIMIZEBOX | WS_SYSMENU,
        px, py, WND_W, WND_H,
        NULL, NULL, hI, NULL);
    if (!hMainWnd) return 0;

    ShowWindow(hMainWnd, SW_SHOW);
    UpdateWindow(hMainWnd);
    SetFocus(hLoginNickEdit);

    if (!VerificarCSNoAbierto()) { DestroyWindow(hMainWnd); return 0; }

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    if (SUCCEEDED(hrCom)) CoUninitialize();
    CleanupWinsock();
    return 0;
}