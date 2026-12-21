// =====================================================================
//  LADO REHLDS (v3.12) - se compila SOLO con -DFORJ_REH_TU, sin amxxmodule.h ni hlsdk.
//  Hook de SV_StartSound: pregunta a FORJ_SndDecide (abajo, en el lado AMXX) y reenvia a mano.
// =====================================================================
#ifdef FORJ_REH_TU
#include <stdint.h>   // uint8_t (mingw no lo trae solo y rehlds_api.h lo usa)
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
// Orden importa: los headers de ReHLDS dependen unos de otros sin incluirse entre si.
//  osconfig.h -> define EXT_FUNC (lo usa interface.h);  maintypes.h -> tipos base;  custom.h -> resource_t / customization_t
#include "osconfig.h"
#include "archtypes.h"
#include "maintypes.h"
#ifdef FORJ_PREDEF_VEC3   // plan B: si const.h sigue sin encontrar vec3_t
  typedef float vec_t;
  typedef vec_t vec3_t[3];
#endif
#include "custom.h"
#include "rehlds_api.h"
#ifdef _WIN32
  #include <windows.h>
#else
  #include <dlfcn.h>
  // glibc >= 2.34 movio dlopen/dlsym a libc con version GLIBC_2.34 (el .so no cargaria en servidores viejos).
  // Se pide la version antigua, igual que hace glibc_compat.h con el resto de simbolos.
  #if defined(__linux__) && defined(__i386__)
    __asm__(".symver dlopen,dlopen@GLIBC_2.1");
    __asm__(".symver dlsym,dlsym@GLIBC_2.0");
  #endif
#endif

extern "C" unsigned FORJ_SndDecide(int recipients, void* entity, int flags, unsigned* sendMask, float* org, const char* sample);

typedef void* (*FORJ_IfaceFn)(const char*, int*);
static IRehldsApi* g_rehApi = NULL;
static const RehldsFuncs_t*  g_rehFuncs  = NULL;
static IRehldsHookchains*    g_rehChains = NULL;
static IRehldsServerStatic*  g_rehSvs    = NULL;

static void FORJ_SV_StartSound(IRehldsHook_SV_StartSound* chain, int recipients, edict_t* entity, int channel,
                               const char* sample, int volume, float attenuation, int flags, int pitch) {
    unsigned sendMask = 0;
    float org[3] = { 0, 0, 0 };   // el origen lo completa el lado AMXX (aca edict_t es un tipo incompleto)
    unsigned blocked = FORJ_SndDecide(recipients, (void*)entity, flags, &sendMask, org, sample);
    if (!blocked) { chain->callNext(recipients, entity, channel, sample, volume, attenuation, flags, pitch); return; }
    for (int h = 1; h <= 32; h++) {
        if (!(sendMask & (1u << (h - 1)))) continue;
        auto cl = g_rehSvs->GetClient(h - 1);
        if (!cl) continue;
        g_rehFuncs->SV_EmitSound2(entity, cl, channel, sample, (float)volume / 255.0f, attenuation, flags, pitch, 0, org);
    }
}

static void RehInfo(char* info, int n, const char* msg) { snprintf(info, n, "%s", msg); }

extern "C" int FORJ_RehInit(char* info, int infoLen) {
    FORJ_IfaceFn fn = NULL;
#ifdef _WIN32
    HMODULE hEng = GetModuleHandleA("swds.dll");
    if (!hEng) hEng = GetModuleHandleA("hw.dll");
    if (!hEng) hEng = GetModuleHandleA("sw.dll");
    if (hEng) fn = (FORJ_IfaceFn)GetProcAddress(hEng, "CreateInterface");
#else
    void* hEng = dlopen("engine_i486.so", RTLD_NOW | RTLD_NOLOAD);
    if (hEng) fn = (FORJ_IfaceFn)dlsym(hEng, "CreateInterface");
#endif
    if (!fn) { RehInfo(info, infoLen, "ReHLDS no detectado (el servidor usa el motor original)"); return 0; }
    int ret = 0;
    g_rehApi = (IRehldsApi*)fn(VREHLDS_HLDS_API_VERSION, &ret);
    if (!g_rehApi) { RehInfo(info, infoLen, "este ReHLDS no ofrece la API que se necesita (actualizalo)"); return 0; }
    if (g_rehApi->GetMajorVersion() != REHLDS_API_VERSION_MAJOR) {
        snprintf(info, infoLen, "version mayor de la API de ReHLDS distinta (%d)", g_rehApi->GetMajorVersion());
        g_rehApi = NULL; return 0;
    }
    g_rehFuncs = g_rehApi->GetFuncs();
    g_rehChains = g_rehApi->GetHookchains();
    g_rehSvs = g_rehApi->GetServerStatic();
    if (!g_rehFuncs || !g_rehChains || !g_rehSvs) { RehInfo(info, infoLen, "ReHLDS no entrego las funciones necesarias"); return 0; }
    g_rehChains->SV_StartSound()->registerHook(&FORJ_SV_StartSound);
    snprintf(info, infoLen, "ReHLDS API %d.%d", g_rehApi->GetMajorVersion(), g_rehApi->GetMinorVersion());
    return 1;
}

extern "C" void FORJ_RehShutdown() {
    if (g_rehChains) g_rehChains->SV_StartSound()->unregisterHook(&FORJ_SV_StartSound);
}

#else   // ======== LADO AMXX: todo el modulo ========

// =====================================================================
//  FORJAREX Anti-Cheat - Modulo AMXX v1.0.1 (scrims verificadas + mapa de calor; la
//  version real esta en moduleconfig.h -> MODULE_VERSION. Lo de abajo es el
//  historial interno de desarrollo, v3.x)
//  v3.11:  ANTI-ESP POR SONIDO: los cheats dibujaban la caja del enemigo con el ORIGEN del
//          paquete de sonido (pasos, recarga, salto...), que viaja con la posicion real aunque
//          el jugador este tras una pared. Ahora, a quien NO tiene launcher, el sonido de un
//          enemigo que no ve (mismas reglas que AddToFullPack) NO se le manda; al resto de los
//          jugadores se les manda igual (por destinatario). Cvar forjarex_wh_sound (1/0).
//          REQUIERE ReHLDS y compilar con rehlds_api.h (ver bloque "ANTI-ESP POR SONIDO").
//          Sin ReHLDS el modulo funciona igual, solo queda el anti-WH visual.
//  v3.10:  ANTI-WALLHACK / ANTI-ESP (estilo WHBlocker) solo para quien NO tiene
//          launcher: hook AddToFullPack con traceline; no se le manda el enemigo
//          que no ve. Cvars forjarex_wh (1/0) y forjarex_wh_team (0/1).
//          REQUIERE en moduleconfig.h:  #define FN_AddToFullPack AddToFullPack
//                                       #define FN_AddToFullPack_Post AddToFullPack_Post
//          forjarex_wh_mode 1 = al oculto se le manda una posicion falsa (anti ESP box)
//  v3.9.6: PARTIDA VERIFICADA (scrims): cuando la API avisa en la respuesta de
//          /api/server/report que en este servidor hay una partida verificada,
//          se le exige la proteccion a TODOS: quien no la tiene recibe avisos y
//          tiene matchGrace segundos (3 min) para activarla; si no, kick. La
//          cuenta se guarda por IP (reconectar sin proteccion no la reinicia).
//          El reporte manda "match" con el id recibido (confirmacion a la API).
//          MAPA DE CALOR: si /health trae "heatmap":true, en cada muerte se
//          guarda la posicion (x, y) del que mato y del que murio; van con las
//          stats ("kp" / "dp") junto con el mapa ("map"). Apagado no se toma nada.
//  v3.9.5: si la API se reinicia o tiene un corte, a los jugadores que ya
//          estaban verificados se les dice "Reconectando... no salgas" (no
//          "tu sesion vencio"), se reintenta cada 3 s y al volver se les avisa
//          que ya estan PROTEGIDOS. Los avisos de caida/vuelta aclaran que no
//          hace falta reconectar.
//          VERSIONES: la del panel es la MINIMA (un modulo igual o mas nuevo
//          funciona; antes tenia que ser exactamente "1.0.0"). Launcher mas
//          viejo que el minimo del panel -> "launcher desactualizado".
//          HUD con el motivo real: MODULO DESACTUALIZADO / EN MANTENIMIENTO /
//          SIN CONEXION / NO RESPONDE / CLAVE RECHAZADA.
//          Un /health fallido suelto ya no deja el servidor desprotegido
//          (hacen falta 2 seguidos): sin "apagones" por un reinicio de la API.
//          LOG PROPIO: addons/amxmodx/logs/forjarex/forjarex_AAAAMMDD.log
//          (con forjarex_debug 1 se anota todo: cada pedido a la API y su respuesta).
//
//  v3.9.4: PUERTO AUTOMATICO: se detecta el puerto UDP real en el que escucha
//          el servidor (antes se leia la cvar "port" y a veces no coincidia).
//          forjarex_port <n> lo fuerza a mano. forjarex_status muestra de donde sale.
//          forjarex_public_ip acepta "IP" o "IP:puerto" (antes "IP:puerto" rompia el puerto).
////  v3.9.3: el lote de stats incluye "server":"ip:puerto" (ranking por servidor).
//          El "ts" del lote se renueva en cada reintento (antes un lote demorado
//          quedaba rechazado para siempre y el servidor dejaba de mandar stats).
//
//  v3.9.2: stats por arma con SINONIMOS (kWeaponSyn): "glock18" -> glock,
//          "mp5navy"/"navy" -> mp5, "grenade" -> he, etc. Se agregan sg550 y
//          g3sg1 (ahora cuentan las 26 armas de CS 1.6). Con forjarex_debug 1
//          se avisa en el log si llega un arma que no esta en la lista.
//
//  v3.9: - Tag de equipo: los jugadores protegidos juegan como "TAG Nick" (el
//          tag lo elige el jugador en la web; sin equipo = solo el nick). No se
//          puede cambiar desde el juego.
//        - verify-session manda la IP:puerto de este servidor (la web muestra en
//          que servidor juega cada miembro de un equipo).
//        - El reporte a la web incluye el nombre del servidor (hostname) y la
//          lista de jugadores (nombre, frags, estado del anti-cheat, tiempo)
//          para la pagina /en-vivo.
//        - Broadcast / mensajes automaticos: manda el puerto (cada servidor
//          recibe su mensaje) y entiende colores (\u0001 \u0003 \u0004).
//
//  v3.8.3: se quitaron los comandos de chat (/forjarexhud, /forjarexmas,
//          /forjarexmenos, /forjarexlista) y el aviso periodico que los anunciaba.
//          El HUD se muestra siempre completo.
//  v3.8.2: la gracia del forj_check se cuenta desde el ultimo forj_check
//          confirmado (un desafio perdido ya no marca SIN ANTI-CHEAT).
//
//  v3.8.1: ReadToken ignora lecturas vacias de _forjtoken despues de la primera
//          (al poner la etiqueta (FORJ-OFF) el userinfo llegaba sin el token y
//          se marcaba "token_cambiado" por error, bloqueando al jugador).
//
//  Protocolo (igual que server.js y LauncherAC.cpp v8.9):
//   1. El launcher escribe en autoexec.cfg:  setinfo _forjtoken <TOKEN>
//   2. El modulo verifica cada 10 s con /api/integrity/verify-session
//      mandando token + IP del jugador + SteamID64 que ve el servidor.
//      La API exige: heartbeat del launcher, misma IP publica launcher/juego,
//      SteamID igual al de la sesion del launcher (si usa Steam), y no baneado.
//   3. Prueba "launcher en ESTA PC": /set-challenge + "forj_check N1 + N2"
//      en la consola del jugador. El launcher lo lee de la RAM de hl.exe.
//   4. Anti-manipulacion del token en el propio servidor:
//        - token con formato invalido      -> se ignora (= sin launcher)
//        - token cambiado durante la partida -> token_cambiado
//        - mismo token en 2 jugadores        -> token_duplicado
//      Un token copiado/robado no sirve: falla IP, SteamID o el forj_check.
//
//  forjarex_kick 1 -> los jugadores sin launcher NO entran (se rechazan al
//                     conectar o se kickean con el motivo).
//  forjarex_kick 0 -> entran con la etiqueta (FORJ-OFF).
//  Los baneados se kickean SIEMPRE.
//
//  v3.8: stats de combate (kills, muertes, HS, armas, rondas) via DeathMsg/TeamInfo,
//        enviadas a /api/stats/report atadas al token.
//  v3.7: IP publica AUTOMATICA (la informa la API en /health); forjarex_public_ip
//        queda solo para forzar otra IP.
//  v3.6: el desafio forj_check manda la IP:puerto de este servidor a la API.
//  v3.5: aviso de modulo desactualizado (HUD + chat c/60 s), mensaje fijo
//        c/60 s, regla del nombre c/60 s y mensaje al azar c/5 min.
//  v3.4: "servidor DESPROTEGIDO" cuando FORJAREX no puede verificar (API caida,
//        sin respuesta, mantenimiento, modulo desactualizado o clave rechazada),
//        con aviso en el chat de cada interrupcion y de la vuelta.
//  v3.3:
//   - HUD en 3 bloques abajo a la izquierda: titulo, servidor (rojo si no
//     conecta a la API, verde si conecta) y tu estado (verde con anti-cheat,
//     rojo sin anti-cheat), segun los latidos.
//   - Aviso en el chat cuando un jugador se cambia el nombre, explicando
//     por que lleva (o no) la etiqueta (FORJ-OFF).
//   - Al terminar cada ronda: resumen en el chat de todos los jugadores con
//     su estado (y lista detallada en la consola de cada jugador).
//     REQUIERE en moduleconfig.h:   #define FN_AlertMessage AlertMessage
//   - Chat con colores (SayText). Si no esta disponible, chat normal.
//
//  La red corre en un hilo aparte. Windows: HTTPS (WinHTTP). Linux: HTTP.
// =====================================================================
#include "amxxmodule.h"

// v3.10: AddToFullPack_Post necesita los CAMPOS de entity_state_s (el SDK de AMXX solo la
// declara). Se intenta el header real de HLSDK (common/entity_state.h); si tu build no lo
// encuentra, se usa una copia local con el MISMO layout (hasta weaponmodel, que es lo unico que se toca).
#if defined(__has_include)
  #if __has_include("entity_state.h")
    #include "entity_state.h"
    #define FORJ_ENTSTATE_OK
  #elif __has_include("common/entity_state.h")
    #include "common/entity_state.h"
    #define FORJ_ENTSTATE_OK
  #elif __has_include("../common/entity_state.h")
    #include "../common/entity_state.h"
    #define FORJ_ENTSTATE_OK
  #elif __has_include("hlsdk/common/entity_state.h")
    #include "hlsdk/common/entity_state.h"
    #define FORJ_ENTSTATE_OK
  #endif
#endif
#ifndef FORJ_ENTSTATE_OK
// Copia del layout de HLSDK (common/entity_state.h). color24 = 3 bytes, qboolean = int.
struct entity_state_s {
    int entityType; int number; float msg_time; int messagenum;
    float origin[3]; float angles[3];
    int modelindex; int sequence; float frame; int colormap;
    short skin; short solid; int effects; float scale;
    unsigned char eflags;
    int rendermode; int renderamt; unsigned char rendercolor[3]; int renderfx;
    int movetype; float animtime; float framerate; int body;
    unsigned char controller[4]; unsigned char blending[4];
    float velocity[3]; float mins[3]; float maxs[3];
    int aiment; int owner; float friction; float gravity;
    int team; int playerclass; int health; int spectator; int weaponmodel;
};
#endif
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <time.h>

#ifdef _WIN32
  #include <windows.h>
  #include <winhttp.h>
  #define SLEEP_MS(ms) Sleep(ms)
#else
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <pthread.h>
  #include <sys/stat.h>
  #define SLEEP_MS(ms) usleep((ms) * 1000)
#endif

#ifndef SVC_TEMPENTITY
  #define SVC_TEMPENTITY 23
#endif
#ifndef TE_TEXTMESSAGE
  #define TE_TEXTMESSAGE 29
#endif

// =====================================================================
//  CONFIGURACION FIJA (va DENTRO del modulo, no en el .cfg)
//  La clave tiene que ser IGUAL a SERVER_KEY de server.js.
// =====================================================================
#define FORJ_API_HOST         "api.forjarex.com"
#define FORJ_SERVER_KEY       "FORJAREX_SERVER_LINK_2026_CAMBIA_ESTO"
// v3.9.5: la version del modulo es MODULE_VERSION (moduleconfig.h). El panel
// (Configuracion global -> Version Modulo) es la version MINIMA: un modulo
// igual o MAS NUEVO que la del panel funciona; uno mas viejo queda DESACTUALIZADO.

#define TAG_FORZADO           "(FORJ-OFF)"
#define MAX_PLAYERS           32

#define CONNECT_GRACE         4.0f    // seg. antes de la primera verificacion
#define VERIFY_INTERVAL       5.0f    // la API responde no_heartbeat a los 9 s sin latido (el launcher late cada 3 s): etiqueta en 9-14 s
#define CHALLENGE_EVERY       45.0f   // la API da por bueno el forj_check 90 s
#define COLOC_GRACE           75.0f   // tiempo para que el launcher resuelva el forj_check
#define TRANSIENT_GRACE       25.0f   // fallos que pueden ser momentaneos (heartbeat, etc.)
#define HEALTH_EVERY_MS       10000
#define REPORT_EVERY_MS       30000
#define BROADCAST_EVERY_MS    10000
#define HTTP_TIMEOUT_SEC      4

// ---- HUD / chat ----
// El HUD son 3 bloques separados (cada uno con su canal y su color),
// abajo a la izquierda, arriba de la vida y por debajo de la mitad de la pantalla.
#define HUD_X                 -1.0f   // -1 = CENTRADO horizontal (0.0 = izquierda, 1.0 = derecha)
#define HUD_Y                 0.02f   // linea de arriba: parte SUPERIOR de la pantalla (0.0 = arriba, 1.0 = abajo)
#define HUD_LINE              0.03f   // separacion entre bloques (alcanza tambien en 800x600)
#define HUD_CH_TITLE          2       // canales TE_TEXTMESSAGE (1..4)
#define HUD_CH_SERVER         3
#define HUD_CH_PLAYER         4
#define HUD_EVERY             2.0f    // refresco normal (ademas se refresca al cambiar un estado)
#define SERVER_BEAT_STALE     35      // seg. sin latido OK de la API -> "SIN RESPUESTA"
#define PLAYER_BEAT_STALE     25.0f   // seg. sin verificacion OK del jugador -> "esperando latido"
#define NAMECHANGE_COOLDOWN   3.0f    // anti-spam del aviso de cambio de nombre
#define ROUND_SUMMARY_DELAY   1.0f    // seg. despues del fin de ronda para mandar el resumen
#define SUMMARY_ONE_PER_LINE  8       // hasta 8 jugadores: uno por linea; mas: varios por linea
#define SUMMARY_EVERY         180.0f  // si el hook de ronda no esta, mandar el resumen cada X seg

// Colores del chat de CS 1.6 (SayText). Van como literales separados para
// que el compilador no los mezcle con la letra siguiente (ej. "\x04C").
#define C_DEF   "\x01"
#define C_TEAM  "\x03"
#define C_GREEN "\x04"

// ---- Mensajes automaticos en el chat ----
#define INFO_EVERY            180.0f   // "Este servidor utiliza FORJAREX..."
#define NICKRULE_EVERY        800.0f   // regla del nombre (desfasado 30 s del anterior)
#define IPINFO_EVERY          1500.0f   // "...esta configurado a la IP: x" (desfasado 15 s)
#define AD_EVERY              300.0f  // mensaje al azar de la lista de abajo
#define FORJ_WEB              "www.forjarex.com"

static const char* const kAds[] = {
    "Visita el foro para enterarte de los nuevos torneos: " C_GREEN FORJ_WEB "/foro",
    "Torneos y equipos de CS 1.6 en " C_GREEN FORJ_WEB "/torneos",
    "Viste a un jugador sospechoso? Reportalo en " C_GREEN FORJ_WEB "/reportar",
    "Problemas con el launcher? Abri un ticket en el foro: " C_GREEN FORJ_WEB "/foro",
    "Descarga el launcher anti-cheat FORJAREX en " C_GREEN FORJ_WEB "/productos",
    "Te sancionaron por error? Pedi la revision en " C_GREEN FORJ_WEB "/desban",
};
#define NUM_ADS ((int)(sizeof(kAds) / sizeof(kAds[0])))

// ---- Stats de combate ----
#define STATS_FLUSH_EVERY     30.0f   // mandar las stats acumuladas a la API cada X seg
#define HEAT_PTS              24      // posiciones por jugador y tipo entre envios (mapa de calor)
#define MATCH_WARN_EVERY      30.0f   // aviso a los que no tienen proteccion en una partida verificada
#ifndef FL_PROXY
  #define FL_PROXY            (1 << 20)   // HLTV
#endif
// Mismos nombres que CS_WEAPONS en server.js. El indice en dWeap[] = aca.
// Son TODAS las armas que pueden matar en CS 1.6 (26).
static const char* const kWeapons[] = {
    "ak47","m4a1","awp","scout","deagle","usp","glock","famas","galil","aug",
    "sg552","mp5","p90","ump45","tmp","mac10","m3","xm1014","m249","fiveseven",
    "p228","elites","knife","he","sg550","g3sg1"
};
#define NUM_WEAPONS ((int)(sizeof(kWeapons) / sizeof(kWeapons[0])))

// Sinonimos de cada arma (v3.9.2). El nombre que llega del juego se normaliza
// (minusculas, sin "weapon_", sin guiones/puntos/espacios) y se compara EXACTO
// contra esta lista. Incluye: el nombre interno de CS 1.6 (el que manda el
// DeathMsg, ej. "glock18", "mp5navy", "grenade", "elite"), el nombre del menu
// de compra de CS 1.6 (ej. "Krieg 552", "IDF Defender") y los nombres comunes.
// Escribirlos YA normalizados (minusculas, solo letras y numeros).
struct WeaponSyn { const char* canon; const char* syn[12]; };
static const WeaponSyn kWeaponSyn[] = {
    { "ak47",      { "ak47", "ak", "cv47", "kalashnikov", NULL } },
    { "m4a1",      { "m4a1", "m4", "m4a1s", "maverick", "maverickm4a1", "colt", "coltm4a1", NULL } },
    { "awp",       { "awp", "awm", "magnum", "magnumsniper", "magnumsniperrifle", NULL } },
    { "scout",     { "scout", "ssg08", "schmidtscout", NULL } },
    { "deagle",    { "deagle", "deserteagle", "nighthawk", "nighthawk50c", NULL } },
    { "usp",       { "usp", "usp45", "usps", "km45", "km45tactical", "kmtactical", NULL } },
    { "glock",     { "glock", "glock18", "glock18c", "9x19", "9x19mm", "9x19mmsidearm", NULL } },
    { "famas",     { "famas", "clarion", "clarion556", NULL } },
    { "galil",     { "galil", "idf", "defender", "idfdefender", "galilar", NULL } },
    { "aug",       { "aug", "bullpup", "steyraug", NULL } },
    { "sg552",     { "sg552", "sg553", "krieg552", NULL } },
    { "mp5",       { "mp5", "mp5navy", "navy", "mp5n", "mp5sd", "kmsmg", "kmsubmachinegun", NULL } },
    { "p90",       { "p90", "esc90", "c90", NULL } },
    { "ump45",     { "ump45", "ump", "kmump45", "kmump", NULL } },
    { "tmp",       { "tmp", "schmidtmp", "schmidtmachinepistol", NULL } },
    { "mac10",     { "mac10", "mac", "ingram", "ingrammac10", NULL } },
    { "m3",        { "m3", "m3super90", "super90", "benellim3", "leone12", "leone12gauge", "leone12gaugesuper", NULL } },
    { "xm1014",    { "xm1014", "xm", "m1014", "autoshotgun", "yg1265", "leoneyg1265", "leoneyg1265auto", NULL } },
    { "m249",      { "m249", "para", "m249para", "esm249", "esm249para", "minimi", NULL } },
    { "fiveseven", { "fiveseven", "five7", "57", "fn57", "fivesevenes", "esfiveseven", NULL } },
    { "p228",      { "p228", "sigp228", "228compact", "compact", NULL } },
    { "elites",    { "elites", "elite", "dualelites", "dualelite", "dualberettas", "berettas", "dual96g", "40dualelites", NULL } },
    { "knife",     { "knife", "cuchillo", "navaja", NULL } },
    { "he",        { "he", "grenade", "hegrenade", "hegren", "hegranada", "granada", NULL } },
    { "sg550",     { "sg550", "krieg550", "krieg550commando", NULL } },
    { "g3sg1",     { "g3sg1", "g3", "d3au1", "d3au", NULL } },
};
#define NUM_WEAPON_SYN ((int)(sizeof(kWeaponSyn) / sizeof(kWeaponSyn[0])))
#define UPDATE_MSG "Modulo FORJAREX Anti-Cheat DESACTUALIZADO" \
                   ". Por favor actualice su modulo en " C_GREEN FORJ_WEB "/productos"


// ---- Ofuscacion: la clave y el host NO quedan como texto en el .dll/.so ----
template <size_t N>
struct ObfStr {
    char d[N];
    constexpr ObfStr(const char (&s)[N]) : d() {
        for (size_t i = 0; i < N; i++) d[i] = (char)(s[i] ^ (char)(0x5A + i * 7));
    }
};
static constexpr ObfStr<sizeof(FORJ_SERVER_KEY)> kObfKey(FORJ_SERVER_KEY);
static constexpr ObfStr<sizeof(FORJ_API_HOST)>   kObfHost(FORJ_API_HOST);

template <size_t N>
static void Deobf(const ObfStr<N>& o, char* out, size_t outSize) {
    size_t n = N < outSize ? N : outSize;
    // volatile: impide que el optimizador descifre en compilacion y deje el texto plano
    const volatile char* src = o.d;
    for (size_t i = 0; i < n; i++) out[i] = (char)(src[i] ^ (char)(0x5A + i * 7));
    out[n - 1] = '\0';
}

// ==================== CVARS (las unicas que ve la comunidad) ====================
static cvar_t cv_kick     = { (char*)"forjarex_kick",      (char*)"0", 0, 0.0f, NULL };
static cvar_t cv_publicip = { (char*)"forjarex_public_ip", (char*)"",  0, 0.0f, NULL };
static cvar_t cv_debug    = { (char*)"forjarex_debug",     (char*)"0", 0, 0.0f, NULL };
// v3.9.4: forzar el puerto a mano (0 = automatico). Solo si la deteccion falla.
static cvar_t cv_port     = { (char*)"forjarex_port",      (char*)"0", 0, 0.0f, NULL };
static int  g_gamePort = 0;          // puerto real detectado (ver DetectGamePort)
static char g_portSrc[64] = "";      // de donde salio
static char g_portCands[160] = "";   // puertos UDP abiertos por el proceso (para forjarex_status)

// ==================== MUTEX / HILO ====================
#ifdef _WIN32
static CRITICAL_SECTION g_lock;
static HANDLE g_thread = NULL;
static void LockInit() { InitializeCriticalSection(&g_lock); }
static void LockFree() { DeleteCriticalSection(&g_lock); }
static void Lock()     { EnterCriticalSection(&g_lock); }
static void Unlock()   { LeaveCriticalSection(&g_lock); }
#else
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_thread;
static void LockInit() { }
static void LockFree() { }
static void Lock()     { pthread_mutex_lock(&g_lock); }
static void Unlock()   { pthread_mutex_unlock(&g_lock); }
#endif
static volatile bool g_threadRun = false;
static bool g_threadStarted = false;

// Host y clave descifrados (solo en memoria)
static char g_host[128];
static char g_key[160];
static char g_keyEsc[200];

// ==================== ESTADO COMPARTIDO (bajo g_lock) ====================
enum { REQ_NONE = 0, REQ_VERIFY, REQ_CHALLENGE };

struct PlayerReq {
    bool pending; int type; int serial;
    char token[80]; char ip[64]; char nick[64]; char steam[24]; int n1, n2;
};
struct PlayerRes {
    bool ready; int type; int serial;
    bool netOk, verified, coLocated, ok;
    char reason[32]; char nick[64]; char tag[24];
};
struct Shared {
    bool apiChecked, apiOnline, apiMaintenance, versionMismatch;
    time_t lastHealthOk;             // ultimo latido OK con la API (/health)
    bool authChecked, authOk;        // la API acepta SERVER_KEY + hora del servidor
    char maintMsg[200];              // mensaje de mantenimiento (si /health lo manda)
    char launcherVer[32];            // v3.9.5: version minima del launcher (panel)
    char panelModVer[32];            // v3.9.5: version minima del modulo (panel)
    char autoIP[64];                 // IP publica de este servidor segun la API (/health)
    bool reportValid; char sip[64]; int sport; char map[64]; int players, maxp; char status[40];
    bool bcReady; char bcMsg[320];
    char logQ[32][240]; int logN;
    int  connState;    // 0 desconocido, 1 ok, 2 sin conexion
    int  reportState;  // 0 nunca, 1 ok, 2 clave/hora, 3 rechazado, 4 sin conexion
    char connInfo[120];              // mensajes del hilo -> log (los escribe el hilo principal)
    PlayerReq req[MAX_PLAYERS + 1];
    PlayerRes res[MAX_PLAYERS + 1];
    char statsJson[8192];   // lote de stats que el hilo manda a /api/stats/report
    char hostname[64];      // nombre del servidor (cvar hostname)
    char listJson[6144];    // lista de jugadores para la web (/en-vivo)
    bool statsBusy;         // hay un lote en vuelo (el hilo reintenta hasta que entra)
    bool heatOn;            // v3.9.6: el staff activo el mapa de calor (/health)
    char matchId[24];       // v3.9.6: partida verificada en este servidor ("" = ninguna)
    char matchName[96];     //         "TAG1 vs TAG2"
    int  matchGrace;        //         segundos para volver protegido (180)
    char statsInfo[300];    // respuesta de /api/stats/report (el hilo -> log del hilo principal)
};
static Shared g_sh;

// ==================== ESTADO DEL HILO PRINCIPAL ====================
enum { ST_PENDING = 0, ST_PROTECTED, ST_NO_AC };

struct Player {
    bool  connected, hasTag, waiting, kicked, tampered, bot;
    int   serial, state;
    float connectTime, nextVerify, lastChallenge, verifiedSince, failSince;
    float lastBeat;      // ultima verificacion OK del jugador (latido launcher<->API)
    bool  transientWarned; // v3.9.5: se le dijo "reconectando..." (corte momentaneo)
    float lastColoc;     // ultima verificacion con forj_check confirmado (coLocated)
    float lastNameMsg;   // anti-spam del aviso de cambio de nombre
    bool  verified, coLocated, needChallenge, tokenSeen;
    int   chN1, chN2;
    char  token[80], ip[64], name[64], accountNick[64], lastReason[32], steam[24];
    char  teamTag[24];   // abreviacion del equipo que eligio mostrar ("" = ninguna)
    // stats acumuladas (deltas) desde el ultimo envio a la API
    int   team;          // 1 = CT, 2 = TERRORIST, 0 = otro/spec (de TeamInfo)
    int   dKills, dDeaths, dHs, dRoundsWon, dRoundsPlayed;
    int   dWeap[NUM_WEAPONS];
    // v3.9.6: posiciones para el mapa de calor (desde el ultimo envio)
    short hkx[HEAT_PTS], hky[HEAT_PTS], hdx[HEAT_PTS], hdy[HEAT_PTS];
    int   hkn, hdn;
};
static Player P[MAX_PLAYERS + 1];

static bool   g_initialized = false;
static bool   g_apiOnline = true, g_apiMaintenance = false, g_versionMismatch = false;
static bool   g_apiChecked = false;
static bool   g_authFail = false;     // la API rechaza la clave o la hora
static bool   g_stale = false;        // hace mucho que no hay latido OK con la API
static char   g_maintMsg[200] = "";
static time_t g_lastHealthOk = 0;
static float  g_lastTick = 0, g_lastHUD = 0, g_lastWarn = 0, g_lastCfgSync = -100;
static bool   g_warnedNoIP = false;
static bool   g_hudDirty = false;
static float  g_summaryAt = 0;      // > 0: hay un resumen de ronda pendiente
static int    g_msgSayText = 0;     // id del mensaje SayText (-1 = no disponible)
static float  g_nextInfo = 0, g_nextNickRule = 0, g_nextAd = 0, g_nextIpInfo = 0;
static float  g_nextSummary = 0;
static bool   g_roundHookSeen = false;   // true si el hook de ronda (AlertMessage) funciona
static float  g_lastStatsFlush = 0;      // ultima vez que se armo el lote de stats
static bool   g_statsFlushNow = false;   // pedir flush ya (al desconectarse alguien / fin de ronda)
static int    g_roundWinner = 0;         // 1 = gano CT, 2 = gano TT, 0 = sin definir
// Captura de mensajes del juego (DeathMsg y TeamInfo) para las stats
static int    g_msgDeath = 0, g_msgTeam = 0;
static int    g_capMsg = 0;              // 0 nada, 1 DeathMsg, 2 TeamInfo
static int    g_capArgc = 0;
static int    g_capByte[4];
static char   g_capStr[40];
static int    g_lastAd = -1;
static const char* g_ipSource = "ninguna";   // de donde salio la IP publica

// ==================== UTILIDADES ====================
// Compara versiones "3.9.5" / "3.10" / "1.0.0" numero por numero.
// <0 si a es mas vieja que b, 0 si son iguales, >0 si a es mas nueva.
static int VerCmp(const char* a, const char* b) {
    for (int k = 0; k < 6; k++) {
        while (*a && (*a < '0' || *a > '9')) a++;
        while (*b && (*b < '0' || *b > '9')) b++;
        if (!*a && !*b) return 0;
        long x = 0, y = 0;
        while (*a >= '0' && *a <= '9') x = x * 10 + (*a++ - '0');
        while (*b >= '0' && *b <= '9') y = y * 10 + (*b++ - '0');
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}

// ---------- ARCHIVO DE LOG PROPIO ----------
// addons/amxmodx/logs/forjarex/forjarex_AAAAMMDD.log  (uno por dia).
// Siempre se anotan los eventos importantes; con forjarex_debug 1 se anota TODO
// (cada pedido a la API y su respuesta, cada cambio de estado, el HUD, etc.).
// Solo lo escribe el hilo principal (el hilo de red encola con NetLog/NetDbg).
static volatile int g_debugOn = 0;     // copia de forjarex_debug (la lee el hilo de red)
static char  g_logDir[256] = "";
static FILE* g_logFile = NULL;
static int   g_logDay = -1;
static void LogFileWrite(const char* tag, const char* msg) {
    time_t t = time(NULL); struct tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    if (!g_logDir[0]) {
        const char* d = MF_BuildPathname("addons/amxmodx/logs/forjarex");
        if (!d || !d[0]) return;
        snprintf(g_logDir, sizeof(g_logDir), "%s", d);
#ifdef _WIN32
        CreateDirectoryA(g_logDir, NULL);
#else
        mkdir(g_logDir, 0755);
#endif
    }
    if (!g_logFile || g_logDay != tmv.tm_yday) {
        if (g_logFile) { fclose(g_logFile); g_logFile = NULL; }
        char path[320];
        snprintf(path, sizeof(path), "%s/forjarex_%04d%02d%02d.log", g_logDir, tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
        g_logFile = fopen(path, "a");
        g_logDay = tmv.tm_yday;
        if (!g_logFile) return;
    }
    char clean[700]; int o = 0;
    for (const unsigned char* c = (const unsigned char*)msg; *c && o < (int)sizeof(clean) - 1; c++)
        if (*c >= 0x20) clean[o++] = (char)*c;   // sin codigos de color
    clean[o] = '\0';
    fprintf(g_logFile, "%02d:%02d:%02d %s%s\n", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, tag, clean);
    fflush(g_logFile);
}
static void LogFileClose() { if (g_logFile) { fclose(g_logFile); g_logFile = NULL; } }
// Todo va al log de AMXX Y a la consola del servidor
static void Log(const char* fmt, ...) {
    char b[600]; va_list a; va_start(a, fmt); vsnprintf(b, sizeof(b), fmt, a); va_end(a);
    MF_Log("%s", b);
    MF_PrintSrvConsole((char*)"[FORJAREX] %s\n", b);
    LogFileWrite("", b);
}
// Cartel grande en la consola del servidor (y en el log) cuando el modulo es
// mas viejo que la version minima del panel.
static char g_panelMin[32] = "";   // ultima version minima vista (hilo principal)
static void BannerDesactualizado() {
    const char* bar = "==================================================================";
    MF_PrintSrvConsole((char*)"\n%s\n", bar);
    MF_PrintSrvConsole((char*)"  MODULO DE FORJAREX ANTI CHEAT DESACTUALIZADO - ACTUALIZAR EN LA PLATAFORMA\n");
    MF_PrintSrvConsole((char*)"  Este modulo: v%s  |  minimo requerido: v%s\n", MODULE_VERSION, g_panelMin[0] ? g_panelMin : "?");
    MF_PrintSrvConsole((char*)"  Mientras no lo actualices este servidor NO protege a nadie.\n");
    MF_PrintSrvConsole((char*)"  Descarga la version nueva en forjarex.com/productos\n");
    MF_PrintSrvConsole((char*)"%s\n\n", bar);
    MF_Log("MODULO DE FORJAREX ANTI CHEAT DESACTUALIZADO - ACTUALIZAR EN LA PLATAFORMA (modulo v%s, minimo v%s)", MODULE_VERSION, g_panelMin);
    LogFileWrite("", "MODULO DE FORJAREX ANTI CHEAT DESACTUALIZADO - ACTUALIZAR EN LA PLATAFORMA");
}
static void Dbg(const char* fmt, ...) {
    if (CVAR_GET_FLOAT("forjarex_debug") < 1.0f) return;
    char b[600]; va_list a; va_start(a, fmt); vsnprintf(b, sizeof(b), fmt, a); va_end(a);
    MF_Log("[debug] %s", b);
    MF_PrintSrvConsole((char*)"[FORJAREX][debug] %s\n", b);
    LogFileWrite("[debug] ", b);
}
static void CopyStr(char* dst, const char* src, size_t n) {
    if (!src) src = "";
    size_t i = 0;
    for (; i + 1 < n && src[i]; i++) dst[i] = src[i];
    dst[i] = '\0';
}
// Saca los codigos de color (\x01..\x04) para el log / chat sin colores
static void StripColors(const char* in, char* out, int n) {
    int o = 0;
    for (const unsigned char* p = (const unsigned char*)in; *p && o < n - 1; p++)
        if (*p >= 0x20 || *p == '\n') out[o++] = (char)*p;
    out[o] = '\0';
}
// Motivo por el que el servidor queda DESPROTEGIDO (FORJAREX no puede verificar)
enum { DR_NONE = 0, DR_OFFLINE, DR_STALE, DR_MAINT, DR_VERSION, DR_AUTH };
static int DownReason() {
    if (!g_apiOnline)      return DR_OFFLINE;
    if (g_stale)           return DR_STALE;
    if (g_apiMaintenance)  return DR_MAINT;
    if (g_versionMismatch) return DR_VERSION;
    if (g_authFail)        return DR_AUTH;
    return DR_NONE;
}
static bool ApiDown()  { return DownReason() != DR_NONE; }
static bool KickMode() { return CVAR_GET_FLOAT("forjarex_kick") >= 1.0f; }

static void JsonEscape(const char* in, char* out, int outSize) {
    int o = 0;
    for (const unsigned char* p = (const unsigned char*)in; *p && o < outSize - 7; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; }
        else if (c < 0x20) { o += snprintf(out + o, outSize - o, "\\u%04x", c); }
        else out[o++] = (char)c;
    }
    out[o] = '\0';
}
static bool JsonTrue(const char* body, const char* key) {
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char* p = strstr(body, pat); if (!p) return false;
    p += strlen(pat); while (*p == ' ') p++;
    return strncmp(p, "true", 4) == 0;
}
static bool JsonStr(const char* body, const char* key, char* out, int outSize) {
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char* p = strstr(body, pat); out[0] = '\0'; if (!p) return false;
    p += strlen(pat); int i = 0;
    while (*p && *p != '"' && i < outSize - 1) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'u') {   // \uXXXX: solo ASCII (los colores del chat son \u0001 \u0003 \u0004)
                unsigned v = 0; int k = 1;
                for (; k <= 4; k++) {
                    char c = p[k];
                    int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
                    if (d < 0) break;
                    v = v * 16 + (unsigned)d;
                }
                if (k == 5) { out[i++] = (v > 0 && v < 0x80) ? (char)v : '?'; p += 5; continue; }
            } else if (*p == 'n' || *p == 'r' || *p == 't') { out[i++] = ' '; p++; continue; }
        }
        out[i++] = *p++;
    }
    out[i] = '\0'; return true;
}
static bool ValidToken(const char* t) {
    int n = (int)strlen(t);
    if (n < 16 || n > 64) return false;
    for (int i = 0; i < n; i++) {
        char c = t[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}
// Lee un entero sin signo y avanza el puntero. false si no hay digitos.
static bool ParseUInt(const char*& p, unsigned long long& out) {
    if (*p < '0' || *p > '9') return false;
    out = 0;
    while (*p >= '0' && *p <= '9') { out = out * 10 + (unsigned)(*p - '0'); p++; }
    return true;
}
// "STEAM_0:Y:Z" -> SteamID64 = 76561197960265728 + Z*2 + Y. LAN/BOT/PENDING -> ""
static void AuthIdToSteam64(const char* auth, char* out, int outSize) {
    out[0] = '\0';
    if (!auth || strncmp(auth, "STEAM_", 6) != 0) return;
    const char* p = auth + 6;
    unsigned long long uni = 0, y = 0, z = 0;
    if (!ParseUInt(p, uni) || *p++ != ':') return;
    if (!ParseUInt(p, y)   || *p++ != ':') return;
    if (!ParseUInt(p, z)   || *p != '\0') return;
    if (y > 1 || z == 0) return;
    unsigned long long id = 76561197960265728ULL + z * 2ULL + y;
    snprintf(out, outSize, "%llu", id);
}

// Texto que ve el jugador segun el motivo
static const char* Motivo(const char* r) {
    if (!strcmp(r, "sin_launcher"))   return "Necesitas abrir el launcher FORJAREX ANTES del CS. Descargalo en forjarex.com";
    if (!strcmp(r, "no_heartbeat"))   return "Tu launcher FORJAREX no tiene conexion. Revisa tu conexion o visita www.forjarex.com";
    if (!strcmp(r, "unknown_token") || !strcmp(r, "stale"))
                                      return "Tu sesion del launcher vencio. Reabri el launcher y despues el CS.";
    if (!strcmp(r, "unverified"))     return "El launcher todavia no termino de verificarte. Reintenta en unos segundos.";
    if (!strcmp(r, "ip_mismatch"))    return "El launcher tiene que estar abierto en la MISMA PC que el juego.";
    if (!strcmp(r, "steam_mismatch")) return "Tu cuenta de Steam no coincide con la del launcher FORJAREX.";
    if (!strcmp(r, "token_cambiado") || !strcmp(r, "token_duplicado") || !strcmp(r, "no_token"))
                                      return "Token FORJAREX invalido. Reabri el launcher y despues el CS.";
    if (!strcmp(r, "forj_check"))     return "El launcher no pudo verificar tu juego. Reabri el launcher y despues el CS.";
    if (!strcmp(r, "banned"))         return "Cuenta BANEADA de FORJAREX. Pedi el desbaneo en forjarex.com/desban";
    if (!strcmp(r, "launcher_modificado")) return "Tu launcher FORJAREX no es el ORIGINAL o esta modificado. Descarga el oficial en forjarex.com/productos.";
    if (!strcmp(r, "launcher_viejo")) return "Tu launcher FORJAREX esta DESACTUALIZADO. Descarga el nuevo en forjarex.com/productos, abrilo y volve a entrar.";
    if (!strcmp(r, "mantenimiento"))  return "FORJAREX esta en mantenimiento. Cuando termine te verificamos solo, no hace falta salir.";
    return "No se pudo verificar el anti-cheat FORJAREX. Reabri el launcher.";
}
// Motivos que pueden ser un corte momentaneo: se espera TRANSIENT_GRACE antes de kickear
static bool MotivoTransitorio(const char* r) {
    return !strcmp(r, "no_heartbeat") || !strcmp(r, "unverified") || !strcmp(r, "stale")
        || !strcmp(r, "unknown_token") || !strcmp(r, "auth") || !strcmp(r, "no_verificado");
}

// Desde el hilo de red NO se puede llamar al motor/AMXX: se encola y lo
// escribe el hilo principal en StartFrame.
static void NetLogQ(const char* pre, const char* fmt, va_list a) {
    char b[240]; size_t pl = strlen(pre);
    CopyStr(b, pre, sizeof(b));
    vsnprintf(b + pl, sizeof(b) - pl, fmt, a);
    Lock();
    if (g_sh.logN < 32) { CopyStr(g_sh.logQ[g_sh.logN], b, sizeof(g_sh.logQ[0])); g_sh.logN++; }
    Unlock();
}
static void NetLog(const char* fmt, ...) { va_list a; va_start(a, fmt); NetLogQ("", fmt, a); va_end(a); }
// Solo con forjarex_debug 1 (va al log con el prefijo [debug])
static void NetDbg(const char* fmt, ...) {
    if (!g_debugOn) return;
    va_list a; va_start(a, fmt); NetLogQ("\x01D", fmt, a); va_end(a);
}
static int g_lastHttpCode = 0;      // ultimo codigo HTTP (0 = sin conexion)
static unsigned long g_lastNetErr = 0; // ultimo error de red del sistema

// ==================== HTTP (solo desde el hilo) ====================
#ifdef _WIN32
static HINTERNET g_hSession = NULL;

static bool HttpRequest(const char* method, const char* path, const char* jsonBody, char* out, int outSize, const char* extraHdr = NULL) {
    out[0] = '\0';
    if (!g_hSession) {
        g_hSession = WinHttpOpen(L"forjarex-module/3.9", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!g_hSession) { g_lastNetErr = GetLastError(); return false; }
        int ms = HTTP_TIMEOUT_SEC * 1000;
        WinHttpSetTimeouts(g_hSession, ms, ms, ms, ms);
        // Forzar TLS 1.2 (Windows viejos no lo activan por defecto)
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 0x00000200
#endif
        DWORD proto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1;
        WinHttpSetOption(g_hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &proto, sizeof(proto));
    }
    wchar_t wHost[128], wPath[512], wMethod[8];
    MultiByteToWideChar(CP_UTF8, 0, g_host, -1, wHost, 128);
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wPath, 512);
    MultiByteToWideChar(CP_UTF8, 0, method, -1, wMethod, 8);

    g_lastHttpCode = 0; g_lastNetErr = 0;
    HINTERNET hC = WinHttpConnect(g_hSession, wHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hC) { g_lastNetErr = GetLastError(); return false; }
    HINTERNET hR = WinHttpOpenRequest(hC, wMethod, wPath, NULL, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    bool ok = false;
    if (hR) {
        DWORD len = jsonBody ? (DWORD)strlen(jsonBody) : 0;
        char hdrA[512];
        snprintf(hdrA, sizeof(hdrA), "%s%s", jsonBody ? "Content-Type: application/json\r\n" : "", extraHdr ? extraHdr : "");
        wchar_t hdrW[512];
        MultiByteToWideChar(CP_UTF8, 0, hdrA, -1, hdrW, 512);
        if (WinHttpSendRequest(hR, hdrA[0] ? hdrW : WINHTTP_NO_ADDITIONAL_HEADERS,
                               hdrA[0] ? (DWORD)-1L : 0, (LPVOID)jsonBody, len, len, 0) &&
            WinHttpReceiveResponse(hR, NULL)) {
            DWORD code = 0, sz = sizeof(code);
            WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
            int total = 0; DWORD got = 0;
            while (total < outSize - 1 &&
                   WinHttpReadData(hR, out + total, (DWORD)(outSize - 1 - total), &got) && got > 0)
                total += (int)got;
            out[total] = '\0';
            g_lastHttpCode = (int)code;
            ok = (code == 200);
        } else {
            g_lastNetErr = GetLastError();
        }
        WinHttpCloseHandle(hR);
    }
    WinHttpCloseHandle(hC);
    return ok;
}
#else
static bool HttpRequest(const char* method, const char* path, const char* jsonBody, char* out, int outSize, const char* extraHdr = NULL) {
    out[0] = '\0';
    g_lastHttpCode = 0; g_lastNetErr = 0;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(g_host, "80", &hints, &res) != 0 || !res) return false;

    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) { freeaddrinfo(res); return false; }
    struct timeval tv; tv.tv_sec = HTTP_TIMEOUT_SEC; tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(sock, res->ai_addr, res->ai_addrlen) != 0) { close(sock); freeaddrinfo(res); return false; }
    freeaddrinfo(res);

    char req[16384];   // grande para que entre el lote de /api/stats/report
    int blen = jsonBody ? (int)strlen(jsonBody) : 0;
    int n = snprintf(req, sizeof(req),
        "%s %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: forjarex-module/3.9\r\nConnection: close\r\n"
        "Content-Type: application/json\r\nContent-Length: %d\r\n%s\r\n%s",
        method, path, g_host, blen, extraHdr ? extraHdr : "", jsonBody ? jsonBody : "");
    if (n <= 0 || n >= (int)sizeof(req)) { close(sock); return false; }
    send(sock, req, n, 0);

    char raw[8192]; int total = 0, r;
    while (total < (int)sizeof(raw) - 1 && (r = recv(sock, raw + total, sizeof(raw) - 1 - total, 0)) > 0) total += r;
    raw[total] = '\0';
    close(sock);

    if (strncmp(raw, "HTTP/1.", 7) != 0) return false;
    { const char* cp = raw + 9; unsigned long long c = 0; ParseUInt(cp, c); g_lastHttpCode = (int)c; }
    if (g_lastHttpCode != 200) return false;
    const char* body = strstr(raw, "\r\n\r\n");
    if (!body) return false;
    CopyStr(out, body + 4, outSize);
    return true;
}
#endif

// ==================== LLAMADAS A LA API (hilo) ====================
static void Net_Health() {
    char body[1024];
    bool online = HttpRequest("GET", "/health", NULL, body, sizeof(body)) && strstr(body, "\"status\":\"ok\"");
    // v3.9.5: UN fallo suelto (la API reiniciandose, un paquete perdido) no
    // marca el servidor como DESPROTEGIDO: hacen falta 2 seguidos (~20 s).
    // Antes un solo /health fallido ponia (FORJ-OFF) a todos y los re-verificaba.
    static int fallosSeguidos = 0;
    if (!online) {
        fallosSeguidos++;
        NetDbg("/health fallo (%d seguido/s) HTTP %d err %lu", fallosSeguidos, g_lastHttpCode, g_lastNetErr);
        bool estaba; Lock(); estaba = g_sh.apiOnline || !g_sh.apiChecked; Unlock();
        if (estaba && fallosSeguidos < 2) return;   // se espera la proxima comprobacion
    } else {
        if (fallosSeguidos) NetDbg("/health OK otra vez despues de %d fallo/s", fallosSeguidos);
        fallosSeguidos = 0;
    }
    static int lastState = -1;   // -1 desconocido, 0 caida, 1 ok
    if (online && lastState != 1) NetLog("Conexion con la API OK (https://%s)", g_host);
    if (!online && lastState != 0) {
        if (g_lastHttpCode) NetLog("ERROR: la API respondio HTTP %d en /health", g_lastHttpCode);
        else NetLog("ERROR: no se pudo conectar a https://%s (error de red %lu). Revisa internet, firewall o TLS 1.2 en Windows.", g_host, g_lastNetErr);
    }
    lastState = online ? 1 : 0;
    Lock();
    g_sh.connState = online ? 1 : 2;
    if (online) CopyStr(g_sh.connInfo, "OK", sizeof(g_sh.connInfo));
    else if (g_lastHttpCode) snprintf(g_sh.connInfo, sizeof(g_sh.connInfo), "HTTP %d", g_lastHttpCode);
    else snprintf(g_sh.connInfo, sizeof(g_sh.connInfo), "error de red %lu", g_lastNetErr);
    Unlock();
    bool maint = false, mismatch = false;
    char mmsg[200] = "";
    if (online) {
        maint = JsonTrue(body, "maintenance");
        if (maint) JsonStr(body, "message", mmsg, sizeof(mmsg));
        char ip[64];
        if (JsonStr(body, "ip", ip, sizeof(ip)) && ip[0]) {
            Lock(); CopyStr(g_sh.autoIP, ip, sizeof(g_sh.autoIP)); Unlock();
        }
        char ver[32] = "";
        if (JsonStr(body, "module_version", ver, sizeof(ver)) && ver[0]) {
            mismatch = VerCmp(MODULE_VERSION, ver) < 0;   // solo si este modulo es MAS VIEJO
            static char lastVer[32] = "";
            Lock(); CopyStr(g_sh.panelModVer, ver, sizeof(g_sh.panelModVer)); Unlock();
            if (strcmp(lastVer, ver)) {
                CopyStr(lastVer, ver, sizeof(lastVer));
                if (mismatch) NetLog("Version minima del panel: %s | este modulo: %s -> DESACTUALIZADO (actualizalo)", ver, MODULE_VERSION);
                else NetLog("Version minima del panel: %s | este modulo: %s -> OK", ver, MODULE_VERSION);
            }
        }
        char lver[32];
        if (JsonStr(body, "launcher_version", lver, sizeof(lver))) {
            Lock(); CopyStr(g_sh.launcherVer, lver, sizeof(g_sh.launcherVer)); Unlock();
        }
        {   // v3.9.6: mapa de calor activado desde el panel del staff
            bool heat = JsonTrue(body, "heatmap");
            static int lastHeat = -1;
            if (lastHeat != (heat ? 1 : 0)) { NetLog("Mapa de calor: %s", heat ? "ACTIVADO (se mandan posiciones de kills y muertes)" : "desactivado"); lastHeat = heat ? 1 : 0; }
            Lock(); g_sh.heatOn = heat; Unlock();
        }
        NetDbg("/health OK: mantenimiento=%d version_panel=%s desactualizado=%d", maint ? 1 : 0, ver, mismatch ? 1 : 0);
    }
    Lock();
    g_sh.apiOnline = online; g_sh.apiMaintenance = maint; g_sh.versionMismatch = mismatch;
    g_sh.apiChecked = true;
    CopyStr(g_sh.maintMsg, mmsg, sizeof(g_sh.maintMsg));
    if (online) g_sh.lastHealthOk = time(NULL);   // latido OK
    Unlock();
}

// Prueba de clave: /set-challenge sin datos. Si la clave u hora estan mal la
// API responde "auth"; si estan bien responde "Payload incompleto" y no toca nada.
static void Net_AuthProbe() {
    char json[300], body[512];
    snprintf(json, sizeof(json), "{\"serverKey\":\"%s\",\"ts\":%ld}", g_keyEsc, (long)time(NULL));
    if (!HttpRequest("POST", "/api/integrity/set-challenge", json, body, sizeof(body))) return; // sin red: lo maneja /health
    char msg[64]; JsonStr(body, "message", msg, sizeof(msg));
    bool ok = strcmp(msg, "auth") != 0;
    static int last = -1;
    if (!ok && last != 0) NetLog("ERROR: FORJAREX rechazo la conexion de este servidor. Revisa que la fecha y hora del servidor esten bien; si siguen bien, descarga el modulo de nuevo desde forjarex.com/productos.");
    if (ok && last == 0) NetLog("La API acepto la clave del servidor otra vez.");
    last = ok ? 1 : 0;
    Lock(); g_sh.authChecked = true; g_sh.authOk = ok; Unlock();
}

static void Net_Verify(int id, const PlayerReq& q) {
    char json[700], body[1024], ipEsc[96];
    JsonEscape(q.ip, ipEsc, sizeof(ipEsc));
    // IP:puerto de ESTE servidor: la web muestra en que servidor juega cada uno
    char srv[96] = "", srvEsc[128];
    Lock();
    if (g_sh.sip[0]) snprintf(srv, sizeof(srv), "%s:%d", g_sh.sip, g_sh.sport);
    Unlock();
    JsonEscape(srv, srvEsc, sizeof(srvEsc));
    snprintf(json, sizeof(json),
             "{\"serverKey\":\"%s\",\"ts\":%ld,\"token\":\"%s\",\"playerIP\":\"%s\",\"steamId\":\"%s\",\"server\":\"%s\"}",
             g_keyEsc, (long)time(NULL), q.token, ipEsc, q.steam, srvEsc);
    bool net = HttpRequest("POST", "/api/integrity/verify-session", json, body, sizeof(body));

    PlayerRes r; memset(&r, 0, sizeof(r));
    r.type = REQ_VERIFY; r.serial = q.serial; r.netOk = net;
    if (net) {
        r.verified = JsonTrue(body, "verified");
        r.coLocated = JsonTrue(body, "coLocated");
        JsonStr(body, "reason", r.reason, sizeof(r.reason));
        JsonStr(body, "nickname", r.nick, sizeof(r.nick));
        JsonStr(body, "tag", r.tag, sizeof(r.tag));
        NetDbg("verify #%d ip=%s -> verified=%d coLocated=%d motivo=%s cuenta=%s", id, q.ip, r.verified ? 1 : 0, r.coLocated ? 1 : 0, r.reason[0] ? r.reason : "-", r.nick[0] ? r.nick : "-");
    } else NetDbg("verify #%d: sin respuesta de la API (HTTP %d, err %lu) -> se reintenta en 3 s", id, g_lastHttpCode, g_lastNetErr);
    Lock(); r.ready = true; g_sh.res[id] = r; Unlock();
}

static void Net_Challenge(int id, const PlayerReq& q) {
    char json[600], body[512], nickEsc[160];
    JsonEscape(q.nick, nickEsc, sizeof(nickEsc));
    // IP:puerto de ESTE servidor: la API la guarda con el desafio para que el
    // launcher confirme que su juego esta conectado aca y no en el menu.
    char srv[96] = "", srvEsc[128];
    Lock();
    if (g_sh.sip[0]) snprintf(srv, sizeof(srv), "%s:%d", g_sh.sip, g_sh.sport);
    Unlock();
    JsonEscape(srv, srvEsc, sizeof(srvEsc));
    int sport; Lock(); sport = g_sh.sport; Unlock();
    snprintf(json, sizeof(json), "{\"serverKey\":\"%s\",\"ts\":%ld,\"nickname\":\"%s\",\"num1\":%d,\"num2\":%d,\"server\":\"%s\",\"port\":%d}",
             g_keyEsc, (long)time(NULL), nickEsc, q.n1, q.n2, srvEsc, sport);
    bool net = HttpRequest("POST", "/api/integrity/set-challenge", json, body, sizeof(body));

    PlayerRes r; memset(&r, 0, sizeof(r));
    r.type = REQ_CHALLENGE; r.serial = q.serial; r.netOk = net;
    r.ok = net && JsonTrue(body, "success");
    if (net && !r.ok) JsonStr(body, "message", r.reason, sizeof(r.reason));
    NetDbg("set-challenge #%d (%s) %d+%d -> %s %s", id, q.nick, q.n1, q.n2, !net ? "SIN RED" : r.ok ? "ok" : "rechazado", r.reason);
    Lock(); r.ready = true; g_sh.res[id] = r; Unlock();
}

static void Net_Report() {
    char sip[64], map[64], status[40]; int sport, players, maxp; bool valid;
    Lock();
    valid = g_sh.reportValid;
    CopyStr(sip, g_sh.sip, sizeof(sip)); CopyStr(map, g_sh.map, sizeof(map));
    CopyStr(status, g_sh.status, sizeof(status));
    sport = g_sh.sport; players = g_sh.players; maxp = g_sh.maxp;
    Unlock();
    if (!valid || !sip[0]) return;

    // static: solo lo usa el hilo de red (evita 15 KB en la pila)
    static char list[6144], json[8192];
    char host[64], e4[200], mid[24];
    Lock(); CopyStr(list, g_sh.listJson, sizeof(list)); CopyStr(host, g_sh.hostname, sizeof(host)); CopyStr(mid, g_sh.matchId, sizeof(mid)); Unlock();
    char e1[96], e2[96], e3[64], body[1024], e5[64];
    JsonEscape(mid, e5, sizeof(e5));
    JsonEscape(sip, e1, sizeof(e1)); JsonEscape(map, e2, sizeof(e2)); JsonEscape(status, e3, sizeof(e3));
    JsonEscape(host, e4, sizeof(e4));
    snprintf(json, sizeof(json),
        "{\"serverKey\":\"%s\",\"ts\":%ld,\"ip\":\"%s\",\"port\":%d,\"map\":\"%s\",\"players\":%d,\"max_players\":%d,\"anticheat_status\":\"%s\",\"hostname\":\"%s\",\"module\":\"%s\",\"match\":\"%s\",\"list\":[%s]}",
        g_keyEsc, (long)time(NULL), e1, sport, e2, players, maxp, e3, e4, MODULE_VERSION, e5, list);
    bool net = HttpRequest("POST", "/api/server/report", json, body, sizeof(body));
    // v3.9.6: partida verificada en curso en este servidor (o ninguna)
    if (net && JsonTrue(body, "success")) {
        char nid[24] = "", nname[96] = "", ngr[16] = "";
        JsonStr(body, "matchId", nid, sizeof(nid));
        JsonStr(body, "matchName", nname, sizeof(nname));
        JsonStr(body, "matchGrace", ngr, sizeof(ngr));
        int gr = atoi(ngr); if (gr < 30 || gr > 900) gr = 180;
        Lock(); CopyStr(g_sh.matchId, nid, sizeof(g_sh.matchId)); CopyStr(g_sh.matchName, nname, sizeof(g_sh.matchName)); g_sh.matchGrace = gr; Unlock();
    }
    // 1 = ok, 2 = clave/hora, 3 = rechazado, 4 = sin conexion
    int st = !net ? 4 : JsonTrue(body, "success") ? 1 : strstr(body, "\"auth\"") ? 2 : 3;
    static int lastSt = 0;
    if (st != lastSt) {
        if (st == 1) NetLog("Reporte a la web OK: %s:%d (%s, %d/%d)", sip, sport, map, players, maxp);
        else if (st == 2) NetLog("ERROR reporte: FORJAREX rechazo la conexion de este servidor. Revisa la fecha y hora del servidor o descarga el modulo de nuevo.");
        else if (st == 3) NetLog("ERROR reporte: la API rechazo los datos: %.80s", body);
        else NetLog("ERROR reporte: sin conexion con la API (HTTP %d, error %lu)", g_lastHttpCode, g_lastNetErr);
        lastSt = st;
    }
    Lock(); g_sh.reportState = st; Unlock();
}

// Manda a la API el lote de stats acumuladas (lo arma el hilo principal).
// Si falla, NO limpia el buffer: se reintenta en el proximo ciclo (sin perder
// datos ni duplicarlos, porque el hilo principal ya vacio los deltas al armarlo).
static void Net_Stats() {
    char js[8192];
    Lock(); CopyStr(js, g_sh.statsJson, sizeof(js)); Unlock();
    if (!js[0]) { Lock(); g_sh.statsBusy = false; Unlock(); return; }
    // v3.9.3: reintentos cada 5 s como minimo (antes era cada 100 ms)
    static time_t lastTry = 0;
    time_t nowT = time(NULL);
    if (lastTry && nowT - lastTry < 5) return;
    lastTry = nowT;
    // v3.9.3: el "ts" se renueva en CADA intento. Antes el lote guardaba la hora
    // en que se armo: si no salia enseguida (API caida, reinicio) la API lo
    // rechazaba por viejo ("auth") para siempre y el servidor dejaba de mandar stats.
    char* tsp = strstr(js, "\"ts\":");
    if (tsp) {
        char nowS[24]; snprintf(nowS, sizeof(nowS), "%ld", (long)nowT);
        char* d = tsp + 5; size_t old = strspn(d, "0123456789");
        if (old == strlen(nowS)) memcpy(d, nowS, old);   // misma cantidad de digitos: se pisa en el lugar
    }
    char body[512];
    bool http = HttpRequest("POST", "/api/stats/report", js, body, sizeof(body));
    bool ok = http && strstr(body, "\"success\":true");
    Lock();
    if (http) snprintf(g_sh.statsInfo, sizeof(g_sh.statsInfo), "stats -> API: %.250s", body);
    else snprintf(g_sh.statsInfo, sizeof(g_sh.statsInfo), "stats -> API: sin conexion (se reintenta)");
    // "auth" = clave/hora mal: reintentar. Cualquier otra respuesta: lote entregado.
    if (http && !strstr(body, "\"auth\"")) ok = true;
    if (ok) { g_sh.statsBusy = false; g_sh.statsJson[0] = '\0'; }
    Unlock();
    // si no: queda statsBusy=true y se reintenta
}

static void Net_Broadcast() {
    // La clave va por header (no en la URL, que queda en los logs de nginx)
    char hdr[340], body[1024];
    int sport; Lock(); sport = g_sh.sport; Unlock();
    snprintf(hdr, sizeof(hdr), "X-Forj-Server-Key: %s\r\nX-Forj-Ts: %ld\r\nX-Forj-Port: %d\r\n", g_key, (long)time(NULL), sport);
    if (!HttpRequest("GET", "/api/admin/broadcast/pending", NULL, body, sizeof(body), hdr)) return;
    if (!JsonTrue(body, "pending")) return;
    char msg[320];
    JsonStr(body, "message", msg, sizeof(msg));
    if (!msg[0]) return;
    Lock(); CopyStr(g_sh.bcMsg, msg, sizeof(g_sh.bcMsg)); g_sh.bcReady = true; Unlock();
}

// ==================== HILO DE TRABAJO ====================
#ifdef _WIN32
static DWORD WINAPI WorkerThread(LPVOID)
#else
static void* WorkerThread(void*)
#endif
{
    int msHealth = HEALTH_EVERY_MS, msReport = REPORT_EVERY_MS - 5000, msBc = 0;
    while (g_threadRun) {
        if (msHealth >= HEALTH_EVERY_MS) {
            msHealth = 0; Net_Health();
            bool up; Lock(); up = g_sh.apiOnline; Unlock();
            if (up) Net_AuthProbe();
        }

        bool online;
        Lock(); online = g_sh.apiOnline && g_sh.apiChecked; Unlock();

        if (online && msReport >= REPORT_EVERY_MS) { msReport = 0; Net_Report(); }
        if (online && msBc >= BROADCAST_EVERY_MS)  { msBc = 0; Net_Broadcast(); }
        { bool busy; Lock(); busy = g_sh.statsBusy; Unlock(); if (online && busy) Net_Stats(); }

        for (int i = 1; i <= MAX_PLAYERS && g_threadRun; i++) {
            PlayerReq q; bool pending;
            Lock();
            pending = g_sh.req[i].pending;
            if (pending) { q = g_sh.req[i]; g_sh.req[i].pending = false; }
            Unlock();
            if (!pending) continue;
            if (q.type == REQ_VERIFY) Net_Verify(i, q);
            else if (q.type == REQ_CHALLENGE) Net_Challenge(i, q);
        }

        SLEEP_MS(100);
        msHealth += 100; msReport += 100; msBc += 100;
    }
#ifdef _WIN32
    if (g_hSession) { WinHttpCloseHandle(g_hSession); g_hSession = NULL; }
    return 0;
#else
    return NULL;
#endif
}

static void StartWorker() {
    if (g_threadStarted) return;
    g_threadRun = true;
#ifdef _WIN32
    g_thread = CreateThread(NULL, 0, WorkerThread, NULL, 0, NULL);
    g_threadStarted = (g_thread != NULL);
#else
    g_threadStarted = (pthread_create(&g_thread, NULL, WorkerThread, NULL) == 0);
#endif
    if (!g_threadStarted) { g_threadRun = false; Log("ERROR: no se pudo crear el hilo de red"); }
}
static void StopWorker() {
    if (!g_threadStarted) return;
    g_threadRun = false;
#ifdef _WIN32
    WaitForSingleObject(g_thread, 15000); CloseHandle(g_thread); g_thread = NULL;
#else
    pthread_join(g_thread, NULL);
#endif
    g_threadStarted = false;
}

// ==================== CHAT / HUD ====================
static edict_t* Ent(int id) { return MF_GetPlayerEdict(id); }

// Chat con colores (C_DEF / C_TEAM / C_GREEN). Si SayText no esta, chat normal.
static void ChatTo(int id, const char* msg) {
    edict_t* e = Ent(id); if (!e || !MF_IsPlayerIngame(id) || P[id].bot) return;

    if (g_msgSayText == 0) {
        g_msgSayText = GET_USER_MSG_ID(PLID, "SayText", NULL);
        if (g_msgSayText <= 0) g_msgSayText = -1;
    }

    char line[192];
    snprintf(line, sizeof(line), C_DEF C_GREEN "[FORJAREX]" C_DEF " %s", msg);
    // Los nombres de los jugadores pueden traer '%' (el cliente lo toma como formato)
    for (char* c = line; *c; c++) if (*c == '%') *c = ' ';

    if (g_msgSayText > 0) {
        MESSAGE_BEGIN(MSG_ONE, g_msgSayText, NULL, e);
        WRITE_BYTE(id);
        WRITE_STRING(line);
        MESSAGE_END();
    } else {
        char plain[200]; StripColors(line, plain, sizeof(plain) - 1);
        strcat(plain, "\n");
        CLIENT_PRINTF(e, print_chat, plain);
    }
}
static void ChatAll(const char* msg, bool log = true) {
    if (log) { char plain[400]; StripColors(msg, plain, sizeof(plain)); Log("%s", plain); }
    for (int i = 1; i <= MAX_PLAYERS; i++)
        if (P[i].connected && !P[i].bot && MF_IsPlayerIngame(i)) ChatTo(i, msg);
}

static void HudTo(int id, int channel, float y, const char* msg, int r, int g, int b) {
    edict_t* e = Ent(id); if (!e || !MF_IsPlayerIngame(id)) return;
    MESSAGE_BEGIN(MSG_ONE_UNRELIABLE, SVC_TEMPENTITY, NULL, e);
    WRITE_BYTE(TE_TEXTMESSAGE);
    WRITE_BYTE(channel);
    WRITE_SHORT(FixedSigned16(HUD_X, 1 << 13));
    WRITE_SHORT(FixedSigned16(y, 1 << 13));
    WRITE_BYTE(0);                                   // efecto
    WRITE_BYTE(r); WRITE_BYTE(g); WRITE_BYTE(b); WRITE_BYTE(255);
    WRITE_BYTE(255); WRITE_BYTE(255); WRITE_BYTE(255); WRITE_BYTE(255);
    WRITE_SHORT(FixedUnsigned16(0.0f, 1 << 8));      // fade in
    WRITE_SHORT(FixedUnsigned16(0.0f, 1 << 8));      // fade out
    WRITE_SHORT(FixedUnsigned16(HUD_EVERY + 1.0f, 1 << 8)); // duracion
    WRITE_STRING(msg);
    MESSAGE_END();
}

// Texto del motivo de la interrupcion (consola y chat)
static const char* DownText(int dr) {
    switch (dr) {
        case DR_OFFLINE: return "Sin conexion con FORJAREX";
        case DR_STALE:   return "FORJAREX no responde";
        case DR_MAINT:   return "FORJAREX en mantenimiento";
        case DR_VERSION: return "Modulo FORJAREX desactualizado";
        case DR_AUTH:    return "FORJAREX rechazo la clave del servidor";
    }
    return "";
}

// Linea del servidor para forjarex_status
static void ServerLine(char* out, int n) {
    long ago = g_lastHealthOk ? (long)(time(NULL) - g_lastHealthOk) : 0;
    if (ago < 0) ago = 0;
    int dr = DownReason();
    if (!g_apiChecked)  CopyStr(out, "CONECTANDO con FORJAREX...", n);
    else if (dr)        snprintf(out, n, "DESPROTEGIDO (%s)", DownText(dr));
    else                snprintf(out, n, "CONECTADO a FORJAREX (latido hace %lds)", ago);
}

#define RGB_WHITE  200, 200, 200

static void UpdateHUD() {
    const float now = gpGlobals->time;

    // --- Bloque 2: servidor (latido modulo <-> API). Rojo si no conecta. ---
    bool srvOk = g_apiChecked && !ApiDown();
    // Una linea:  "SERVIDOR: PROTEGIDO"
    const char* srv; int sr, sg, sb;
    const int dr = DownReason();
    if (!g_apiChecked)        { srv = "SERVIDOR: CONECTANDO...";                sr = 255; sg = 210; sb = 0;  }
    else if (dr == DR_VERSION){ srv = "SERVIDOR: Modulo anti-cheat DESACTUALIZADO";     sr = 255; sg = 50;  sb = 50; }
    else if (dr == DR_MAINT)  { srv = "SERVIDOR: FORJAREX EN MANTENIMIENTO";            sr = 255; sg = 160; sb = 0;  }
    else if (dr == DR_OFFLINE){ srv = "SERVIDOR: SIN CONEXION con FORJAREX";            sr = 255; sg = 50;  sb = 50; }
    else if (dr == DR_STALE)  { srv = "SERVIDOR: FORJAREX NO RESPONDE";                 sr = 255; sg = 50;  sb = 50; }
    else if (dr == DR_AUTH)   { srv = "SERVIDOR: Clave del servidor RECHAZADA";         sr = 255; sg = 50;  sb = 50; }
    else if (!srvOk)          { srv = "SERVIDOR: SIN PROTECCION";               sr = 255; sg = 50;  sb = 50; }
    else                      { srv = "SERVIDOR: PROTEGIDO";                    sr = 0;   sg = 220; sb = 90; }

    for (int i = 1; i <= MAX_PLAYERS; i++) {
        const Player& p = P[i];
        if (!p.connected || p.bot) continue;

        // --- Bloque 3: jugador (latido launcher <-> API). Verde con AC, rojo sin AC. ---
        const char* yo; int r, g, b;
        if (!g_apiChecked) {
            yo = "Tu estado: VERIFICANDO...";      r = 255; g = 210; b = 0;
        } else if (!srvOk) {
            // el servidor no puede verificar a nadie: no es culpa del jugador
            yo = dr == DR_MAINT ? "Tu estado: EN ESPERA (mantenimiento)" : "Tu estado: SIN VERIFICAR (no salgas)";
            r = 255; g = dr == DR_MAINT ? 160 : 50; b = dr == DR_MAINT ? 0 : 50;
        } else if (p.state == ST_NO_AC && !strcmp(p.lastReason, "launcher_viejo")) {
            yo = "Tu estado: LAUNCHER DESACTUALIZADO";  r = 255; g = 50; b = 50;
        } else if (p.state == ST_NO_AC && !strcmp(p.lastReason, "launcher_modificado")) {
            yo = "Tu estado: LAUNCHER NO ORIGINAL";  r = 255; g = 50; b = 50;
        } else if (p.state == ST_PROTECTED) {
            bool stale = now >= p.lastBeat && now - p.lastBeat > PLAYER_BEAT_STALE;
            if (stale) { yo = "Tu estado: ESPERANDO LAUNCHER..."; r = 255; g = 210; b = 0; }
            else       { yo = "Tu estado: CON ANTI-CHEAT";        r = 0;   g = 220; b = 90; }
        } else if (p.state == ST_NO_AC) {
            yo = "Tu estado: SIN ANTI-CHEAT";      r = 255; g = 50;  b = 50;
        } else {
            yo = "Tu estado: VERIFICANDO...";      r = 255; g = 210; b = 0;
        }

        // titulo + servidor + tu estado  (3 lineas, arriba y centrado)
        HudTo(i, HUD_CH_TITLE,  HUD_Y,                "FORJAREX Anti-Cheat", RGB_WHITE);
        HudTo(i, HUD_CH_SERVER, HUD_Y + HUD_LINE,     srv, sr, sg, sb);
        HudTo(i, HUD_CH_PLAYER, HUD_Y + HUD_LINE * 2, yo, r, g, b);
    }
    g_hudDirty = false;
}

// ==================== NOMBRES ====================
static void CleanTag(const char* in, char* out, int n) {
    CopyStr(out, in, n);
    const int tl = (int)strlen(TAG_FORZADO); char* p;
    while ((p = strstr(out, TAG_FORZADO)) != NULL) memmove(p, p + tl, strlen(p + tl) + 1);
    while (out[0] == ' ') memmove(out, out + 1, strlen(out));
    int len = (int)strlen(out);
    while (len > 0 && out[len - 1] == ' ') out[--len] = '\0';
    if (len == 0) strcpy(out, "Player");
}

// Protegido -> nick de su cuenta FORJAREX. Sin AC -> (FORJ-OFF) + nombre.
static void DesiredName(int id, char* out, int n) {
    const Player& p = P[id];
    if (p.hasTag)                                         snprintf(out, n, "%s %s", TAG_FORZADO, p.name);
    else if (p.state == ST_PROTECTED && p.accountNick[0]) {
        // v3.9: "TAG Nick" si eligio mostrar el tag de un equipo
        if (p.teamTag[0]) snprintf(out, n, "%s %s", p.teamTag, p.accountNick);
        else              CopyStr(out, p.accountNick, n);
    }
    else                                                  CopyStr(out, p.name, n);
    if (n > 31) out[31] = '\0';
}

// Nick para los avisos (sin la etiqueta)
static void DisplayNick(int id, char* out, int n) {
    const Player& p = P[id];
    if (p.state == ST_PROTECTED && p.accountNick[0]) {
        if (p.teamTag[0]) snprintf(out, n, "%s %s", p.teamTag, p.accountNick);
        else              CopyStr(out, p.accountNick, n);
    }
    else CopyStr(out, p.name, n);
    if (n > 31) out[31] = '\0';
}

static void SyncName(int id) {
    edict_t* e = Ent(id); if (!e) return;
    char* ib = GET_INFOKEYBUFFER(e); if (!ib) return;
    char want[64]; DesiredName(id, want, sizeof(want));
    char* cur = INFOKEY_VALUE(ib, (char*)"name");
    if (cur && strcmp(cur, want) == 0) return;
    g_engfuncs.pfnSetClientKeyValue(id, ib, (char*)"name", want);
}

static void SetTag(int id, bool on) {
    if (P[id].hasTag == on) return;
    P[id].hasTag = on;
    g_hudDirty = true;
    SyncName(id);
}

// Aviso en el chat cuando un jugador intenta cambiarse el nombre.
// Explica por que lleva (o no) la etiqueta. Los que usan FORJAREX no pueden
// cambiarse el nombre: siempre juegan con el de su cuenta del launcher.
static void AnnounceNameChange(int id, const char* typed, float now) {
    Player& p = P[id];
    if (now >= p.lastNameMsg && now - p.lastNameMsg < NAMECHANGE_COOLDOWN) return;
    p.lastNameMsg = now;

    char nick[40]; DisplayNick(id, nick, sizeof(nick));
    char msg[190];

    if (ApiDown()) {
        snprintf(msg, sizeof(msg),
            "%s lleva la etiqueta " TAG_FORZADO " porque el servidor esta DESPROTEGIDO: FORJAREX no puede verificar a nadie ahora.", nick);
        ChatAll(msg, false);
    } else if (p.state == ST_PROTECTED && p.accountNick[0]) {
        // Se le devuelve el nombre de la cuenta (lo hace ClientUserInfoChanged)
        snprintf(msg, sizeof(msg),
            "%s usa " C_GREEN "FORJAREX" C_DEF ": no puede cambiarse el nombre, juega con el de su cuenta del launcher.", nick);
        ChatAll(msg, false);
        snprintf(msg, sizeof(msg),
            "Con FORJAREX tu nombre es el de tu cuenta del launcher (" C_GREEN "%s" C_DEF "). No se puede cambiar en el juego.", p.accountNick);
        ChatTo(id, msg);
    } else if (p.hasTag) {
        snprintf(msg, sizeof(msg),
            "%s lleva la etiqueta " TAG_FORZADO " porque esta jugando SIN el anti-cheat FORJAREX.", nick);
        ChatAll(msg, false);
    } else {
        snprintf(msg, sizeof(msg), "%s se esta verificando con FORJAREX...", nick);
        ChatAll(msg, false);
    }
}

// ==================== RESUMEN DE RONDA ====================
// 0 = con AC, 1 = sin AC, 2 = verificando, 3 = servidor desprotegido
static int PlayerCat(int i) {
    if (ApiDown()) return 3;
    if (P[i].state == ST_PROTECTED) return 0;
    if (P[i].state == ST_NO_AC) return 1;
    return 2;
}
static bool CountsForSummary(int i) {
    return P[i].connected && !P[i].bot && !P[i].kicked && MF_IsPlayerIngame(i);
}

// Estado de un jugador para el resumen: "ACTIVO", "DESACTIVADO", etc.
static const char* EstadoResumen(int i) {
    switch (PlayerCat(i)) {
        case 0:  return C_GREEN "Anti-Cheat ACTIVO" C_DEF;
        case 1:  return "Anti-Cheat DESACTIVADO";
        case 2:  return "VERIFICANDO...";
        default: return "SIN VERIFICAR";
    }
}

static void RoundSummary() {
    int humans = 0;
    for (int i = 1; i <= MAX_PLAYERS; i++) if (CountsForSummary(i)) humans++;
    if (!humans) return;

    // --- Chat: "Tomas - ESTADO: Anti-Cheat ACTIVO" ---
    // Con pocos jugadores va uno por linea. Con muchos se juntan varios por
    // linea (separados por " | ") para no llenar todo el chat.
    if (ApiDown()) ChatAll("Jugadores conectados (servidor DESPROTEGIDO, nadie verificado):", false);
    else           ChatAll("Jugadores conectados:", false);

    const bool unoPorLinea = humans <= SUMMARY_ONE_PER_LINE;
    char line[160]; int llen = 0;
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        if (!CountsForSummary(i)) continue;
        char nick[40]; DisplayNick(i, nick, sizeof(nick));
        char item[120];
        snprintf(item, sizeof(item), "%s - ESTADO: %s", nick, EstadoResumen(i));
        if (unoPorLinea) { ChatAll(item, false); continue; }
        int need = (int)strlen(item) + 3;
        if (llen > 0 && llen + need >= (int)sizeof(line) - 1) { ChatAll(line, false); llen = 0; }
        llen += snprintf(line + llen, sizeof(line) - llen, "%s%s", llen ? " | " : "", item);
    }
    if (!unoPorLinea && llen > 0) ChatAll(line, false);

    // --- Consola de cada jugador: lista detallada, uno por linea ---
    char buf[1800]; int len = 0;
    len += snprintf(buf + len, sizeof(buf) - len, "\n----- FORJAREX: estado de los jugadores -----\n");
    for (int i = 1; i <= MAX_PLAYERS && len < (int)sizeof(buf) - 64; i++) {
        if (!CountsForSummary(i)) continue;
        char nick[40]; DisplayNick(i, nick, sizeof(nick));
        const char* st;
        switch (PlayerCat(i)) {
            case 0:  st = "CON anti-cheat (PROTEGIDO)"; break;
            case 1:  st = "SIN anti-cheat (FORJ-OFF)";  break;
            case 2:  st = "VERIFICANDO";                break;
            default: st = "SIN VERIFICAR (servidor desprotegido)";                break;
        }
        len += snprintf(buf + len, sizeof(buf) - len, " %-32s %s\n", nick, st);
    }
    snprintf(buf + len, sizeof(buf) - len, "---------------------------------------------\n");
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        if (!CountsForSummary(i)) continue;
        edict_t* e = Ent(i);
        if (e) CLIENT_PRINTF(e, print_console, buf);
    }
}

// Hook del log del juego: detecta el fin de ronda.
// REQUIERE en moduleconfig.h:  #define FN_AlertMessage AlertMessage
// (si tu SDK declara el parametro como "const char *szFmt", cambialo aca tambien)
// ==================== STATS DE COMBATE ====================
// Indice del arma en kWeapons[] a partir del nombre del DeathMsg. -1 si no esta.
// Normaliza: minusculas, sin prefijo "weapon_", solo letras y numeros
// ("Glock-18" -> "glock18", "weapon_mp5navy" -> "mp5navy", "M4A1-S" -> "m4a1s").
static void WeaponNorm(const char* in, char* out, int n) {
    if (!strncmp(in, "weapon_", 7) || !strncmp(in, "WEAPON_", 7)) in += 7;
    int j = 0;
    for (int i = 0; in[i] && j < n - 1; i++) {
        char c = in[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out[j++] = c;
    }
    out[j] = '\0';
}
static int WeaponIndex(const char* w) {
    if (!w || !w[0]) return -1;
    char nw[40]; WeaponNorm(w, nw, sizeof(nw));
    if (!nw[0]) return -1;
    for (int s = 0; s < NUM_WEAPON_SYN; s++) {
        const WeaponSyn& ws = kWeaponSyn[s];
        for (int k = 0; k < 12 && ws.syn[k]; k++) {
            if (strcmp(nw, ws.syn[k]) != 0) continue;
            for (int i = 0; i < NUM_WEAPONS; i++) if (!strcmp(ws.canon, kWeapons[i])) return i;
            return -1;
        }
    }
    return -1;
}

// Nombres de arma que mando el JUEGO en este servidor (para forjarex_armas)
struct ArmaVista { char nombre[32]; int veces; int idx; };
static ArmaVista g_armasVistas[64];
static int g_numArmasVistas = 0;
static void AnotarArmaVista(const char* weap) {
    if (!weap || !weap[0]) return;
    for (int i = 0; i < g_numArmasVistas; i++)
        if (!strcmp(g_armasVistas[i].nombre, weap)) { g_armasVistas[i].veces++; return; }
    if (g_numArmasVistas >= 64) return;
    ArmaVista& a = g_armasVistas[g_numArmasVistas++];
    CopyStr(a.nombre, weap, sizeof(a.nombre)); a.veces = 1; a.idx = WeaponIndex(weap);
}

// Muerte: suma al muerto una muerte y, si hubo asesino distinto, kill (+ HS y arma).
static bool g_deathSeen = false;
static bool   g_heatOn = false;          // copia de g_sh.heatOn (hilo principal)
// v3.9.6: partida verificada
static char   g_matchId[24] = "", g_matchName[96] = "";
static int    g_matchGrace = 180;
struct MatchGrace { char ip[64]; float since; float lastWarn; };
static MatchGrace g_mg[MAX_PLAYERS * 2];
static int    g_mgN = 0;
static void HeatPos(int id, short* xs, short* ys, int& n) {
    if (n >= HEAT_PTS) return;
    edict_t* e = Ent(id); if (!e) return;
    float x = e->v.origin[0], y = e->v.origin[1];
    if (x < -16384 || x > 16384 || y < -16384 || y > 16384) return;
    xs[n] = (short)x; ys[n] = (short)y; n++;
}
static void OnDeath(int killer, int victim, int hs, const char* weap) {
    if (!g_deathSeen) { g_deathSeen = true; Log("Stats: capturando muertes (DeathMsg OK)"); }
    AnotarArmaVista(weap);
    Dbg("DeathMsg: asesino=%d (%s) victima=%d (%s) hs=%d arma=%s idx=%d",
        killer, (killer >= 1 && killer <= MAX_PLAYERS) ? P[killer].name : "-",
        victim, (victim >= 1 && victim <= MAX_PLAYERS) ? P[victim].name : "-",
        hs, weap ? weap : "", WeaponIndex(weap));
    if (killer >= 1 && killer <= MAX_PLAYERS && killer != victim && P[killer].connected && !P[killer].bot && !P[killer].token[0])
        Dbg("%s no tiene _forjtoken: su kill no se envia a la web", P[killer].name);
    if (victim >= 1 && victim <= MAX_PLAYERS && P[victim].connected && !P[victim].bot)
        P[victim].dDeaths++;
    // v3.9.6: mapa de calor (solo si el staff lo activo y el jugador tiene token)
    if (g_heatOn) {
        if (victim >= 1 && victim <= MAX_PLAYERS && P[victim].connected && !P[victim].bot && P[victim].token[0])
            HeatPos(victim, P[victim].hdx, P[victim].hdy, P[victim].hdn);
        if (killer >= 1 && killer <= MAX_PLAYERS && killer != victim && P[killer].connected && !P[killer].bot && P[killer].token[0])
            HeatPos(killer, P[killer].hkx, P[killer].hky, P[killer].hkn);
    }
    if (killer >= 1 && killer <= MAX_PLAYERS && killer != victim &&
        P[killer].connected && !P[killer].bot) {
        P[killer].dKills++;
        if (hs) P[killer].dHs++;
        int wi = WeaponIndex(weap);
        if (wi >= 0) P[killer].dWeap[wi]++;
        else if (weap && weap[0]) Dbg("Arma desconocida \"%s\": la kill cuenta pero el arma no (agregala a kWeaponSyn)", weap);
    }
}

// TeamInfo: guarda el equipo actual del jugador (para contar rondas ganadas).
static void OnTeamInfo(int id, const char* team) {
    if (id < 1 || id > MAX_PLAYERS || !P[id].connected) return;
    if (team && (team[0] == 'C' || team[0] == 'c')) P[id].team = 1;        // CT
    else if (team && (team[0] == 'T' || team[0] == 't')) P[id].team = 2;   // TERRORIST
    else P[id].team = 0;
}

// Fin de ronda: +1 ronda jugada a cada verificado, +1 ganada si su equipo gano.
static void OnRoundEnd() {
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        if (!P[i].connected || P[i].bot || !P[i].token[0]) continue;
        P[i].dRoundsPlayed++;
        if (g_roundWinner && P[i].team == g_roundWinner) P[i].dRoundsWon++;
    }
    g_roundWinner = 0;
}

// Arma el lote JSON con los deltas de los jugadores con token y lo deja listo
// para el hilo. Vacia los deltas que mete en el lote (el hilo reintenta hasta
// que entra, asi que no se pierden ni se duplican).
static void FlushStats(float now, bool force) {
    bool busy; Lock(); busy = g_sh.statsBusy; Unlock();
    if (busy) return;   // todavia se esta mandando el lote anterior
    if (!force && now - g_lastStatsFlush < STATS_FLUSH_EVERY && now >= g_lastStatsFlush) return;

    char js[8000];
    // v3.9.3: se manda la IP:puerto de este servidor (ranking "mejor del server" en la web)
    char sip[64]; int sport; Lock(); CopyStr(sip, g_sh.sip, sizeof(sip)); sport = g_sh.sport; Unlock();
    char srv[96] = ""; if (sip[0] && sport > 0) { char e[80]; JsonEscape(sip, e, sizeof(e)); snprintf(srv, sizeof(srv), "%s:%d", e, sport); }
    char mapEsc[80]; JsonEscape(STRING(gpGlobals->mapname), mapEsc, sizeof(mapEsc));
    int n = snprintf(js, sizeof(js), "{\"serverKey\":\"%s\",\"ts\":%ld,\"server\":\"%s\",\"map\":\"%s\",\"players\":[", g_keyEsc, (long)time(NULL), srv, mapEsc);
    int cnt = 0;
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        Player& p = P[i];
        if (!p.connected || p.bot || !p.token[0]) continue;
        bool any = p.dKills || p.dDeaths || p.dHs || p.dRoundsWon || p.dRoundsPlayed || p.hkn || p.hdn;
        if (!any) for (int w = 0; w < NUM_WEAPONS; w++) if (p.dWeap[w]) { any = true; break; }
        if (!any) continue;
        if (n > (int)sizeof(js) - 1700) break;   // no arriesgar el buffer: el resto va en el proximo flush

        n += snprintf(js + n, sizeof(js) - n, "%s{\"token\":\"%s\",\"kills\":%d,\"deaths\":%d,\"hs\":%d,\"roundsWon\":%d,\"roundsPlayed\":%d,\"weapons\":{",
                      cnt ? "," : "", p.token, p.dKills, p.dDeaths, p.dHs, p.dRoundsWon, p.dRoundsPlayed);
        int wc = 0;
        for (int w = 0; w < NUM_WEAPONS; w++) {
            if (!p.dWeap[w]) continue;
            n += snprintf(js + n, sizeof(js) - n, "%s\"%s\":%d", wc ? "," : "", kWeapons[w], p.dWeap[w]);
            wc++;
        }
        n += snprintf(js + n, sizeof(js) - n, "}");
        // v3.9.6: posiciones del mapa de calor ("kp" = donde mato, "dp" = donde murio)
        if (p.hkn) {
            n += snprintf(js + n, sizeof(js) - n, ",\"kp\":[");
            for (int k = 0; k < p.hkn; k++) n += snprintf(js + n, sizeof(js) - n, "%s[%d,%d]", k ? "," : "", p.hkx[k], p.hky[k]);
            n += snprintf(js + n, sizeof(js) - n, "]");
        }
        if (p.hdn) {
            n += snprintf(js + n, sizeof(js) - n, ",\"dp\":[");
            for (int k = 0; k < p.hdn; k++) n += snprintf(js + n, sizeof(js) - n, "%s[%d,%d]", k ? "," : "", p.hdx[k], p.hdy[k]);
            n += snprintf(js + n, sizeof(js) - n, "]");
        }
        p.hkn = p.hdn = 0;
        n += snprintf(js + n, sizeof(js) - n, "}");
        // vaciar los deltas de este jugador (ya quedaron en el lote)
        p.dKills = p.dDeaths = p.dHs = p.dRoundsWon = p.dRoundsPlayed = 0;
        for (int w = 0; w < NUM_WEAPONS; w++) p.dWeap[w] = 0;
        cnt++;
    }
    n += snprintf(js + n, sizeof(js) - n, "]}");
    g_lastStatsFlush = now;
    if (!cnt) return;   // nada que mandar

    Lock(); CopyStr(g_sh.statsJson, js, sizeof(g_sh.statsJson)); g_sh.statsBusy = true; Unlock();
    Dbg("Stats: lote armado con %d jugador(es)", cnt);
}

// ==================== HOOKS DE MENSAJES (para las stats) ====================
// REQUIERE en moduleconfig.h:  FN_MessageBegin, FN_WriteByte, FN_WriteString, FN_MessageEnd
void MessageBegin(int msg_dest, int msg_type, const float* pOrigin, edict_t* ed) {
    if (g_initialized) {
        if (!g_msgDeath) g_msgDeath = GET_USER_MSG_ID(PLID, "DeathMsg", NULL);
        if (!g_msgTeam)  g_msgTeam  = GET_USER_MSG_ID(PLID, "TeamInfo", NULL);
        if (g_msgDeath && msg_type == g_msgDeath)      { g_capMsg = 1; g_capArgc = 0; g_capStr[0] = '\0'; }
        else if (g_msgTeam && msg_type == g_msgTeam)   { g_capMsg = 2; g_capArgc = 0; g_capStr[0] = '\0'; }
        else g_capMsg = 0;
    }
    RETURN_META(MRES_IGNORED);
}
void WriteByte(int value) {
    if (g_capMsg && g_capArgc < 4) g_capByte[g_capArgc++] = value;
    RETURN_META(MRES_IGNORED);
}
void WriteString(const char* sz) {
    if (g_capMsg) CopyStr(g_capStr, sz ? sz : "", sizeof(g_capStr));
    RETURN_META(MRES_IGNORED);
}
void MessageEnd() {
    if (g_capMsg == 1) OnDeath(g_capByte[0], g_capByte[1], g_capByte[2], g_capStr);
    else if (g_capMsg == 2) OnTeamInfo(g_capByte[0], g_capStr);
    g_capMsg = 0;
    RETURN_META(MRES_IGNORED);
}

void AlertMessage(ALERT_TYPE atype, char* szFmt, ...) {
    if (atype == at_logged && g_initialized && szFmt && gpGlobals) {
        char b[256];
        va_list a; va_start(a, szFmt); vsnprintf(b, sizeof(b), szFmt, a); va_end(a);
        // Ganador de la ronda (llega antes del Round_End)
        if (strstr(b, "\"CTs_Win\""))              g_roundWinner = 1;
        else if (strstr(b, "\"Terrorists_Win\""))  g_roundWinner = 2;
        if (strstr(b, "World triggered \"Round_End\"")) {
            g_roundHookSeen = true;   // el hook anda: se usa el resumen por ronda
            OnRoundEnd();             // cuenta rondas jugadas/ganadas por jugador
            g_statsFlushNow = true;   // mandar stats al cerrar la ronda
            g_summaryAt = gpGlobals->time + ROUND_SUMMARY_DELAY;
        }
    }
    RETURN_META(MRES_IGNORED);
}

// ==================== ANTI-WALLHACK / ANTI-ESP (v3.10) ====================
// Como WHBlocker: en AddToFullPack, a quien NO tiene launcher solo se le manda
// un enemigo si de verdad lo ve (traceline desde sus ojos). Si no lo ve, el
// servidor no le manda la entidad: el wallhack/ESP no tiene que dibujar.
// Se aplica solo a no PROTEGIDOS (ver WhApply). Cvars: forjarex_wh, forjarex_wh_team.
// REQUIERE en moduleconfig.h:  #define FN_AddToFullPack AddToFullPack
// ---- Ajustes finos (constantes) ----
#define WH_HOLD         0.25f   // seg. que se sigue mandando un jugador despues de verlo (evita parpadeo)
#define WH_RETEST       0.04f   // cada cuanto se re-chequea un jugador oculto (menos = mas preciso, mas CPU)
#define WH_LEAD         0.20f   // seg. de anticipacion: se prueba donde ESTARA (evita que "aparezca de golpe" al doblar una esquina)
#define WH_NEAR_DIST    100.0f  // a menos de esto SIEMPRE se manda (cuerpo a cuerpo / esquinas pegadas)
#define WH_TRACE_FLAGS  (1 | 0x100)   // IGNORE_MONSTERS | IGNORE_GLASS (los jugadores no tapan, el vidrio se ve a traves)

static cvar_t cv_wh      = { (char*)"forjarex_wh",      (char*)"1", 0, 0.0f, NULL };
static cvar_t cv_wh_team = { (char*)"forjarex_wh_team", (char*)"0", 0, 0.0f, NULL };
// forjarex_wh_mode 1 (recomendado): al enemigo oculto se le manda una posicion FALSA fuera del
//   mapa (asi el cliente no se queda con su ultima posicion real y los ESP no tienen nada util).
//   REQUIERE tambien  #define FN_AddToFullPack_Post AddToFullPack_Post  en moduleconfig.h
// forjarex_wh_mode 0: no se manda la entidad (lo anterior; el cliente puede conservar la ultima posicion).
static cvar_t cv_wh_mode = { (char*)"forjarex_wh_mode", (char*)"1", 0, 0.0f, NULL };
static bool  g_whOn = true, g_whTeam = false, g_whMode = true;   // copias de las cvars (se refrescan 1 vez por seg.)

// [host][objetivo]
static float g_whVisUntil[MAX_PLAYERS + 1][MAX_PLAYERS + 1];   // hasta este momento se lo sigue mandando
static float g_whNextTest[MAX_PLAYERS + 1][MAX_PLAYERS + 1];   // hasta este momento sigue oculto sin re-testear

// Al jugador 'h' se le aplica el anti-wallhack?
static bool WhApply(int h) {
    const Player& p = P[h];
    if (!p.connected || p.bot) return false;
    if (ApiDown()) return false;                           // servidor desprotegido: a nadie
    if (p.state == ST_PROTECTED) return false;             // con launcher: normal
    if (p.transientWarned) return false;                   // corte momentaneo de alguien ya verificado
    if (p.state == ST_PENDING && p.token[0]) return false; // verificandose con token: se le da el beneficio de la duda
    return true;                                           // sin launcher / no verificado
}

static bool WhClear(const float* a, const float* b, edict_t* skip) {
    TraceResult tr;
    g_engfuncs.pfnTraceLine(a, b, WH_TRACE_FLAGS, skip, &tr);
    return tr.flFraction >= 1.0f;
}

// Puede 'host' ver a 'ent'? Prueba 7 puntos del cuerpo (centro, cabeza, pies y 4
// lados) en la posicion actual y, si se esta moviendo, tambien en la posicion
// que tendra en WH_LEAD segundos.
static bool WhVisible(edict_t* host, edict_t* ent) {
    const float eye[3] = { host->v.origin[0] + host->v.view_ofs[0],
                           host->v.origin[1] + host->v.view_ofs[1],
                           host->v.origin[2] + host->v.view_ofs[2] };
    const float* mn = ent->v.absmin;
    const float* mx = ent->v.absmax;
    const float cx = (mn[0] + mx[0]) * 0.5f, cy = (mn[1] + mx[1]) * 0.5f, cz = (mn[2] + mx[2]) * 0.5f;
    const float x0 = mn[0] + 4.0f, x1 = mx[0] - 4.0f, y0 = mn[1] + 4.0f, y1 = mx[1] - 4.0f;
    const float zt = mx[2] - 4.0f, zb = mn[2] + 4.0f;

    for (int pass = 0; pass < 2; pass++) {
        float dx = 0.0f, dy = 0.0f;
        if (pass == 1) {
            const float vx = ent->v.velocity[0], vy = ent->v.velocity[1];
            if (vx * vx + vy * vy < 2500.0f) break;   // casi quieto: no hace falta predecir
            dx = vx * WH_LEAD; dy = vy * WH_LEAD;
        }
        const float pts[7][3] = {
            { cx + dx, cy + dy, cz }, { cx + dx, cy + dy, zt }, { cx + dx, cy + dy, zb },
            { x0 + dx, y0 + dy, cz }, { x1 + dx, y0 + dy, cz }, { x0 + dx, y1 + dy, cz }, { x1 + dx, y1 + dy, cz }
        };
        for (int k = 0; k < 7; k++)
            if (WhClear(eye, pts[k], host)) return true;
    }
    return false;
}

// Hook del motor: el servidor arma lo que le manda a cada cliente.
// Devolver SUPERCEDE con 0 = esa entidad NO se manda a ese jugador.
// Contadores de diagnostico (forjarex_status). Si "hook llamado" queda en 0, el
// motor no esta llamando al hook: falta #define FN_AddToFullPack en moduleconfig.h
static unsigned g_whCalls = 0, g_whCallsPl = 0, g_whSkipApply = 0, g_whSkipState = 0,
                g_whSkipTeam = 0, g_whSkipNear = 0, g_whShown = 0, g_whHidden = 0,
                g_whPostCalls = 0, g_whSpoofed = 0;
static bool g_whPendHide = false;        // el Pre decidio ocultar: el Post le falsea la posicion
static bool g_whFallbackWarned = false;

// Ocultar a 'e' para 'h'. Modo 1: se deja pasar y el Post le pone una posicion falsa.
// Si el Post nunca se llama (falta FN_AddToFullPack_Post) se cae solo al modo 0
// (no mandar la entidad) para no quedar sin proteccion.
#define WH_HIDE_RET() do { \
        g_whHidden++; \
        if (g_whMode && (g_whPostCalls > 0 || g_whCalls < 300)) { g_whPendHide = true; RETURN_META_VALUE(MRES_IGNORED, 0); } \
        if (g_whMode && !g_whFallbackWarned) { g_whFallbackWarned = true; \
            Log("AVISO Anti-WH: forjarex_wh_mode 1 necesita '#define FN_AddToFullPack_Post AddToFullPack_Post' en moduleconfig.h. Mientras tanto se usa el modo 0 (no mandar la entidad)."); } \
        RETURN_META_VALUE(MRES_SUPERCEDE, 0); \
    } while (0)

int AddToFullPack(struct entity_state_s* state, int e, edict_t* ent, edict_t* host, int hostflags, int player, unsigned char* pSet) {
    g_whPendHide = false;
    if (++g_whCalls == 1) Log("Anti-WH: el hook AddToFullPack esta activo (el motor lo esta llamando)");
    if (!player || !g_whOn || !g_initialized || !gpGlobals || !host || !ent || host == ent)
        RETURN_META_VALUE(MRES_IGNORED, 0);
    g_whCallsPl++;
    const int h = ENTINDEX(host);
    if (h < 1 || h > MAX_PLAYERS || e < 1 || e > MAX_PLAYERS || !WhApply(h)) { g_whSkipApply++; RETURN_META_VALUE(MRES_IGNORED, 0); }
    // quien mira: solo si esta vivo y jugando (los espectadores/HLTV no)
    if (host->v.deadflag != 0 || host->v.iuser1 != 0 || (host->v.flags & FL_PROXY)) { g_whSkipState++; RETURN_META_VALUE(MRES_IGNORED, 0); }
    // a quien mira: solo jugadores vivos y en juego
    if (ent->v.deadflag != 0 || ent->v.iuser1 != 0) { g_whSkipState++; RETURN_META_VALUE(MRES_IGNORED, 0); }
    // companeros: normal (salvo forjarex_wh_team 1)
    if (!g_whTeam && P[h].team != 0 && P[h].team == P[e].team) { g_whSkipTeam++; RETURN_META_VALUE(MRES_IGNORED, 0); }
    // muy cerca: siempre
    {
        const float dx = ent->v.origin[0] - host->v.origin[0];
        const float dy = ent->v.origin[1] - host->v.origin[1];
        const float dz = ent->v.origin[2] - host->v.origin[2];
        if (dx * dx + dy * dy + dz * dz < WH_NEAR_DIST * WH_NEAR_DIST) { g_whSkipNear++; RETURN_META_VALUE(MRES_IGNORED, 0); }
    }
    const float now = gpGlobals->time;
    if (now < g_whVisUntil[h][e]) { g_whShown++; RETURN_META_VALUE(MRES_IGNORED, 0); }   // visto hace instantes
    if (now < g_whNextTest[h][e]) WH_HIDE_RET();                                          // oculto, todavia no toca re-testear

    if (WhVisible(host, ent)) {
        g_whVisUntil[h][e] = now + WH_HOLD;
        g_whShown++;
        RETURN_META_VALUE(MRES_IGNORED, 0);
    }
    g_whNextTest[h][e] = now + WH_RETEST;
    WH_HIDE_RET();   // no lo ve
}

static unsigned WhRnd(unsigned& s) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; }

// Post: si el Pre decidio ocultar a este jugador, se le cambian los datos que
// van al cliente (SOLO el paquete, la entidad real del servidor no se toca):
// posicion falsa lejos y fuera del mapa (cambia cada ~2 s), sin velocidad, sin
// arma y sin dibujar. Asi los ESP no ven la posicion real ni una "ultima conocida".
int AddToFullPack_Post(struct entity_state_s* state, int e, edict_t* ent, edict_t* host, int hostflags, int player, unsigned char* pSet) {
    g_whPostCalls++;
    if (g_whPendHide) {
        g_whPendHide = false;
        if (state && gpGlobals && host && META_RESULT_ORIG_RET(int) != 0) {
            unsigned sd = ((unsigned)ENTINDEX(host) * 2654435761u) ^ ((unsigned)e * 40503u) ^ ((unsigned)(gpGlobals->time * 0.5f) * 2246822519u);
            if (!sd) sd = 1;
            for (int k = 0; k < 3; k++) {
                const unsigned r = WhRnd(sd);
                const float mag = 9000.0f + (float)((r >> 1) % 4000);   // fuera de los limites del mapa
                state->origin[k] = (r & 1) ? mag : -mag;
                state->velocity[k] = 0.0f;
            }
            state->effects |= 128;       // EF_NODRAW
            state->weaponmodel = 0;
            g_whSpoofed++;
        }
    }
    RETURN_META_VALUE(MRES_IGNORED, 0);
}

// ==================== ANTI-ESP POR SONIDO (v3.11) ====================
// Problema: el servidor manda cada sonido (pasos, recarga, salto, cuchillo...) con el ORIGEN real del
// que lo hizo. Los cheats "sound ESP" leen ese origen y dibujan la caja ahi, aunque el AddToFullPack
// ya oculte al personaje. Por eso la caja desaparecia cuando el jugador caminaba en silencio.
// Solucion: se intercepta SV_StartSound (ReHLDS). Si el que suena es un jugador, se decide POR
// DESTINATARIO con las mismas reglas que el anti-WH (sin launcher, enemigo, lejos y sin linea de
// vision): a esos no se les manda el sonido; a todos los demas si. Si nadie debe quedar afuera, el
// sonido sigue su camino normal (cero costo extra).
// Limites: no cubre los eventos de disparo (PlaybackEvent) ni sonidos de entidades que no son jugadores.
static cvar_t cv_wh_sound = { (char*)"forjarex_wh_sound", (char*)"1", 0, 0.0f, NULL };
static bool     g_whSound = true;                 // copia de la cvar (se refresca 1 vez por seg.)
static bool     g_sndActive = false;              // hook registrado en ReHLDS
static unsigned g_sndCalls = 0, g_sndPlayer = 0, g_sndFiltered = 0, g_sndSent = 0, g_sndSkipRecip = 0;
static char     g_sndInfo[96] = "";
#define FORJ_SND_STOP   (1 << 5)                  // SND_STOP: nunca se filtra (si no, quedarian sonidos colgados)

// El jugador 'h' NO debe recibir el sonido del jugador 'e'? (mismas reglas que AddToFullPack)
static bool SndBlockedFor(int h, int e, edict_t* ent, float now) {
    if (!WhApply(h)) return false;                                   // con launcher / no aplica: normal
    edict_t* host = Ent(h);
    if (!host) return false;
    if (host->v.deadflag != 0 || host->v.iuser1 != 0 || (host->v.flags & FL_PROXY)) return false;   // muerto/espectador/HLTV
    if (!g_whTeam && P[h].team != 0 && P[h].team == P[e].team) return false;                        // companeros
    {
        const float dx = ent->v.origin[0] - host->v.origin[0];
        const float dy = ent->v.origin[1] - host->v.origin[1];
        const float dz = ent->v.origin[2] - host->v.origin[2];
        if (dx * dx + dy * dy + dz * dz < WH_NEAR_DIST * WH_NEAR_DIST) return false;                // muy cerca
    }
    if (now < g_whVisUntil[h][e]) return false;                      // lo ve (o lo vio hace instantes)
    if (now < g_whNextTest[h][e]) return true;                       // oculto, todavia no toca re-testear
    if (WhVisible(host, ent)) { g_whVisUntil[h][e] = now + WH_HOLD; return false; }
    g_whNextTest[h][e] = now + WH_RETEST;
    return true;
}

// v3.12: el anti-ESP por sonido usa ReHLDS, pero rehlds_api.h NO puede incluirse junto a amxxmodule.h
// (tipos duplicados). Por eso ese codigo vive al principio de ESTE MISMO archivo, dentro de
// "#ifdef FORJ_REH_TU", y compilar.sh compila forjarex.cpp dos veces (una con cada juego de headers)
// y une los dos objetos en un solo .so/.dll. Aca solo queda la logica de decision.
#ifndef FORJ_NO_REHLDS
extern "C" int  FORJ_RehInit(char* info, int infoLen);
extern "C" void FORJ_RehShutdown();

// Lo llama el hook de SV_StartSound (lado ReHLDS). Devuelve la mascara de jugadores que NO deben
// oir el sonido (0 = camino normal) y en *sendMask los que hay que mandarselo a mano.
extern "C" unsigned FORJ_SndDecide(int recipients, void* entityV, int flags, unsigned* sendMask, float* org, const char* sample) {
    edict_t* entity = (edict_t*)entityV;
    *sendMask = 0;
    g_sndCalls++;
    int e = 0;
    bool ownerExcl = false;   // pasos: el motor los manda con recipients == indice del propio jugador (= "todos menos el dueno")
    if (g_whOn && g_whSound && g_initialized && gpGlobals && entity && !(flags & FORJ_SND_STOP)) {
        e = ENTINDEX(entity);
        if (e >= 1 && e <= MAX_PLAYERS) {   // diagnostico (forjarex_debug 1): que sonidos de jugadores llegan y con que "recipients"
            static int s_dbgN = 0;
            if (s_dbgN < 300 && CVAR_GET_FLOAT("forjarex_debug") >= 1.0f) { s_dbgN++; Dbg("SONIDO jugador %d recipients=%d flags=%d muestra=%s", e, recipients, flags, sample ? sample : "?"); }
        }
        if (e >= 1 && e <= MAX_PLAYERS && recipients != 0) {
            // Medido en el servidor (log forjarex_debug): player/pl_step*.wav llega con recipients == indice del jugador
            // (el cliente predice sus propios pasos, el motor se los saltea). Esos SI se filtran por destinatario,
            // sin mandarselo al dueno. Cualquier otro recipients != 0 sigue siendo "dirigido" y no se toca.
            if (recipients == e) ownerExcl = true;
            else { g_sndSkipRecip++; e = 0; }
        }
    }
    if (e < 1 || e > MAX_PLAYERS || !P[e].connected || entity->v.deadflag != 0 || entity->v.iuser1 != 0) return 0;
    g_sndPlayer++;
    const float now = gpGlobals->time;
    unsigned blocked = 0;
    for (int h = 1; h <= MAX_PLAYERS; h++) {
        if (h == e || !P[h].connected) continue;
        if (SndBlockedFor(h, e, entity, now)) blocked |= 1u << (h - 1);
    }
    if (!blocked) return 0;   // nadie queda afuera: camino normal
    g_sndFiltered++;
    org[0] = entity->v.origin[0]; org[1] = entity->v.origin[1]; org[2] = entity->v.origin[2];
    for (int h = 1; h <= MAX_PLAYERS; h++) {
        if (!P[h].connected || P[h].bot || (blocked & (1u << (h - 1)))) continue;
        if (ownerExcl && h == e) continue;   // el dueno de los pasos no los recibe (igual que el motor)
        *sendMask |= 1u << (h - 1);
        g_sndSent++;
    }
    return blocked;
}

static void SndHookInit() {
    g_sndActive = FORJ_RehInit(g_sndInfo, (int)sizeof(g_sndInfo)) != 0;
    if (g_sndActive) Log("Anti-ESP sonido: hook SV_StartSound registrado (%s)", g_sndInfo);
    else Log("Anti-ESP sonido: %s. Queda solo el anti-WH visual.", g_sndInfo);
}
static void SndHookShutdown() { if (g_sndActive) FORJ_RehShutdown(); g_sndActive = false; }
#else
static void SndHookInit() {
    CopyStr(g_sndInfo, "modulo compilado sin el puente de ReHLDS (compilar.sh no pudo armarlo)", sizeof(g_sndInfo));
    Log("Anti-ESP sonido: %s. Queda solo el anti-WH visual (ver el bloque ANTI-ESP POR SONIDO).", g_sndInfo);
}
static void SndHookShutdown() {}
#endif

// ==================== ESTADOS / KICK ====================
static void KickPlayer(int id, const char* why) {
    edict_t* e = Ent(id); if (!e || P[id].kicked) return;
    P[id].kicked = true;
    int uid = GETPLAYERUSERID(e);
    char cmd[300]; snprintf(cmd, sizeof(cmd), "kick #%d \"%s\"\n", uid, why);
    SERVER_COMMAND(cmd);
    Log("KICK %s: %s", P[id].name, why);
}

static void SetState(int id, int st, const char* reason, float now) {
    Player& p = P[id];
    bool changed = (p.state != st) || strcmp(p.lastReason, reason) != 0;
    const int prevSt = p.state;
    p.state = st;
    CopyStr(p.lastReason, reason, sizeof(p.lastReason));
    if (changed) g_hudDirty = true;

    if (st == ST_PROTECTED) {
        p.failSince = 0;
        SetTag(id, false);
        SyncName(id);
        if (changed) Log("%s PROTEGIDO (cuenta: %s, steam: %s)", p.name, p.accountNick, p.steam[0] ? p.steam : "no");
        // v3.9.5: volvio despues de un corte -> se le avisa que ya esta todo bien
        if (prevSt == ST_NO_AC && MF_IsPlayerIngame(id))
            ChatTo(id, "Anti-cheat " C_GREEN "FORJAREX" C_DEF " verificado otra vez: ya estas " C_GREEN "PROTEGIDO" C_DEF ". No hacia falta reconectar.");
        return;
    }
    if (st != ST_NO_AC) return;

    if (changed) {
        Log("%s SIN ANTI-CHEAT (motivo: %s)", p.name, reason);
        if (p.failSince == 0) p.failSince = now;
    }
    // v3.9.5: corte momentaneo de un jugador que YA estaba verificado (ej. la API
    // se reinicio): se reintenta cada 3 s mientras dure la gracia. Pasada la
    // gracia se le muestra el motivo real (una sola vez).
    const bool cortePasajero = p.lastBeat > 0 && MotivoTransitorio(reason) && now - p.failSince < TRANSIENT_GRACE;
    if (cortePasajero) {
        if (p.nextVerify > now + 3.0f) p.nextVerify = now + 3.0f;
        p.transientWarned = true;
    } else if (p.transientWarned) {
        p.transientWarned = false;
        if (!changed && !KickMode() && MF_IsPlayerIngame(id)) ChatTo(id, Motivo(reason));
    }
    // Baneado: siempre afuera
    if (!strcmp(reason, "banned")) { KickPlayer(id, Motivo(reason)); return; }

    if (KickMode()) {
        // Los fallos que pueden ser un corte de red esperan un poco
        if (MotivoTransitorio(reason) && now - p.failSince < TRANSIENT_GRACE) { SetTag(id, true); return; }
        KickPlayer(id, Motivo(reason));
    } else {
        if (changed && MF_IsPlayerIngame(id)) {
            // v3.9.5: si YA estaba verificado en esta conexion y el motivo puede ser
            // un corte (la API se reinicio, un latido tardo), no se le dice "reabri
            // el launcher": se reintenta solo cada 3 s y se le avisa que espere.
            if (cortePasajero)
                ChatTo(id, "Reconectando con " C_GREEN "FORJAREX" C_DEF "... No salgas del servidor: se verifica solo en unos segundos.");
            else ChatTo(id, Motivo(reason));
        }
        SetTag(id, true);
    }
}

static void ResetPlayer(int id) {
    int serial = P[id].serial + 1;
    memset(&P[id], 0, sizeof(Player));
    for (int k = 0; k <= MAX_PLAYERS; k++) {   // v3.10: cache del anti-wallhack
        g_whVisUntil[id][k] = g_whNextTest[id][k] = 0;
        g_whVisUntil[k][id] = g_whNextTest[k][id] = 0;
    }
    P[id].serial = serial;
    P[id].state = ST_PENDING;
    P[id].lastNameMsg = -100;
    Lock();
    memset(&g_sh.req[id], 0, sizeof(PlayerReq));
    memset(&g_sh.res[id], 0, sizeof(PlayerRes));
    Unlock();
}

// Lee _forjtoken. El primer valor queda fijo: si cambia durante la partida
// es manipulacion (el launcher solo lo escribe antes de abrir el CS).
static void ReadToken(int id, char* infobuffer) {
    Player& p = P[id];
    char* t = INFOKEY_VALUE(infobuffer, (char*)"_forjtoken");
    char tok[80]; CopyStr(tok, t, sizeof(tok));
    if (tok[0] && !ValidToken(tok)) tok[0] = '\0';

    if (!p.tokenSeen) {
        p.tokenSeen = true;
        CopyStr(p.token, tok, sizeof(p.token));
        Dbg("%s token %s", p.name, tok[0] ? "recibido" : "ausente");
        return;
    }
    // v3.8.1: algunos cambios de userinfo (ej. cuando el modulo le cambia el
    // nombre para poner la etiqueta) llegan SIN las claves que empiezan con '_'.
    // Un token vacio no es manipulacion: solo cuenta otro token VALIDO distinto.
    if (!tok[0]) return;
    if (strcmp(tok, p.token) != 0 && !p.tampered) {
        p.tampered = true;
        p.serial++; p.waiting = false;
        Log("%s cambio su _forjtoken durante la partida", p.name);
    }
}

static void RefreshSteam(int id) {
    edict_t* e = Ent(id); if (!e) return;
    AuthIdToSteam64(GETPLAYERAUTHID(e), P[id].steam, sizeof(P[id].steam));
}

static void QueueReq(int id, int type) {
    Player& p = P[id];
    RefreshSteam(id);
    PlayerReq q; memset(&q, 0, sizeof(q));
    q.pending = true; q.type = type; q.serial = p.serial;
    CopyStr(q.token, p.token, sizeof(q.token));
    CopyStr(q.ip, p.ip, sizeof(q.ip));
    CopyStr(q.nick, p.accountNick, sizeof(q.nick));
    CopyStr(q.steam, p.steam, sizeof(q.steam));
    if (type == REQ_CHALLENGE) {
        p.chN1 = 10 + rand() % 890; p.chN2 = 10 + rand() % 890;
        q.n1 = p.chN1; q.n2 = p.chN2;
    }
    p.waiting = true;
    Lock(); g_sh.req[id] = q; Unlock();
}

// ==================== COMANDO DE CONSOLA: forjarex_status ====================
// forjarex_armas        -> nombres de arma que mando el juego en ESTE servidor
//                          (desde que arranco) y a que arma de la web van
// forjarex_armas lista  -> las 26 armas del modulo con todos sus sinonimos
static void Cmd_Armas() {
    const char* arg = CMD_ARGV(1);
    if (arg && !strcmp(arg, "lista")) {
        MF_PrintSrvConsole((char*)"------------- FORJAREX: armas del modulo (%d) -------------\n", NUM_WEAPONS);
        for (int w = 0; w < NUM_WEAPONS; w++) {
            char line[400]; int n = snprintf(line, sizeof(line), " %-10s <-", kWeapons[w]);
            for (int s2 = 0; s2 < NUM_WEAPON_SYN; s2++) {
                if (strcmp(kWeaponSyn[s2].canon, kWeapons[w])) continue;
                for (int k = 0; k < 12 && kWeaponSyn[s2].syn[k] && n < (int)sizeof(line) - 24; k++)
                    n += snprintf(line + n, sizeof(line) - n, " %s", kWeaponSyn[s2].syn[k]);
            }
            MF_PrintSrvConsole((char*)"%s\n", line);
        }
        MF_PrintSrvConsole((char*)" (se compara en minusculas, sin \"weapon_\" ni guiones/puntos/espacios)\n");
        return;
    }
    MF_PrintSrvConsole((char*)"------------- FORJAREX: armas que mando el juego -------------\n");
    if (!g_numArmasVistas) {
        MF_PrintSrvConsole((char*)" Todavia no hubo muertes en este servidor desde que arranco.\n");
    } else {
        MF_PrintSrvConsole((char*)" %-20s %-8s %s\n", "NOMBRE DEL JUEGO", "MUERTES", "EN LA WEB");
        for (int i = 0; i < g_numArmasVistas; i++) {
            const ArmaVista& a = g_armasVistas[i];
            MF_PrintSrvConsole((char*)" %-20s %-8d %s\n", a.nombre, a.veces,
                a.idx >= 0 ? kWeapons[a.idx] : "?? DESCONOCIDA (la kill cuenta, el arma no)");
        }
    }
    MF_PrintSrvConsole((char*)" Lista completa con sinonimos: forjarex_armas lista\n");
}

static void Cmd_Status() {
    int conn, rep; char info[120];
    Lock(); conn = g_sh.connState; rep = g_sh.reportState; CopyStr(info, g_sh.connInfo, sizeof(info)); Unlock();

    char srv[96]; ServerLine(srv, sizeof(srv));
    const char* reps[] = { "todavia no se envio", "OK", "RECHAZADO (clave u hora)", "RECHAZADO (datos)", "SIN CONEXION" };

    MF_PrintSrvConsole((char*)"------------- FORJAREX v%s -------------\n", MODULE_VERSION);
    MF_PrintSrvConsole((char*)" API:        https://%s\n", g_host);
    MF_PrintSrvConsole((char*)" Conexion:   %s\n", conn == 0 ? "comprobando..." : info);
    MF_PrintSrvConsole((char*)" Estado:     %s\n", srv);
    char shown[64]; int shownPort; Lock(); CopyStr(shown, g_sh.sip, sizeof(shown)); shownPort = g_sh.sport; Unlock();
    if (shown[0]) MF_PrintSrvConsole((char*)" IP publica: %s:%d (%s)\n", shown, shownPort, g_ipSource);
    else          MF_PrintSrvConsole((char*)" IP publica: (sin detectar - poner forjarex_public_ip)\n");
    MF_PrintSrvConsole((char*)" Puerto:     %d (%s)%s%s\n", shownPort, g_portSrc[0] ? g_portSrc : "detectando...", g_portCands[0] ? " - UDP abiertos: " : "", g_portCands);
    MF_PrintSrvConsole((char*)" Reporte web:%s\n", reps[rep >= 0 && rep <= 4 ? rep : 0]);
    MF_PrintSrvConsole((char*)" Modo:       %s\n", KickMode() ? "KICK" : "ETIQUETA");
    MF_PrintSrvConsole((char*)" Debug:      %s\n", CVAR_GET_FLOAT("forjarex_debug") >= 1.0f ? "SI (se anota todo)" : "no");
    MF_PrintSrvConsole((char*)" Anti-WH:    %s%s | modo %d (%s) (solo a jugadores sin launcher)\n", g_whOn ? "ACTIVO" : "apagado", g_whTeam ? " + companeros" : "",
        g_whMode ? 1 : 0, g_whMode ? "posicion falsa" : "no mandar entidad");
    MF_PrintSrvConsole((char*)"   hook llamado %u veces (de jugadores: %u) | ocultos %u (posicion falseada %u, post llamado %u) | mostrados %u | saltados: no aplica %u, estado %u, equipo %u, cerca %u\n",
        g_whCalls, g_whCallsPl, g_whHidden, g_whSpoofed, g_whPostCalls, g_whShown, g_whSkipApply, g_whSkipState, g_whSkipTeam, g_whSkipNear);
    if (g_whMode && g_whCalls > 300 && !g_whPostCalls) MF_PrintSrvConsole((char*)"   !! Falta  #define FN_AddToFullPack_Post AddToFullPack_Post  en moduleconfig.h: se esta usando el modo 0\n");
    if (!g_whCalls) MF_PrintSrvConsole((char*)"   !! El motor NO esta llamando al hook: falta  #define FN_AddToFullPack AddToFullPack  en moduleconfig.h (y recompilar)\n");
    MF_PrintSrvConsole((char*)" Anti-ESP sonido: %s%s%s\n", g_sndActive ? (g_whSound ? "ACTIVO" : "apagado (forjarex_wh_sound 0)") : "NO DISPONIBLE",
        g_sndInfo[0] ? " - " : "", g_sndInfo);
    if (g_sndActive)
        MF_PrintSrvConsole((char*)"   sonidos vistos %u | de jugadores %u | filtrados para algun cliente %u (envios individuales %u) | dirigidos sin tocar %u\n",
            g_sndCalls, g_sndPlayer, g_sndFiltered, g_sndSent, g_sndSkipRecip);
    {
        char pmv[32], plv[32]; Lock(); CopyStr(pmv, g_sh.panelModVer, sizeof(pmv)); CopyStr(plv, g_sh.launcherVer, sizeof(plv)); Unlock();
        MF_PrintSrvConsole((char*)" Version:    modulo %s | minima del panel: %s%s | launcher minimo: %s\n", MODULE_VERSION,
            pmv[0] ? pmv : "?", (pmv[0] && VerCmp(MODULE_VERSION, pmv) < 0) ? " (DESACTUALIZADO)" : "", plv[0] ? plv : "?");
        MF_PrintSrvConsole((char*)" Log:        addons/amxmodx/logs/forjarex/forjarex_AAAAMMDD.log\n");
    }
    MF_PrintSrvConsole((char*)" Jugadores:\n");
    int n = 0;
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        const Player& p = P[i];
        if (!p.connected) continue;
        n++;
        if (p.bot) { MF_PrintSrvConsole((char*)"  #%-2d %-24s BOT\n", i, p.name); continue; }
        const char* st = p.state == ST_PROTECTED ? "PROTEGIDO" : p.state == ST_NO_AC ? "SIN AC" : "VERIFICANDO";
        MF_PrintSrvConsole((char*)"  #%-2d %-24s %-11s token:%s steam:%s WH:%s %s%s\n", i, p.name, st,
            p.token[0] ? "si" : "no", p.steam[0] ? p.steam : "-", WhApply(i) ? "si" : "no",
            p.lastReason[0] && strcmp(p.lastReason, "ok") ? "motivo:" : "",
            p.lastReason[0] && strcmp(p.lastReason, "ok") ? p.lastReason : "");
    }
    if (!n) MF_PrintSrvConsole((char*)"  (ninguno)\n");
    MF_PrintSrvConsole((char*)"-----------------------------------------\n");
}

// ==================== AMXX ====================
void OnAmxxAttach() {
    LockInit();
    memset(&g_sh, 0, sizeof(g_sh));
    g_sh.apiOnline = true;
    memset(P, 0, sizeof(P));
    srand((unsigned)time(NULL));

    Deobf(kObfHost, g_host, sizeof(g_host));
    Deobf(kObfKey, g_key, sizeof(g_key));
    JsonEscape(g_key, g_keyEsc, sizeof(g_keyEsc));

    CVAR_REGISTER(&cv_kick);
    CVAR_REGISTER(&cv_publicip);
    CVAR_REGISTER(&cv_debug);
    CVAR_REGISTER(&cv_port);
    CVAR_REGISTER(&cv_wh);        // v3.10
    CVAR_REGISTER(&cv_wh_team);
    CVAR_REGISTER(&cv_wh_mode);
    CVAR_REGISTER(&cv_wh_sound);   // v3.11
    REG_SVR_COMMAND((char*)"forjarex_status", Cmd_Status);
    REG_SVR_COMMAND((char*)"forjarex_armas", Cmd_Armas);

    StartWorker();
    SndHookInit();   // v3.11: anti-ESP por sonido (ReHLDS)
    Log("Modulo FORJAREX v%s cargado. API: %s", MODULE_VERSION, g_host);
}

void OnAmxxDetach() {
    SndHookShutdown();   // v3.11
    StopWorker();
    LockFree();
    LogFileClose();
}

void OnPluginsLoaded() {
    g_initialized = true;
}

// ==================== METAMOD ====================
BOOL ClientConnect(edict_t* e, const char* pszName, const char* pszAddress, char szRejectReason[128]) {
    int id = ENTINDEX(e);
    if (id >= 1 && id <= MAX_PLAYERS) {
        ResetPlayer(id);
        Player& p = P[id];
        p.connected = true;
        p.connectTime = gpGlobals->time;
        p.lastChallenge = -1000;
        CleanTag(pszName, p.name, sizeof(p.name));
        CopyStr(p.ip, pszAddress, sizeof(p.ip));
        char* colon = strrchr(p.ip, ':'); if (colon) *colon = '\0';

        // Bots (POD-Bot, etc.): el anti-cheat no se aplica
        p.bot = (e->v.flags & FL_FAKECLIENT) != 0;
        if (p.bot) RETURN_META_VALUE(MRES_IGNORED, TRUE);

        char* ib = GET_INFOKEYBUFFER(e);
        if (ib) ReadToken(id, ib);
        Log("Conectando: %s (%s) token:%s", p.name, p.ip, p.token[0] ? "si" : "no");

        // forjarex_kick 1: sin launcher no entra (con la API andando)
        if (KickMode() && !ApiDown() && !p.token[0] && g_initialized) {
            CopyStr(szRejectReason, Motivo("sin_launcher"), 128);
            Log("RECHAZADO %s: sin launcher", p.name);
            p.connected = false;
            RETURN_META_VALUE(MRES_SUPERCEDE, FALSE);
        }
    }
    RETURN_META_VALUE(MRES_IGNORED, TRUE);
}

void ClientPutInServer(edict_t* e) {
    int id = ENTINDEX(e);
    if (id >= 1 && id <= MAX_PLAYERS && P[id].connected) {
        const char* auth = GETPLAYERAUTHID(e);
        if ((e->v.flags & FL_FAKECLIENT) || (auth && !strcmp(auth, "BOT"))) P[id].bot = true;
        if (P[id].bot) RETURN_META(MRES_IGNORED);
        char* ib = GET_INFOKEYBUFFER(e);
        if (ib) ReadToken(id, ib);
        RefreshSteam(id);
        if (ApiDown()) SetTag(id, true);
        g_hudDirty = true;
    }
    RETURN_META(MRES_IGNORED);
}

void ClientUserInfoChanged(edict_t* e, char* infobuffer) {
    int id = ENTINDEX(e);
    if (id < 1 || id > MAX_PLAYERS || !P[id].connected || P[id].bot || !infobuffer) RETURN_META(MRES_IGNORED);

    ReadToken(id, infobuffer);

    char* raw = INFOKEY_VALUE(infobuffer, (char*)"name");
    if (raw && raw[0]) {
        Player& p = P[id];
        // Nombre que el servidor le tenia puesto ANTES de este cambio. Si llega
        // igual, no es un cambio del jugador (es otro setinfo o nuestro propio eco).
        char oldWant[64]; DesiredName(id, oldWant, sizeof(oldWant));
        bool userChanged = strcmp(raw, oldWant) != 0;

        char clean[64]; CleanTag(raw, clean, sizeof(clean));
        // Protegido: manda el nick de la cuenta; si no, se acepta el cambio
        if (!(p.state == ST_PROTECTED && p.accountNick[0]))
            CopyStr(p.name, clean, sizeof(p.name));
        char want[64]; DesiredName(id, want, sizeof(want));
        if (strcmp(raw, want) != 0)
            g_engfuncs.pfnSetClientKeyValue(id, infobuffer, (char*)"name", want);

        if (userChanged && g_initialized && gpGlobals && MF_IsPlayerIngame(id))
            AnnounceNameChange(id, clean, gpGlobals->time);
    }
    RETURN_META(MRES_IGNORED);
}

// Ya no hay comandos de chat. Se deja vacio por si tu moduleconfig.h todavia
// tiene "#define FN_ClientCommand ClientCommand" (asi compila igual). Podes
// borrar esta funcion junto con ese #define.
void ClientCommand(edict_t* e) {
    RETURN_META(MRES_IGNORED);
}

void ClientDisconnect(edict_t* e) {
    int id = ENTINDEX(e);
    if (id >= 1 && id <= MAX_PLAYERS) {
        if (P[id].connected) {
            Log("Desconectado: %s", P[id].name);
            FlushStats(gpGlobals ? gpGlobals->time : 0, true);   // no perder sus stats
        }
        ResetPlayer(id);
    }
    RETURN_META(MRES_IGNORED);
}

void ServerActivate_Post(edict_t* pEdictList, int edictCount, int clientMax) {
    g_lastTick = 0; g_lastHUD = 0; g_lastWarn = 0; g_lastCfgSync = -100; g_warnedNoIP = false;
    g_summaryAt = 0; g_hudDirty = true;
    g_lastStatsFlush = gpGlobals->time;
    g_gamePort = 0;   // v3.9.4: se vuelve a detectar el puerto en el mapa nuevo
    g_roundWinner = 0; g_statsFlushNow = false;
    memset(g_whVisUntil, 0, sizeof(g_whVisUntil));   // v3.10: el reloj del motor vuelve a 0
    memset(g_whNextTest, 0, sizeof(g_whNextTest));
    // Escalonados para no juntar mensajes en el chat
    g_nextInfo = gpGlobals->time + 20.0f;
    g_nextNickRule = gpGlobals->time + 50.0f;
    g_nextIpInfo = gpGlobals->time + 35.0f;
    g_nextSummary = gpGlobals->time + SUMMARY_EVERY;
    g_nextAd = gpGlobals->time + 150.0f;
    g_msgSayText = 0;   // se vuelve a buscar el id de SayText en el mapa nuevo
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        if (!P[i].connected) continue;
        P[i].connectTime = 0; P[i].nextVerify = 0; P[i].lastChallenge = -1000;
        P[i].verifiedSince = 0; P[i].failSince = 0; P[i].waiting = false; P[i].serial++;
        P[i].lastBeat = 0; P[i].lastColoc = 0; P[i].lastNameMsg = -100;
    }
    if (g_versionMismatch) BannerDesactualizado();
    Log("FORJAREX v%s activo en %s | modo: %s", MODULE_VERSION, STRING(gpGlobals->mapname),
        KickMode() ? "KICK (sin launcher no entra)" : "ETIQUETA (FORJ-OFF)");
    RETURN_META(MRES_IGNORED);
}

void ServerDeactivate() {
    RETURN_META(MRES_IGNORED);
}

// ==================== LOGICA (1 vez por segundo) ====================
// IP que NO sirve como publica (local, privada o vacia)
static bool IpNoPublica(const char* ip) {
    if (!ip || !ip[0]) return true;
    if (!strcmp(ip, "localhost") || !strcmp(ip, "0.0.0.0") || !strncmp(ip, "127.", 4)) return true;
    if (!strncmp(ip, "10.", 3) || !strncmp(ip, "192.168.", 8)) return true;
    if (!strncmp(ip, "172.", 4)) { int b = atoi(ip + 4); if (b >= 16 && b <= 31) return true; }
    return false;
}

// ==================== PUERTO REAL DEL SERVIDOR (v3.9.4) ====================
// Antes se leia la cvar "port" (y si no, 27015). Si el servidor arranca con
// otro puerto desde la linea de comando o el panel del host, esa cvar puede no
// coincidir y la web mostraba un puerto equivocado. Ahora se le pregunta al
// SISTEMA en que puertos UDP esta escuchando este proceso y se elige el del juego.
//  Orden: forjarex_port (manual) > puerto UDP real que coincide con hostport/port
//         > puerto UDP real (descartando 27005 cliente y 26900-26910 Steam) > cvars > 27015
#ifdef _WIN32
// GetExtendedUdpTable se carga en tiempo de ejecucion (no hace falta linkear iphlpapi.lib)
struct FxUdpRow   { DWORD localAddr; DWORD localPort; DWORD owningPid; };
struct FxUdpTable { DWORD numEntries; FxUdpRow table[1]; };
typedef DWORD (WINAPI *PFN_GetExtUdp)(PVOID, PDWORD, BOOL, ULONG, int, ULONG);
static int ListUdpPorts(int* out, int max) {
    HMODULE h = LoadLibraryA("iphlpapi.dll"); if (!h) return 0;
    PFN_GetExtUdp fn = (PFN_GetExtUdp)GetProcAddress(h, "GetExtendedUdpTable");
    if (!fn) return 0;
    const ULONG FX_AF_INET = 2; const int FX_UDP_TABLE_OWNER_PID = 1;
    DWORD size = 0;
    fn(NULL, &size, FALSE, FX_AF_INET, FX_UDP_TABLE_OWNER_PID, 0);
    if (!size) return 0;
    size += 1024;
    FxUdpTable* t = (FxUdpTable*)malloc(size);
    if (!t) return 0;
    int n = 0;
    if (fn(t, &size, FALSE, FX_AF_INET, FX_UDP_TABLE_OWNER_PID, 0) == 0) {
        DWORD pid = GetCurrentProcessId();
        for (DWORD i = 0; i < t->numEntries && n < max; i++) {
            if (t->table[i].owningPid != pid) continue;
            DWORD p = t->table[i].localPort;                      // orden de red en los 16 bits bajos
            int port = (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));
            if (port > 0) out[n++] = port;
        }
    }
    free(t);
    return n;
}
#else
// Linux: se recorren los descriptores del proceso y se pregunta el puerto de los sockets UDP.
static int ListUdpPorts(int* out, int max) {
    int n = 0;
    for (int fd = 3; fd < 4096 && n < max; fd++) {
        int type = 0; socklen_t tl = sizeof(type);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_DGRAM) continue;
        struct sockaddr_in a; socklen_t al = sizeof(a); memset(&a, 0, sizeof(a));
        if (getsockname(fd, (struct sockaddr*)&a, &al) != 0 || a.sin_family != AF_INET) continue;
        int port = ntohs(a.sin_port);
        if (port > 0) out[n++] = port;
    }
    return n;
}
#endif
static void DetectGamePort() {
    int manual = (int)CVAR_GET_FLOAT("forjarex_port");
    // v3.9.4: si pusieron forjarex_public_ip "IP:puerto", ese puerto vale como manual
    int ipPort = 0;
    { const char* pip = CVAR_GET_STRING("forjarex_public_ip"); const char* c = pip ? strchr(pip, ':') : NULL; if (c) ipPort = atoi(c + 1); }
    int hostport = (int)CVAR_GET_FLOAT("hostport"), cvport = (int)CVAR_GET_FLOAT("port"), clport = (int)CVAR_GET_FLOAT("clientport");
    int cand[32]; int nc = ListUdpPorts(cand, 32);
    g_portCands[0] = '\0';
    for (int i = 0, ln = 0; i < nc && ln < (int)sizeof(g_portCands) - 8; i++) ln += snprintf(g_portCands + ln, sizeof(g_portCands) - ln, "%s%d", i ? ", " : "", cand[i]);
    int port = 0; const char* src = "";
    if (manual > 0 && manual < 65536) { port = manual; src = "forjarex_port (manual)"; }
    else if (ipPort > 0 && ipPort < 65536) { port = ipPort; src = "forjarex_public_ip (IP:puerto)"; }
    if (!port) for (int i = 0; i < nc; i++) if (hostport > 0 && cand[i] == hostport) { port = hostport; src = "hostport (verificado)"; break; }
    if (!port) for (int i = 0; i < nc; i++) if (cvport > 0 && cand[i] == cvport) { port = cvport; src = "port (verificado)"; break; }
    if (!port) {
        int best = 0;
        for (int i = 0; i < nc; i++) {
            int c = cand[i];
            if (c == 27005 || (clport > 0 && c == clport) || (c >= 26900 && c <= 26910)) continue;   // cliente / Steam
            bool inRange = c >= 27000 && c <= 27999, bestIn = best >= 27000 && best <= 27999;
            if (!best || (inRange && !bestIn)) best = c;
        }
        if (best) { port = best; src = "detectado (socket UDP del servidor)"; }
    }
    if (!port && hostport > 0) { port = hostport; src = "cvar hostport"; }
    if (!port && cvport > 0)   { port = cvport;   src = "cvar port"; }
    if (!port) { port = 27015; src = "por defecto"; }
    if (port != g_gamePort || strcmp(src, g_portSrc) != 0)
        Log("Puerto del servidor: %d (%s)%s%s%s", port, src, g_portCands[0] ? " | puertos UDP abiertos: " : "", g_portCands, g_portCands[0] ? "" : "");
    g_gamePort = port;
    CopyStr(g_portSrc, src, sizeof(g_portSrc));
}

static void SyncReport(float now) {
    // v3.9.4: puerto real del servidor (al arrancar, al cambiar de mapa y cada 60 s)
    static float nextPortCheck = 0;
    if (!g_gamePort || now >= nextPortCheck || now < nextPortCheck - 120.0f) { DetectGamePort(); nextPortCheck = now + 60.0f; }
    if (now - g_lastCfgSync < 5.0f && now >= g_lastCfgSync) return;
    g_lastCfgSync = now;

    const int dr = DownReason();
    const char* status = dr == DR_NONE ? "ACTIVO" : dr == DR_MAINT ? "MANTENIMIENTO"
                       : dr == DR_VERSION ? "DESACTUALIZADO" : "DESPROTEGIDO";
    int players = 0;
    for (int i = 1; i <= MAX_PLAYERS; i++) if (P[i].connected) players++;

    // IP publica del servidor, en este orden:
    //  1) forjarex_public_ip (si la pusieron a mano, manda esa)
    //  2) la cvar "ip" del servidor, si es publica
    //  3) AUTOMATICA: la IP con la que la API ve llegar a este servidor
    char sip[64];
    CopyStr(sip, CVAR_GET_STRING("forjarex_public_ip"), sizeof(sip));
    { char* c = strchr(sip, ':'); if (c) *c = '\0'; }   // v3.9.4: "IP:puerto" -> solo la IP (el puerto lo toma DetectGamePort)
    g_ipSource = "forjarex_public_ip";
    if (IpNoPublica(sip)) {
        CopyStr(sip, CVAR_GET_STRING("ip"), sizeof(sip));
        g_ipSource = "cvar ip";
    }
    if (IpNoPublica(sip)) {
        Lock(); CopyStr(sip, g_sh.autoIP, sizeof(sip)); Unlock();
        g_ipSource = "automatica (API)";
    }
    if (IpNoPublica(sip)) {
        sip[0] = '\0';
        g_ipSource = "ninguna";
        if (!g_warnedNoIP && g_apiChecked && g_apiOnline) {
            g_warnedNoIP = true;   // se resetea en cada cambio de mapa
            Log("AVISO: no se pudo detectar la IP publica. Pone 'forjarex_public_ip <IP publica>' en forjarex.cfg.");
        }
    }

    // Lista de jugadores para la web (/en-vivo): nombre visible, frags, estado, tiempo
    static char list[6144];
    int ln = 0; list[0] = '\0';
    for (int i = 1; i <= MAX_PLAYERS && ln < (int)sizeof(list) - 300; i++) {
        const Player& pl = P[i];
        if (!pl.connected) continue;
        edict_t* e = Ent(i); if (!e) continue;
        char nm[64]; DesiredName(i, nm, sizeof(nm));
        char nmEsc[200]; JsonEscape(nm, nmEsc, sizeof(nmEsc));
        const char* st = pl.bot ? "pend" : (dr != DR_NONE || pl.state == ST_NO_AC) ? "off"
                       : pl.state == ST_PROTECTED ? "ac" : "pend";
        int secs = (now >= pl.connectTime) ? (int)(now - pl.connectTime) : 0;
        ln += snprintf(list + ln, sizeof(list) - ln, "%s{\"name\":\"%s\",\"frags\":%d,\"state\":\"%s\",\"bot\":%s,\"time\":%d}",
                       ln ? "," : "", nmEsc, (int)e->v.frags, st, pl.bot ? "true" : "false", secs);
    }

    Lock();
    CopyStr(g_sh.listJson, list, sizeof(g_sh.listJson));
    CopyStr(g_sh.hostname, CVAR_GET_STRING("hostname"), sizeof(g_sh.hostname));
    g_sh.reportValid = sip[0] != '\0';
    CopyStr(g_sh.sip, sip, sizeof(g_sh.sip));
    g_sh.sport = g_gamePort > 0 ? g_gamePort : 27015;   // v3.9.4: puerto real (ver DetectGamePort)
    CopyStr(g_sh.map, STRING(gpGlobals->mapname), sizeof(g_sh.map));
    g_sh.players = players;
    g_sh.maxp = gpGlobals->maxClients;
    CopyStr(g_sh.status, status, sizeof(g_sh.status));
    Unlock();
}

static void HandleResult(int id, const PlayerRes& r, float now) {
    Player& p = P[id];
    p.waiting = false;
    if (r.serial != p.serial) return;
    if (!r.netOk) { p.nextVerify = now + 3.0f; return; }   // fallo de red puntual

    if (r.type == REQ_CHALLENGE) {
        if (r.ok) {
            edict_t* e = Ent(id);
            if (e) {
                char line[64]; snprintf(line, sizeof(line), "forj_check %d + %d\n", p.chN1, p.chN2);
                CLIENT_PRINTF(e, print_console, line);
            }
            Dbg("%s forj_check %d + %d enviado", p.name, p.chN1, p.chN2);
        } else {
            Dbg("%s set-challenge rechazado: %s", p.name, r.reason);
        }
        p.lastChallenge = now;
        return;
    }

    p.nextVerify = now + VERIFY_INTERVAL;
    if (r.verified) {
        p.lastBeat = now;   // latido OK del launcher de este jugador
        if (r.nick[0]) CopyStr(p.accountNick, r.nick, sizeof(p.accountNick));
        {   // v3.9: tag del equipo (solo letras, numeros y . , - _; maximo 6)
            char tg[24]; int k = 0;
            for (const char* c = r.tag; *c && k < 6; c++)
                if ((*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') ||
                    *c == '.' || *c == ',' || *c == '-' || *c == '_') tg[k++] = *c;
            tg[k] = '\0';
            if (strcmp(tg, p.teamTag) != 0) {
                CopyStr(p.teamTag, tg, sizeof(p.teamTag));
                g_hudDirty = true;
                if (p.state == ST_PROTECTED) SyncName(id);
            }
        }
        if (!p.verified) { p.verified = true; p.verifiedSince = now; }
        p.coLocated = r.coLocated;

        // v3.8.2: un forj_check perdido no tira al jugador. Se cuenta la gracia
        // desde el ULTIMO forj_check confirmado (antes desde el primer verify:
        // despues de 75 s de juego bastaba UNA respuesta tardia para marcarlo SIN AC).
        if (r.coLocated) { p.lastColoc = now; SetState(id, ST_PROTECTED, "ok", now); }
        else {
            float desde = p.lastColoc > p.verifiedSince ? p.lastColoc : p.verifiedSince;
            if (now - desde > COLOC_GRACE) SetState(id, ST_NO_AC, "forj_check", now);
        }

        if (now - p.lastChallenge >= CHALLENGE_EVERY) p.needChallenge = true;
    } else {
        p.verified = false; p.coLocated = false; p.verifiedSince = 0;
        const char* why = r.reason[0] ? r.reason : "no_verificado";
        // "auth" es un problema del SERVIDOR (clave u hora), no del jugador:
        // no se lo castiga. La prueba de clave pone el servidor DESPROTEGIDO.
        if (!strcmp(why, "auth")) { Dbg("%s: la API rechazo la clave del servidor", p.name); return; }
        SetState(id, ST_NO_AC, why, now);
    }
}

// ==================== PARTIDA VERIFICADA (v3.9.6) ====================
// La API avisa (respuesta de /api/server/report) que en este servidor hay una
// scrim verificada. Mientras dure, TODOS los jugadores necesitan la proteccion
// activa. El que no la tiene recibe un aviso cada MATCH_WARN_EVERY segundos y
// tiene g_matchGrace segundos para activarla; si no, kick. La cuenta va por IP:
// reconectar sin proteccion no la reinicia. Con la API caida no se cuenta (no
// es culpa del jugador).
static MatchGrace* MgFind(const char* ip, bool crear, float now) {
    for (int k = 0; k < g_mgN; k++) if (!strcmp(g_mg[k].ip, ip)) return &g_mg[k];
    if (!crear) return NULL;
    if (g_mgN >= (int)(sizeof(g_mg) / sizeof(g_mg[0]))) {   // lleno: se reemplaza la mas vieja
        int old = 0; for (int k = 1; k < g_mgN; k++) if (g_mg[k].since < g_mg[old].since) old = k;
        g_mg[old] = g_mg[--g_mgN];
    }
    MatchGrace& m = g_mg[g_mgN++];
    CopyStr(m.ip, ip, sizeof(m.ip)); m.since = now; m.lastWarn = -1000;
    return &m;
}
static void MgClear(const char* ip) {
    for (int k = 0; k < g_mgN; k++) if (!strcmp(g_mg[k].ip, ip)) { g_mg[k] = g_mg[--g_mgN]; return; }
}
static void MatchTick(float now, bool apiDown) {
    char id[24], name[96]; int grace;
    Lock(); CopyStr(id, g_sh.matchId, sizeof(id)); CopyStr(name, g_sh.matchName, sizeof(name)); grace = g_sh.matchGrace > 0 ? g_sh.matchGrace : 180; Unlock();
    if (strcmp(id, g_matchId) != 0) {
        char m[240];
        if (id[0]) {
            snprintf(m, sizeof(m), "PARTIDA VERIFICADA " C_GREEN "%s" C_DEF ": todos necesitan la proteccion del launcher " C_GREEN "FORJAREX" C_DEF ". Sin proteccion: %d minutos para activarla o kick.", name[0] ? name : "", grace / 60);
            ChatAll(m);
        } else if (g_matchId[0]) {
            snprintf(m, sizeof(m), "Termino la partida verificada " C_GREEN "%s" C_DEF ".", g_matchName);
            ChatAll(m);
        }
        CopyStr(g_matchId, id, sizeof(g_matchId)); CopyStr(g_matchName, name, sizeof(g_matchName));
        g_mgN = 0; g_hudDirty = true;
    }
    g_matchGrace = grace;
    if (!g_matchId[0]) return;
    if (apiDown) {   // sin FORJAREX no se puede verificar a nadie: se pausa la cuenta
        for (int k = 0; k < g_mgN; k++) g_mg[k].since += 1.0f;
        return;
    }
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        Player& p = P[i];
        if (!p.connected || p.bot || p.kicked || !p.ip[0]) continue;
        edict_t* e = Ent(i); if (!e || (e->v.flags & FL_PROXY)) continue;   // HLTV no juega
        if (p.state == ST_PROTECTED) { MgClear(p.ip); continue; }
        MatchGrace* m = MgFind(p.ip, true, now);
        if (!m) continue;
        if (m->since > now) m->since = now;   // cambio de mapa: el reloj del motor vuelve a 0
        int left = grace - (int)(now - m->since);
        if (left <= 0) {
            char why[160];
            snprintf(why, sizeof(why), "Partida verificada FORJAREX: necesitas el launcher con la proteccion activa (forjarex.com)");
            KickPlayer(i, why);
            continue;
        }
        if (MF_IsPlayerIngame(i) && now - m->lastWarn >= MATCH_WARN_EVERY) {
            m->lastWarn = now;
            char w[220];
            snprintf(w, sizeof(w), "PARTIDA VERIFICADA: activa la proteccion del launcher " C_GREEN "FORJAREX" C_DEF ". Te quedan " C_TEAM "%d:%02d" C_DEF " o vas a ser expulsado.", left / 60, left % 60);
            ChatTo(i, w);
        }
    }
}

void StartFrame() {
    if (!g_initialized || !gpGlobals) RETURN_META(MRES_IGNORED);
    const float now = gpGlobals->time;

    // Resumen de fin de ronda (fuera del limite de 1 vez por segundo).
    // Lo dispara el hook AlertMessage si esta activado en moduleconfig.h.
    if (g_summaryAt > 0 && (now >= g_summaryAt || now < g_summaryAt - 10.0f)) {
        g_summaryAt = 0;
        RoundSummary();
    }
    // Fallback: si el hook de ronda NO esta, se manda cada SUMMARY_EVERY seg
    // asi la lista de jugadores igual aparece en el chat.
    if (!g_roundHookSeen && (now >= g_nextSummary || now < g_nextSummary - SUMMARY_EVERY - 1.0f)) {
        g_nextSummary = now + SUMMARY_EVERY;
        RoundSummary();
    }

    if (now - g_lastTick < 1.0f && now >= g_lastTick) RETURN_META(MRES_IGNORED);
    g_lastTick = now;
    {   // v3.9.5: forjarex_debug cacheado para el hilo de red (no puede llamar al motor)
        int d = CVAR_GET_FLOAT("forjarex_debug") >= 1.0f ? 1 : 0;
        if (d != g_debugOn) { g_debugOn = d; Log("Modo debug %s (archivo: addons/amxmodx/logs/forjarex/)", d ? "ACTIVADO: se anota todo" : "desactivado"); }
    }

    g_whOn   = CVAR_GET_FLOAT("forjarex_wh")      >= 1.0f;   // v3.10
    g_whTeam = CVAR_GET_FLOAT("forjarex_wh_team") >= 1.0f;
    g_whMode = CVAR_GET_FLOAT("forjarex_wh_mode") >= 1.0f;
    g_whSound = CVAR_GET_FLOAT("forjarex_wh_sound") >= 1.0f;   // v3.11
    {   // si hay jugadores y el hook nunca se llamo, avisar (una sola vez)
        static bool whWarned = false;
        if (!whWarned && !g_whCalls && g_whOn && now > 20.0f) {
            int humans = 0; for (int i = 1; i <= MAX_PLAYERS; i++) if (P[i].connected && !P[i].bot && MF_IsPlayerIngame(i)) humans++;
            if (humans) {
                whWarned = true;
                Log("AVISO Anti-WH: el motor NO esta llamando a AddToFullPack. Agrega '#define FN_AddToFullPack AddToFullPack' en moduleconfig.h y recompila el modulo.");
            }
        }
    }

    // Envio de stats: a pedido (fin de ronda / desconexion) o cada STATS_FLUSH_EVERY
    {   // respuesta del ultimo envio de stats (la escribe el hilo)
        char si[300]; Lock(); CopyStr(si, g_sh.statsInfo, sizeof(si)); g_sh.statsInfo[0] = '\0'; Unlock();
        if (si[0]) { if (strstr(si, "\"applied\":0") || strstr(si, "\"success\":false")) Log("%s", si); else Dbg("%s", si); }
    }
    if (g_statsFlushNow) { g_statsFlushNow = false; FlushStats(now, true); }
    else FlushStats(now, false);

    SyncReport(now);

    // --- Estado de la API ---
    const int wasReason = DownReason();
    const bool wasDown = wasReason != DR_NONE;
    bool wasChecked = g_apiChecked;
    bool bc = false; char bcMsg[320] = {0};
    Lock();
    if (g_sh.apiChecked) {
        g_apiChecked = true;
        g_apiOnline = g_sh.apiOnline;
        g_apiMaintenance = g_sh.apiMaintenance;
        g_versionMismatch = g_sh.versionMismatch;
        CopyStr(g_panelMin, g_sh.panelModVer, sizeof(g_panelMin));
        CopyStr(g_maintMsg, g_sh.maintMsg, sizeof(g_maintMsg));
    }
    g_authFail = g_sh.authChecked && !g_sh.authOk;
    g_lastHealthOk = g_sh.lastHealthOk;
    if (g_sh.bcReady) { bc = true; CopyStr(bcMsg, g_sh.bcMsg, sizeof(bcMsg)); g_sh.bcReady = false; }
    g_heatOn = g_sh.heatOn;   // v3.9.6: mapa de calor activado desde el panel
    char logs[32][240]; int nlogs = g_sh.logN;
    for (int k = 0; k < nlogs; k++) CopyStr(logs[k], g_sh.logQ[k], sizeof(logs[k]));
    g_sh.logN = 0;
    Unlock();
    // Sin latido OK hace rato (el hilo de red se trabo o la API no contesta)
    g_stale = g_apiChecked && g_apiOnline && g_lastHealthOk &&
              (long)(time(NULL) - g_lastHealthOk) > SERVER_BEAT_STALE;
    for (int k = 0; k < nlogs; k++) {
        if (logs[k][0] == '\x01' && logs[k][1] == 'D') Dbg("%s", logs[k] + 2);
        else Log("%s", logs[k]);
    }

    const int curReason = DownReason();
    const bool isDown = curReason != DR_NONE;
    {   // v3.9.5: cartel en consola apenas se sabe que esta desactualizado (al
        // cargar el modulo es la PRIMERA comprobacion) y cada 5 minutos
        static float nextBanner = 0; static bool lastMis = false;
        if (g_versionMismatch && (!lastMis || now >= nextBanner || now < nextBanner - 301.0f)) {
            BannerDesactualizado(); nextBanner = now + 300.0f;
        }
        lastMis = g_versionMismatch;
    }
    if (wasReason != curReason || wasChecked != g_apiChecked) g_hudDirty = true;

    if (bc) ChatAll(bcMsg);
    MatchTick(now, isDown);   // v3.9.6: partida verificada (scrims)

    // --- Avisos de interrupcion en el chat ---
    if (isDown && curReason != wasReason) {
        // Se cayo, o cambio el motivo (ej. sin conexion -> mantenimiento)
        char m[190];
        snprintf(m, sizeof(m), "%s - SERVIDOR DESPROTEGIDO", DownText(curReason));
        ChatAll(m);
        Log("ESTADO DEL SERVIDOR: %s -> %s", wasReason ? DownText(wasReason) : "PROTEGIDO", DownText(curReason));
        if (curReason == DR_OFFLINE || curReason == DR_STALE || curReason == DR_MAINT)
            ChatAll("No hace falta salir del servidor: cuando " C_GREEN "FORJAREX" C_DEF " vuelva, todos se verifican solos.", false);
        else if (curReason == DR_VERSION)
            ChatAll("Mientras el modulo este desactualizado NADIE queda protegido en este servidor (no es culpa de los jugadores).", false);
        if (curReason == DR_VERSION) ChatAll(UPDATE_MSG, false);
        if (curReason == DR_MAINT && g_maintMsg[0]) {
            snprintf(m, sizeof(m), "Aviso de FORJAREX: %s", g_maintMsg);
            ChatAll(m);
        }
        g_lastWarn = now;
        if (!wasDown)
            for (int i = 1; i <= MAX_PLAYERS; i++) if (P[i].connected && !P[i].bot) SetTag(i, true);
    } else if (wasDown && !isDown) {
        Log("ESTADO DEL SERVIDOR: %s -> PROTEGIDO", DownText(wasReason));
        if (wasReason == DR_MAINT)
            ChatAll("Termino el mantenimiento de " C_GREEN "FORJAREX" C_DEF " - servidor PROTEGIDO otra vez. Verificando jugadores... (no hace falta reconectar)");
        else if (wasReason == DR_VERSION)
            ChatAll("Modulo " C_GREEN "FORJAREX" C_DEF " al dia - servidor PROTEGIDO otra vez. Verificando jugadores... (no hace falta reconectar)");
        else
            ChatAll(C_GREEN "Conectado a FORJAREX" C_DEF " - servidor PROTEGIDO otra vez. Verificando jugadores... (no hace falta reconectar)");
        for (int i = 1; i <= MAX_PLAYERS; i++) {
            if (!P[i].connected) continue;
            P[i].serial++; P[i].waiting = false; P[i].nextVerify = 0; P[i].lastChallenge = -1000;
            P[i].verified = false; P[i].verifiedSince = 0; P[i].failSince = 0; P[i].state = ST_PENDING;
            P[i].connectTime = now;   // nueva gracia antes de kickear
        }
    }

    // Recordatorio cada 60 s mientras siga desprotegido
    if (isDown && (now - g_lastWarn >= 60.0f || now < g_lastWarn)) {
        g_lastWarn = now;
        if (curReason == DR_VERSION) {
            ChatAll(UPDATE_MSG, false);
        } else {
            char m[190];
            snprintf(m, sizeof(m), "Servidor DESPROTEGIDO: FORJAREX no puede verificar jugadores (%s).",
                     DownText(curReason));
            ChatAll(m);
        }
    }

    // --- Mensajes automaticos (no van al log) ---
    if (now >= g_nextInfo || now < g_nextInfo - INFO_EVERY - 1.0f) {
        g_nextInfo = now + INFO_EVERY;
        ChatAll("Este servidor utiliza el Anti-Cheat " C_GREEN "FORJAREX" C_DEF
                ". Mas informacion en " C_GREEN FORJ_WEB, false);
    }
    if (now >= g_nextNickRule || now < g_nextNickRule - NICKRULE_EVERY - 1.0f) {
        g_nextNickRule = now + NICKRULE_EVERY;
        if (!isDown)   // con el servidor desprotegido no aplica
            ChatAll("Con " C_GREEN "FORJAREX" C_DEF " juegas con el nombre de tu cuenta del launcher. "
                    "Sin el launcher abierto se juega con la etiqueta " TAG_FORZADO " (SIN anti-cheat).", false);
    }
    if (now >= g_nextIpInfo || now < g_nextIpInfo - IPINFO_EVERY - 1.0f) {
        g_nextIpInfo = now + IPINFO_EVERY;
        char ip[64]; int port;
        Lock(); CopyStr(ip, g_sh.sip, sizeof(ip)); port = g_sh.sport; Unlock();
        const char* modo = !strcmp(g_ipSource, "forjarex_public_ip") ? "manual"
                         : !strcmp(g_ipSource, "cvar ip") ? "manual (cvar ip)"
                         : "automatica";
        char m[190];
        if (ip[0]) snprintf(m, sizeof(m), "El modulo FORJAREX Anti-Cheat de este servidor esta configurado a la IP: "
                            C_GREEN "%s:%d" C_DEF " (%s)", ip, port, modo);
        else       snprintf(m, sizeof(m), "El modulo FORJAREX Anti-Cheat de este servidor todavia no tiene IP configurada (detectando...)");
        ChatAll(m, false);
    }
    if (now >= g_nextAd || now < g_nextAd - AD_EVERY - 1.0f) {
        g_nextAd = now + AD_EVERY;
        int k = rand() % NUM_ADS;
        if (NUM_ADS > 1 && k == g_lastAd) k = (k + 1) % NUM_ADS;   // no repetir el anterior
        g_lastAd = k;
        ChatAll(kAds[k], false);
    }

    // --- Tokens duplicados en este servidor ---
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        if (!P[i].connected || P[i].bot || !P[i].token[0] || P[i].kicked) continue;
        for (int j = i + 1; j <= MAX_PLAYERS; j++) {
            if (P[j].connected && !P[j].kicked && !strcmp(P[i].token, P[j].token)) {
                Log("Token duplicado entre %s y %s", P[i].name, P[j].name);
                // Se queda afuera el que entro despues
                int nuevo = (P[j].connectTime >= P[i].connectTime) ? j : i;
                P[nuevo].tampered = true;
            }
        }
    }

    // --- Jugadores ---
    for (int i = 1; i <= MAX_PLAYERS; i++) {
        Player& p = P[i];
        if (!p.connected || p.kicked || p.bot) continue;

        if (isDown) { if (!p.hasTag) SetTag(i, true); continue; }

        if (p.tampered) {
            // Token manipulado: no se vuelve a verificar en esta conexion
            bool dup = false;
            for (int j = 1; j <= MAX_PLAYERS; j++)
                if (j != i && P[j].connected && P[j].token[0] && !strcmp(P[j].token, p.token)) dup = true;
            SetState(i, ST_NO_AC, dup ? "token_duplicado" : "token_cambiado", now);
            continue;
        }

        PlayerRes r; bool ready;
        Lock(); ready = g_sh.res[i].ready; if (ready) { r = g_sh.res[i]; g_sh.res[i].ready = false; } Unlock();
        if (ready) HandleResult(i, r, now);
        if (p.kicked) continue;

        if (p.waiting) continue;
        if (now >= p.connectTime && now - p.connectTime < CONNECT_GRACE) continue;

        if (!p.token[0]) { SetState(i, ST_NO_AC, "sin_launcher", now); continue; }

        if (p.needChallenge && p.verified && p.accountNick[0]) {
            p.needChallenge = false;
            QueueReq(i, REQ_CHALLENGE);
        } else if (now >= p.nextVerify || now < p.nextVerify - VERIFY_INTERVAL - 1.0f) {
            QueueReq(i, REQ_VERIFY);
        }

        // Verificado pero sin resolver el forj_check a tiempo
        if (p.verified && !p.coLocated &&
            now - (p.lastColoc > p.verifiedSince ? p.lastColoc : p.verifiedSince) > COLOC_GRACE)
            SetState(i, ST_NO_AC, "forj_check", now);
    }

    // HUD: cada HUD_EVERY seg. o en cuanto cambia algun estado
    if (g_hudDirty || now - g_lastHUD >= HUD_EVERY || now < g_lastHUD) { g_lastHUD = now; UpdateHUD(); }

    RETURN_META(MRES_IGNORED);
}

#endif  // FORJ_REH_TU
