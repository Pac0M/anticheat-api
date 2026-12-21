# FORJAREX Anti-Cheat

**Sistema anti-cheat y plataforma competitiva para Counter-Strike 1.6**, compuesto por un launcher nativo para Windows, un módulo AMXX en C++ para el servidor de juego y una API en Node.js.

`C++` · `Win32 API` · `Node.js` · `Express` · `AMXX / ReHLDS` · `ECDSA` · `ETW` · `WebView2`

Alrededor de 18.000 líneas de código entre los tres componentes principales.

---

## Arquitectura

El diseño parte de una idea: **ningún componente decide solo**. El launcher observa la PC del jugador, el módulo observa la partida y la API cruza ambas fuentes.

```mermaid
flowchart LR
    subgraph PC["PC del jugador"]
        L["Launcher<br/>LauncherAC.cpp"]
        G["CS 1.6<br/>hl.exe"]
    end
    S["Servidor de juego<br/>forjarex.cpp"]
    A["API<br/>server.js"]

    L -- "vigila procesos, módulos y memoria" --> G
    L <-- "latidos firmados, reportes, listas firmadas" --> A
    G <-- "partida" --> S
    S <-- "verificación de sesión y desafíos" --> A
```

| Componente | Archivo | Responsabilidad |
|---|---|---|
| Launcher | `LauncherAC.cpp` | Detección en el cliente, integridad, sesión e interfaz |
| Módulo de servidor | `forjarex.cpp` | Verificación de jugadores, anti-wallhack, anti-ESP y estadísticas |
| API | `server.js` | Autenticación, decisiones, sanciones, panel de staff y plataforma web |

---

## Retos técnicos destacados

### 1. Prueba de que el launcher y el juego están en la misma PC
Un token robado o un launcher abierto en otra máquina no deberían servir. El servidor emite un desafío que se imprime en la consola del cliente; el launcher lo localiza **leyendo la memoria de `hl.exe`** (ASCII y UTF-16) y lo responde firmado. La API además cruza IP pública, identificador de hardware, SteamID y, de forma configurable, el servidor al que está conectado el cliente.

### 2. Detección de código inyectado
- La ruta real de cada módulo se consulta al **kernel** de Windows, no a la lista de módulos del proceso, que un cheat puede falsificar.
- Validación por hash SHA-256 y por firma Authenticode (embebida o por catálogo).
- Búsqueda de **DLL mapeadas manualmente**: memoria ejecutable privada y cabeceras PE sin módulo asociado.
- Análisis de la dirección de inicio de los hilos del juego (shellcode, `LoadLibrary` remoto, módulos ocultos).
- Monitoreo en tiempo real con **ETW**, que capta DLL que se cargan y descargan rápidamente.

### 3. Anti-wallhack y anti-ESP del lado del servidor
Para los jugadores sin launcher, el servidor no confía en el cliente:
- Comprueba la línea de visión contra varios puntos del cuerpo y anticipa el movimiento.
- Si un enemigo no es visible, **envía una posición falsa**; la entidad real del servidor no se modifica.
- Intercepta `SV_StartSound` mediante **ReHLDS** para que los sonidos no revelen la posición, decidiendo destinatario por destinatario.

### 4. Motor de riesgo por correlación temporal
No todas las señales justifican una sanción. La API asigna un peso a cada detección, lo hace **decaer con el tiempo** y suma puntos extra cuando aparecen combinaciones sospechosas (por ejemplo, una ventana superpuesta junto con lectura de memoria del juego). Al llegar a un nivel alto **avisa al staff, sin banear automáticamente**.

### 5. Reducción de falsos positivos
- El control de temporización anti-depurador exige varias mediciones lentas seguidas y descarta las suspensiones del sistema.
- El launcher distingue entre un congelamiento de toda la PC y una suspensión dirigida solo contra él.
- Los latidos toleran una respuesta perdida y los reportes son idempotentes.

---

## Funcionalidades del anti-cheat

### Launcher (cliente)

| Área | Funciones |
|---|---|
| Integridad de archivos | Listas de hashes permitidos y prohibidos, escaneo y reescaneo de la carpeta del juego |
| Memoria e inyección | Escaneo de módulos, memoria e hilos; detección de *manual mapping* |
| Cheats externos | Ventanas superpuestas, accesos abiertos a `hl.exe`, proceso padre sospechoso |
| Entorno | Drivers vulnerables o de cheats, modo de prueba de Windows, depuración del kernel, máquinas virtuales |
| Autoprotección | Anti-debug, anti-suspensión, vigilancia cruzada de hilos (*watchdog*), ofuscación de textos en compilación |
| Evidencia | Capturas de pantalla (DXGI Desktop Duplication, con métodos alternativos) |
| Resiliencia | Cola local de reportes con reintentos ante cortes de red |

Según su gravedad, una detección **sanciona**, **interrumpe la protección** o solo **se registra para revisión**.

### Módulo de servidor (AMXX)
- Verificación periódica de cada jugador contra la API.
- Detección de tokens cambiados, duplicados o inválidos.
- Política configurable: expulsar a quien no use el launcher o dejarlo entrar marcado.
- Partidas verificadas (*scrims*) con protección obligatoria.
- Estadísticas por arma, rondas, headshots y mapas de calor.
- HUD y mensajes de estado, con registro diario propio.
- Comunicación de red en un hilo separado, para no bloquear la partida.

### API y panel de administración
- Sesiones ligadas a hardware, con renovación de token en cada activación.
- Latidos con desafío-respuesta.
- Listas de detección **firmadas con ECDSA P-256** y *nonce* contra reenvíos.
- Control del hash del ejecutable para rechazar launchers no aprobados.
- Bloqueo por cuenta, hardware y SteamID.
- Roles (jugador, administrador, owner), historial de detecciones, evidencias y apelaciones.
- Limitación de intentos, cabeceras de seguridad, protección de archivos sensibles y escritura atómica de datos.

---

## Plataforma competitiva

Además del anti-cheat, la API (casi 300 rutas) da soporte a:

- Perfiles, seguidores, mensajería, foro y notificaciones.
- Equipos, torneos con llaves, *scrims* y clasificación ELO.
- Listado de servidores, partidas en vivo y rankings.
- Economía virtual, tienda, misiones y logros.
- Vinculación de cuentas con Steam mediante OpenID.
- Soporte por tickets y reportes de jugadores.

El launcher integra esta web con **Microsoft Edge WebView2** y la destruye al activar la protección para liberar recursos durante el juego.

---

## Tecnologías

| Capa | Tecnologías |
|---|---|
| Cliente | C++, Win32, WinINet, CNG (BCrypt), WinTrust, ETW, Direct3D 11 / DXGI, GDI+, WebView2 |
| Servidor de juego | C++, AMXX Module SDK, HLSDK, ReHLDS API, hilos Win32 y pthreads |
| Backend | Node.js (módulos ES), Express, `crypto`, persistencia en JSON, `sharp` (opcional) |

---

## Puesta en marcha

### API
```bash
npm install express cors
npm install sharp   # opcional: vistas previas al compartir
node server.js
```
El proyecto debe declarar `"type": "module"` en `package.json`. Las claves se configuran con las variables `FX_SERVER_KEY` y `FX_PEPPER`, o con archivos en `secrets/`. En producción se recomienda un *proxy* inverso con HTTPS.

### Launcher
Requiere Visual Studio y el paquete NuGet `Microsoft.Web.WebView2` (carga estática). Las bibliotecas necesarias se indican en la cabecera de `LauncherAC.cpp`.

### Módulo de servidor
Requiere el SDK de módulos de AMX Mod X y, para el anti-ESP por sonido, los *headers* de ReHLDS.

| Cvar | Función |
|---|---|
| `forjarex_kick` | Expulsar a jugadores sin launcher |
| `forjarex_wh` / `forjarex_wh_mode` | Activar y configurar el anti-wallhack |
| `forjarex_wh_sound` | Anti-ESP por sonido |
| `forjarex_wh_team` | Aplicar el filtro también entre compañeros |
| `forjarex_debug` | Registro detallado |

---

## Alcance

FORJAREX opera en **modo usuario**; no instala un driver de kernel. Como cualquier anti-cheat, eleva el costo de hacer trampa, pero no garantiza una detección total. Por eso combina controles en el cliente, en el servidor de juego y en la API, además de la revisión humana.

---

## Autor

**[Tu nombre]** · [correo] · [LinkedIn] · [sitio o portfolio]
