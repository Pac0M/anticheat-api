import express from 'express';
import cors from 'cors';
import crypto from 'crypto';
import fs from 'fs';
import https from 'https';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ---- Carpetas separadas: lo publico NUNCA convive con datos ni claves ----
const PUBLIC_DIR    = path.join(__dirname, 'public');     // visitante: html, css, imagenes
const STAFF_DIR     = path.join(__dirname, 'staff');      // html de staff (se envia solo por rutas puntuales)
const DATA_DIR      = path.join(__dirname, 'data');       // bases .json, backups, capturas (PRIVADO)
const SECRETS_DIR   = path.join(__dirname, 'secrets');    // claves (PRIVADO)
const UPLOADS_DIR   = path.join(__dirname, 'uploads');    // subidas de usuarios
const DOWNLOADS_DIR = path.join(__dirname, 'descargas');  // zip/exe publicos
for (const d of [DATA_DIR, SECRETS_DIR, UPLOADS_DIR]) { try { fs.mkdirSync(d, { recursive: true }); } catch (e) {} }
// Carpetas/archivos privados: solo el usuario que corre Node puede leerlos (no afecta a Windows).
try { fs.chmodSync(SECRETS_DIR, 0o700); for (const f of fs.readdirSync(SECRETS_DIR)) fs.chmodSync(path.join(SECRETS_DIR, f), 0o600); fs.chmodSync(DATA_DIR, 0o700); } catch (e) {}

const app = express();
app.use(express.json({ limit: '10mb' }));
app.use(cors());
// Necesario para que req.ip sea la IP PUBLICA real del cliente cuando la API
// esta detras de nginx/haproxy. El binding por IP (anti "otra PC") depende de esto.
// 'loopback' = solo se confia en X-Forwarded-For si la peticion viene de nginx
// en esta misma maquina. Con 'true' cualquiera podia falsear su IP mandando el
// header y saltarse los rate limits. nginx debe tener:
//   proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
app.set('trust proxy', 'loopback');

// ============================================================
//  CABECERAS DE SEGURIDAD
//  HSTS: una vez que alguien entro por HTTPS, el navegador ya no vuelve a
//  usar HTTP con este dominio durante 1 año (evita que lo "bajen" a HTTP).
//  Solo se manda si el pedido llego por HTTPS (nginx tiene que mandar
//  proxy_set_header X-Forwarded-Proto $scheme;).
// ============================================================
app.use((req, res, next) => {
    if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
});

// ============================================================
//  ARCHIVOS ESTATICOS (ct.png, productos.html, /descargas, etc.)
//  Con un guardia que BLOQUEA archivos sensibles (database.json con los
//  hashes, server.js, backups...). Sin esto, servir la carpeta expondria
//  las contraseñas. NO quites el guardia.
// ============================================================
// Solo se sirven archivos con estas extensiones. Todo lo demas (backups .bak,
// temporales .tmp, codigo .js/.cpp, bases .json, etc.) devuelve 403, aunque
// alguien deje una copia suelta en la carpeta.
const STATIC_ALLOWED = new Set(['.html', '.css', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.woff', '.woff2', '.zip', '.exe']);
app.use((req, res, next) => {
    // IMPORTANTE: se revisa la ruta YA DECODIFICADA. express.static decodifica la
    // URL antes de buscar el archivo, asi que "/database%2ejson" llegaba aca sin
    // punto (parecia una ruta como /foro), pasaba el filtro y se servia el archivo.
    let p;
    try { p = decodeURIComponent(req.path).toLowerCase(); } catch (e) { return res.status(400).send('Bad request'); }
    if (p.includes('\0') || p.includes('\\') || p.split('/').includes('..')) return res.status(403).send('Forbidden');
    if (p.startsWith('/api/')) return next();
    if (p === '/fx-ui.js' || p === '/forjarex-chat.js') return next();   // scripts publicos de la web   // unico .js publico: script compartido de la web (buscador, menciones, graficos)
    const last = p.split('/').pop() || '';
    if (!last.includes('.')) return next(); // rutas como /foro o /desban las atienden los app.get de abajo
    const ext = path.extname(last);
    if (!STATIC_ALLOWED.has(ext) || p.includes('node_modules') || p.includes('/capturas') || p.includes('/subidas_validas') || p.includes('archivos_validos') || p.includes('.bak') || p.includes('.tmp') || p.includes('.corrupt')) {
        return res.status(403).send('Forbidden');
    }
    next();
});
app.use(express.static(PUBLIC_DIR, { index: false, dotfiles: 'deny' }));
app.use('/uploads',  express.static(UPLOADS_DIR,   { index: false, dotfiles: 'deny' }));
app.use('/descargas', express.static(DOWNLOADS_DIR, { index: false, dotfiles: 'deny' }));

// ============================================================
//  AVATARES POR DEFECTO: 10 operadores (SVG propios)
//  Si el jugador no subio foto, se le asigna uno fijo segun su nick
//  (o el que haya elegido en su panel). Se sirven en /avatars/op-N.svg
// ============================================================
const OPERATORS = (() => {
    const wrap = (bg1, bg2, inner, id) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="256" height="256"><defs><radialGradient id="b${id}" cx="0.5" cy="0.32" r="0.8"><stop offset="0" stop-color="${bg1}"/><stop offset="1" stop-color="${bg2}"/></radialGradient></defs><rect width="128" height="128" fill="url(#b${id})"/><circle cx="64" cy="54" r="46" fill="#fff" fill-opacity=".05"/>${inner}</svg>`;
    // torso: uniforme + chaleco + cuello
    const body = (uni, vest, skin, opt = {}) => `<path d="M10 128c2-24 20-36 54-36s52 12 54 36z" fill="${uni}"/>`
        + `<path d="M34 128l4-28c8-5 16-7 26-7s18 2 26 7l4 28z" fill="${vest}"/>`
        + `<path d="M46 106h12v8H46zM70 106h12v8H70z" fill="#000" fill-opacity=".22"/>`
        + (opt.patch ? `<rect x="72" y="98" width="12" height="7" rx="1.5" fill="${opt.patch}"/>` : '')
        + `<path d="M52 80h24v16c-4 4-8 5-12 5s-8-1-12-5z" fill="${skin}"/><path d="M52 88c4 3 8 4 12 4s8-1 12-4v8c-4 4-8 5-12 5s-8-1-12-5z" fill="#000" fill-opacity=".18"/>`;
    const head = skin => `<ellipse cx="42" cy="60" rx="5" ry="7" fill="${skin}"/><ellipse cx="86" cy="60" rx="5" ry="7" fill="${skin}"/><path d="M42 54c0-16 10-26 22-26s22 10 22 26v8c0 14-10 24-22 24S42 76 42 62z" fill="${skin}"/>`;
    const eyes = (c = '#1a1a1a', y = 60) => `<ellipse cx="55" cy="${y}" rx="2.6" ry="3" fill="${c}"/><ellipse cx="73" cy="${y}" rx="2.6" ry="3" fill="${c}"/>`;
    const brows = (c, y = 53) => `<path d="M49 ${y}l11 1M68 ${y + 1}l11-1" stroke="${c}" stroke-width="3" stroke-linecap="round"/>`;
    const mouth = `<path d="M58 75c4 2 8 2 12 0" stroke="#000" stroke-opacity=".45" stroke-width="2.2" fill="none" stroke-linecap="round"/>`;
    const S = ['#f1c7a0', '#d9a274', '#a8714a', '#7a4d30', '#e8b48c'];
    const list = [];
    // 1 · Casco táctico con antiparras (azul CT)
    list.push(wrap('#2d5fd1', '#0b1a3d', body('#1f3a6e', '#2b4c86', S[0], { patch: '#7fb2ff' }) + head(S[0]) + mouth
        + `<path d="M38 56c0-22 12-34 26-34s26 12 26 34l-4 2H42z" fill="#2c3e5c"/><path d="M38 56h52v5H38z" fill="#1d2a40"/><path d="M44 30c6-6 13-8 20-8" stroke="#fff" stroke-opacity=".18" stroke-width="3" fill="none" stroke-linecap="round"/>`
        + `<rect x="45" y="55" width="38" height="12" rx="6" fill="#0d1726"/><rect x="47" y="57" width="15" height="8" rx="4" fill="#5fd3ff"/><rect x="66" y="57" width="15" height="8" rx="4" fill="#5fd3ff"/><rect x="49" y="58" width="5" height="3" rx="1.5" fill="#fff" fill-opacity=".7"/><rect x="68" y="58" width="5" height="3" rx="1.5" fill="#fff" fill-opacity=".7"/>`, 1));
    // 2 · Pasamontañas negro (rojo TT)
    list.push(wrap('#d23a3a', '#3a0a0a', body('#2a2a2a', '#4a3a2a', S[1]) + `<ellipse cx="42" cy="60" rx="5" ry="7" fill="#1b1b1b"/><ellipse cx="86" cy="60" rx="5" ry="7" fill="#1b1b1b"/><path d="M40 56c0-18 10-30 24-30s24 12 24 30v8c0 15-10 26-24 26S40 79 40 64z" fill="#1b1b1b"/><path d="M52 80h24v16c-4 4-8 5-12 5s-8-1-12-5z" fill="#1b1b1b"/>`
        + `<rect x="46" y="53" width="36" height="13" rx="6.5" fill="${S[1]}"/>` + eyes('#111', 59.5) + `<path d="M48 53h32" stroke="#000" stroke-opacity=".25" stroke-width="2"/><path d="M50 36c6-5 12-6 18-5" stroke="#fff" stroke-opacity=".08" stroke-width="3" fill="none"/>`, 2));
    // 3 · Máscara de gas (verde)
    list.push(wrap('#3fae5a', '#0b2a14', body('#3b4a2c', '#556b3a', S[2]) + head(S[2])
        + `<path d="M40 50c0-16 10-24 24-24s24 8 24 24v6H40z" fill="#2f3a24"/>`
        + `<path d="M44 52c0-6 8-8 20-8s20 2 20 8v14c0 14-9 22-20 22s-20-8-20-22z" fill="#2a2f27"/>`
        + `<circle cx="54" cy="60" r="7" fill="#9fe0b0" stroke="#151915" stroke-width="3"/><circle cx="74" cy="60" r="7" fill="#9fe0b0" stroke="#151915" stroke-width="3"/><circle cx="52" cy="58" r="2" fill="#fff" fill-opacity=".7"/><circle cx="72" cy="58" r="2" fill="#fff" fill-opacity=".7"/>`
        + `<circle cx="64" cy="80" r="9" fill="#4a5244" stroke="#151915" stroke-width="2.5"/><circle cx="64" cy="80" r="4" fill="#222"/><path d="M60 77h8M60 83h8" stroke="#6c7566" stroke-width="1.5"/>`, 3));
    // 4 · Boina y barba (naranja)
    list.push(wrap('#e07b2a', '#3a1a05', body('#5a4632', '#7a5f40', S[1], { patch: '#ffd34d' }) + head(S[1]) + eyes() + brows('#3a2414')
        + `<path d="M44 66c2 14 10 22 20 22s18-8 20-22c-4 6-10 8-20 8s-16-2-20-8z" fill="#3a2414"/><path d="M57 74c4 2 10 2 14 0" stroke="#000" stroke-opacity=".5" stroke-width="2" fill="none"/>`
        + `<path d="M38 46c2-14 16-22 30-20 14 2 24 8 24 16-8 4-30 6-54 4z" fill="#8a1d1d"/><path d="M38 46c18 3 36 2 54-4" stroke="#5a1010" stroke-width="3" fill="none"/><circle cx="50" cy="40" r="3.5" fill="#ffd34d"/>`, 4));
    // 5 · Gorra hacia atrás + headset (cian)
    list.push(wrap('#18b8c9', '#062a33', body('#26323f', '#33465a', S[4]) + head(S[4]) + eyes() + brows('#5a3a20') + mouth
        + `<path d="M42 50c0-14 10-22 22-22s22 8 22 22c-10-3-34-3-44 0z" fill="#e8eef6"/><path d="M42 50c-4 0-8 2-10 5 6 1 10 0 12-2z" fill="#c8d2de"/><circle cx="64" cy="31" r="2.5" fill="#18b8c9"/>`
        + `<path d="M38 60c0-20 12-32 26-32s26 12 26 32" stroke="#111" stroke-width="4" fill="none"/><rect x="33" y="54" width="10" height="16" rx="4" fill="#18b8c9"/><rect x="85" y="54" width="10" height="16" rx="4" fill="#18b8c9"/><path d="M38 68c0 8 6 12 16 12" stroke="#111" stroke-width="3" fill="none"/><circle cx="55" cy="80" r="3" fill="#18b8c9"/>`, 5));
    // 6 · Capucha con ojos que brillan (violeta)
    list.push(wrap('#8b4dff', '#1b0a3d', body('#2a2140', '#3a2d58', S[3]) + `<path d="M30 92c0-40 14-66 34-66s34 26 34 66c-8 6-20 8-34 8s-26-2-34-8z" fill="#2a2140"/>`
        + `<path d="M44 58c0-14 9-22 20-22s20 8 20 22v8c0 12-9 20-20 20s-20-8-20-20z" fill="#0d0a18"/>`
        + `<ellipse cx="56" cy="62" rx="4.5" ry="2.6" fill="#c9a6ff"/><ellipse cx="72" cy="62" rx="4.5" ry="2.6" fill="#c9a6ff"/><ellipse cx="56" cy="62" rx="9" ry="6" fill="#8b4dff" fill-opacity=".25"/><ellipse cx="72" cy="62" rx="9" ry="6" fill="#8b4dff" fill-opacity=".25"/>`
        + `<path d="M64 26c-10 10-14 24-14 34" stroke="#fff" stroke-opacity=".07" stroke-width="3" fill="none"/>`, 6));
    // 7 · Gorro de lana + bandana (amarillo)
    list.push(wrap('#e6b422', '#3a2a02', body('#3a3a2a', '#5a5636', S[0]) + head(S[0]) + eyes() + brows('#6a4a2a', 52)
        + `<path d="M44 66h40v6c0 10-9 16-20 16s-20-6-20-16z" fill="#b8262b"/><path d="M46 72l4-2 4 2 4-2 4 2 4-2 4 2 4-2 4 2 4-2" stroke="#fff" stroke-opacity=".5" stroke-width="1.5" fill="none"/><path d="M80 74l8 6-6 2z" fill="#b8262b"/>`
        + `<path d="M40 50c0-16 10-26 24-26s24 10 24 26z" fill="#3d5266"/><rect x="39" y="46" width="50" height="9" rx="4.5" fill="#2c3d4e"/><circle cx="64" cy="22" r="5" fill="#3d5266"/>`, 7));
    // 8 · Casco con visión nocturna (teal)
    list.push(wrap('#14a38b', '#03231e', body('#253330', '#34463f', S[2], { patch: '#5dffcf' }) + head(S[2]) + mouth
        + `<path d="M58 66c2 1 4 1 6 1s4 0 6-1" stroke="#000" stroke-opacity=".2" stroke-width="1.5" fill="none"/>` + eyes('#111', 61)
        + `<path d="M38 54c0-20 12-32 26-32s26 12 26 32l-4 2H42z" fill="#3a4a40"/><path d="M38 54h52v4H38z" fill="#26322b"/>`
        + `<rect x="58" y="26" width="12" height="10" rx="2" fill="#1a221e"/><rect x="50" y="34" width="28" height="9" rx="4" fill="#1a221e"/><circle cx="56" cy="38.5" r="4.5" fill="#5dffcf"/><circle cx="72" cy="38.5" r="4.5" fill="#5dffcf"/><circle cx="55" cy="37.5" r="1.5" fill="#fff"/><circle cx="71" cy="37.5" r="1.5" fill="#fff"/>`, 8));
    // 9 · Pasamontañas calavera (gris)
    list.push(wrap('#7d8696', '#161a22', body('#1e2228', '#33383f', S[1]) + `<ellipse cx="42" cy="60" rx="5" ry="7" fill="#20242a"/><ellipse cx="86" cy="60" rx="5" ry="7" fill="#20242a"/><path d="M40 56c0-18 10-30 24-30s24 12 24 30v8c0 15-10 26-24 26S40 79 40 64z" fill="#20242a"/><path d="M52 80h24v16c-4 4-8 5-12 5s-8-1-12-5z" fill="#20242a"/>`
        + `<path d="M46 58c0-12 8-18 18-18s18 6 18 18c0 6-3 9-6 11v6H52v-6c-3-2-6-5-6-11z" fill="#e9ecef"/><ellipse cx="56" cy="59" rx="5" ry="5.5" fill="#20242a"/><ellipse cx="72" cy="59" rx="5" ry="5.5" fill="#20242a"/><path d="M64 63l-3 6h6z" fill="#20242a"/>`
        + `<path d="M55 75v6M59 75v6M64 75v6M69 75v6M73 75v6" stroke="#20242a" stroke-width="1.8"/><path d="M52 81h24" stroke="#e9ecef" stroke-width="2"/>`, 9));
    // 10 · Anteojos de sol + auricular y micro (rosa)
    list.push(wrap('#e0458f', '#3a0a22', body('#30263a', '#4a3a58', S[3], { patch: '#ff9cc9' }) + head(S[3]) + mouth
        + `<path d="M42 50c0-16 10-24 22-24s22 8 22 24c-6-6-12-10-22-10s-16 4-22 10z" fill="#141014"/><path d="M44 44c4-10 12-14 20-14" stroke="#fff" stroke-opacity=".12" stroke-width="2.5" fill="none"/>`
        + `<path d="M45 57h38v3c0 5-3 8-8 8h-5c-3 0-5-3-6-5-1 2-3 5-6 5h-5c-5 0-8-3-8-8z" fill="#111"/><path d="M48 59l6 0M70 59l6 0" stroke="#ff9cc9" stroke-width="2" stroke-linecap="round"/>`
        + `<rect x="83" y="54" width="8" height="14" rx="3" fill="#ff9cc9"/><path d="M87 68c0 8-6 12-14 12" stroke="#ff9cc9" stroke-width="2.5" fill="none"/><circle cx="72" cy="80" r="2.6" fill="#ff9cc9"/>`, 10));
    return list;
})();

const OPERATOR_COUNT = OPERATORS.length;
function defaultAvatarIndex(user) {
    if (!user) return 1;
    const n = Number(user.defaultAvatar);
    if (Number.isInteger(n) && n >= 1 && n <= OPERATOR_COUNT) return n;
    const h = crypto.createHash('md5').update(String(user.nickname || '').toLowerCase()).digest();
    return (h.readUInt32BE(0) % OPERATOR_COUNT) + 1;
}
function avatarOf(user) {
    if (!user) return null;
    return user.avatar || `/avatars/op-${defaultAvatarIndex(user)}.svg`;
}
app.get('/avatars/:file', (req, res) => {
    const m = /^op-(\d{1,2})\.svg$/.exec(req.params.file || '');
    const n = m ? Number(m[1]) : 0;
    if (!n || n > OPERATOR_COUNT) return res.status(404).send('No encontrado');
    res.set({ 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=604800' }).send(OPERATORS[n - 1]);
});

const PORT = 3000;
// ============================================================
//  SEGURIDAD
//  - SECRET_KEY ELIMINADA: ya no se comparte una clave global con el
//    cliente. La autenticacion launcher<->servidor (heartbeat e
//    integridad) se firma con el sessionToken aleatorio que el servidor
//    emite en cada login. Desensamblar el launcher no revela nada util.
//  - PASSWORD_PEPPER permanece SOLO en el servidor (nunca viaja al
//    cliente) y es correcto mantenerlo para el hashing de contraseñas.
//  NOTA: si la API corre en HTTP plano, el sessionToken viaja en claro.
//  Para proteccion real pon la API detras de HTTPS (y USE_HTTPS=true en
//  el launcher).
// ============================================================
// IMPORTANTE: el pepper forma parte de TODOS los hashes de contraseña. Si lo cambias,
// nadie vuelve a poder entrar. Por eso el valor de respaldo es el actual; si queres
// sacarlo del codigo, define FX_PEPPER (o secrets/pepper.txt) con EXACTAMENTE el mismo valor.
function leerSecreto(envName, fileName, respaldo) {
    if (process.env[envName]) return String(process.env[envName]).trim();
    try { const v = fs.readFileSync(path.join(SECRETS_DIR, fileName), 'utf8').trim(); if (v) return v; } catch (e) {}
    return respaldo;
}
const PASSWORD_PEPPER = leerSecreto('FX_PEPPER', 'pepper.txt', "FORJAREX_PWD_PEPPER_2026");
// Clave de enlace SERVIDOR DE JUEGO (plugin AMXX) <-> API. Vive SOLO en el
// servidor Linux y en la API: NUNCA se envia al launcher ni al cliente. Sirve
// para que nadie pueda simular al plugin ni llamar a los endpoints de integridad.
// CAMBIALA por una cadena larga y aleatoria propia.
// Se lee de FX_SERVER_KEY o de secrets/server_key.txt. Si no existe ninguno se usa el
// valor viejo (para no cortar el plugin AMXX) y se avisa fuerte en la consola.
const SERVER_KEY = leerSecreto('FX_SERVER_KEY', 'server_key.txt', "FORJAREX_SERVER_LINK_2026_CAMBIA_ESTO");
if (SERVER_KEY === "FORJAREX_SERVER_LINK_2026_CAMBIA_ESTO") {
    console.warn('⚠️  SERVER_KEY sigue siendo la de ejemplo (esta en el codigo). Crea secrets/server_key.txt con una clave larga y ponla tambien en el plugin AMXX.');
}
// true = el forj_check solo vale si el launcher confirma que su juego esta
// conectado al MISMO servidor que pidio el desafio (campo 'server' en
// /api/integrity/report-math, launcher v9.0+). Con true tambien se rechaza el
// desafio de servidores que no mandan su IP (sin forjarex_public_ip).
// PROBAR con false primero: cada diferencia sale en la consola como
// "[forj_check] ... (solo aviso)". Cuando no aparezcan con jugadores
// honestos, pasar a true.
const REQUIRE_GAME_SERVER_MATCH = false;

// ============================================================
//  DATOS DE PAGO (donaciones y desbaneo)
//  Valores INICIALES: desde el panel (owner -> "Datos de pago") se pueden
//  editar sin tocar el codigo; lo del panel tiene prioridad sobre esto.
//  Se muestran en /productos (Donar), /apoyar, /desban y en los tickets.
//  Es informacion publica: no pongas nada que no quieras que vea cualquiera.
// ============================================================
const PAYMENT_INFO = {
    titular: "Eloy Alejandro Llado",
    cvu: "0000003100028655590769",
    alias: "eloy.344.gaje.mp",
    banco: "Mercado Pago",
    cuit: "",                        // opcional, dejalo vacio para no mostrarlo
    desbanPrecio: "$50.000 ARS",     // precio del desbaneo que se muestra en /desban
    // Email alternativo: si el staff no responde el ticket, el jugador manda lo mismo aca.
    contactEmail: "forjarex@gmail.com"
};

// ============================================================
//  REDES SOCIALES (apartado "Comunidad" del index)
//  COMPLETÁ los links. Si dejás uno vacio, esa tarjeta no se muestra.
// ============================================================
const SOCIAL_LINKS = {
    whatsapp: "https://chat.whatsapp.com/E0wwewr1hwV7MmIIDnHjVi", // link de invitacion al grupo de WhatsApp
    discord: "https://discord.gg/bmxHeM7gtw",
    instagram: "https://www.instagram.com/forjarex"
};

// ============================================================
//  CS 1.6 DE FORJAREX (para jugadores No-Steam) — pagina /cs16
//  url: link de descarga. Puede ser externo (Google Drive, Mega, MediaFire)
//       o un archivo subido a la carpeta de la web, ej: "/descargas/CS16-FORJAREX.zip"
//  Si url queda vacia, la pagina muestra "Disponible muy pronto".
// ============================================================
// ============================================================
//  DESCARGA DEL LAUNCHER (boton "Descargar launcher" de /productos)
//  url: link del .exe/.zip (externo o subido a la web, ej "/descargas/LauncherAC.zip").
//  Vacia = el boton muestra "disponible proximamente" (igual cuenta el click).
// ============================================================
const LAUNCHER_DOWNLOAD = { url: "" };
// Lo mismo para el boton "Descargar plugin" (modulo para servidores), ej "/descargas/FORJAREX-Modulo.zip"
const MODULE_DOWNLOAD = { url: "" };

const CS16_DOWNLOAD = {
    url: "https://www.mediafire.com/file/53f2x6h8jo1zyd1/COUNTER_STRIKE_1.6.rar/file",
    version: "1.0",
    size: "",          // ej: "380 MB"
    sha256: ""         // opcional: huella del .zip para que el jugador verifique
};

// ============================================================
//  URL PUBLICA DE LA WEB (para vincular Steam)
//  Poné la direccion con la que entran los usuarios, SIN barra final.
//  Ej: "https://forjarex.com". Si queda vacia se arma con el host del pedido.
// ============================================================
const PUBLIC_URL = "";

// ============================================================
//  FORJCOINS — moneda virtual de la comunidad
//  No se compra con dinero real ni se puede cambiar por dinero:
//  solo se gana participando y se gasta en apuestas y cosmeticos.
//  Ajustá los numeros a gusto.
// ============================================================
const ECONOMY = {
    welcome: 100,              // regalo al crear la cuenta (y a las cuentas que ya existian)
    like: 2,                   // por dar like a un hilo (una vez por hilo)
    likeDailyMax: 15,          // likes premiados por dia
    likeReceived: 1,           // al autor del hilo que recibe el like
    likeReceivedDailyMax: 40,
    reply: 3,                  // por responder en el foro
    replyMinChars: 20,         // respuestas mas cortas no suman (anti spam)
    replyDailyMax: 10,
    thread: 10,                // por crear un hilo
    threadMinChars: 40,
    threadDailyMax: 3,
    usefulThread: 50,          // cuando el staff marca un hilo como "util"
    tournamentWin: 500,        // a cada miembro del equipo campeon
    tournamentRunnerUp: 150,   // a cada miembro del subcampeon
    staffGrantMax: 1000,       // maximo que un admin puede dar por vez (el Desarrollador no tiene tope)
    betMin: 10,
    betMax: 2000,              // por usuario y por combate
    houseCut: 0.05,            // 5% del pozo perdedor se lo queda el sistema
    betCloseMinutes: 5         // las apuestas cierran 5 min antes del horario del combate
};
// Catalogo de la tienda. El "id" es tambien la clase CSS (cx-<id>) en forjarex.css.
const SHOP_ITEMS = [
    { id: 'frame-neon-blue', type: 'frame', name: 'Neón Azul', price: 600, desc: 'Borde de neón azul' },
    { id: 'frame-neon-pink', type: 'frame', name: 'Neón Rosa', price: 600, desc: 'Borde de neón rosa' },
    { id: 'frame-ice', type: 'frame', name: 'Hielo', price: 1000, desc: 'Marco helado con brillo' },
    { id: 'frame-gold', type: 'frame', name: 'Oro', price: 1200, desc: 'Marco dorado con destello' },
    { id: 'frame-fire', type: 'frame', name: 'Fuego', price: 1500, desc: 'Llamas animadas alrededor del avatar' },
    { id: 'frame-aura', type: 'frame', name: 'Aura', price: 2500, desc: 'Aura giratoria multicolor' },
    { id: 'frame-toxic', type: 'frame', name: 'Radiactivo', price: 900, desc: 'Borde verde que palpita' },
    { id: 'frame-electric', type: 'frame', name: 'Eléctrico', price: 2000, desc: 'Descargas eléctricas alrededor del avatar' },
    { id: 'grad-sunset', type: 'grad', name: 'Atardecer', price: 800, desc: 'Degradado naranja a rosa' },
    { id: 'grad-ocean', type: 'grad', name: 'Océano', price: 800, desc: 'Degradado celeste a azul' },
    { id: 'grad-toxic', type: 'grad', name: 'Tóxico', price: 800, desc: 'Degradado verde ácido' },
    { id: 'grad-royal', type: 'grad', name: 'Realeza', price: 1200, desc: 'Violeta a dorado' },
    { id: 'grad-rainbow', type: 'grad', name: 'Arcoíris', price: 3000, desc: 'Degradado animado de todos los colores' },
    { id: 'fx-glow', type: 'fx', name: 'Brillo', price: 700, desc: 'El nombre emite luz' },
    { id: 'fx-pulse', type: 'fx', name: 'Latido', price: 900, desc: 'El nombre late suavemente' },
    { id: 'fx-shine', type: 'fx', name: 'Destello', price: 1400, desc: 'Un reflejo recorre el nombre' },
    { id: 'fx-glitch', type: 'fx', name: 'Glitch', price: 1800, desc: 'Interferencia digital' },
    { id: 'fx-neon', type: 'fx', name: 'Cartel de neón', price: 1100, desc: 'Brilla y parpadea como un cartel' },
    { id: 'fx-fuego', type: 'fx', name: 'En llamas', price: 1600, desc: 'El nombre arde' },
    { id: 'banner-ct', type: 'banner', name: 'Táctico CT', price: 1500, desc: 'Fondo de perfil azul con radar' },
    { id: 'banner-tt', type: 'banner', name: 'Táctico TT', price: 1500, desc: 'Fondo de perfil rojo con radar' },
    { id: 'banner-hielo', type: 'banner', name: 'Ártico', price: 1600, desc: 'Fondo helado con brillo' },
    { id: 'banner-fuego', type: 'banner', name: 'Infierno', price: 1800, desc: 'Llamas animadas en tu perfil' },
    { id: 'banner-matrix', type: 'banner', name: 'Código', price: 2000, desc: 'Lluvia de código verde' },
    { id: 'banner-galaxia', type: 'banner', name: 'Galaxia', price: 2200, desc: 'Nebulosa con estrellas que titilan' },
    { id: 'banner-oro', type: 'banner', name: 'Leyenda dorada', price: 3000, desc: 'Fondo dorado con destello' },
    { id: 'title-rushb', type: 'title', name: 'Rush B', price: 300, desc: 'Título bajo tu nombre' },
    { id: 'title-cazador', type: 'title', name: 'El Cazador', price: 400, desc: 'Título bajo tu nombre' },
    { id: 'title-entry', type: 'title', name: 'Entry Fragger', price: 500, desc: 'Título bajo tu nombre' },
    { id: 'title-clutch', type: 'title', name: 'Clutch King', price: 700, desc: 'Título bajo tu nombre' },
    { id: 'title-awp', type: 'title', name: 'AWP God', price: 900, desc: 'Título bajo tu nombre' },
    { id: 'title-hs', type: 'title', name: 'Headshot Machine', price: 900, desc: 'Título bajo tu nombre' },
    { id: 'title-leyenda', type: 'title', name: 'Leyenda de CS', price: 1500, desc: 'Título bajo tu nombre' },
    // ---- NUEVOS (más caros) ----
    { id: 'frame-plasma', type: 'frame', name: 'Plasma', price: 3500, desc: 'Anillo de plasma naranja y violeta que gira' },
    { id: 'frame-sangre', type: 'frame', name: 'Sangre', price: 3800, desc: 'Borde rojo que late' },
    { id: 'frame-radar', type: 'frame', name: 'Radar', price: 4000, desc: 'Barrido de radar alrededor del avatar' },
    { id: 'frame-holo', type: 'frame', name: 'Holograma', price: 4500, desc: 'Holograma que cambia de color' },
    { id: 'frame-lava', type: 'frame', name: 'Lava', price: 5000, desc: 'Roca fundida que hierve' },
    { id: 'frame-eclipse', type: 'frame', name: 'Eclipse', price: 5500, desc: 'Corona de luz sobre un anillo negro' },
    { id: 'frame-prisma', type: 'frame', name: 'Prisma', price: 6000, desc: 'Arcoíris que da vueltas' },
    { id: 'frame-tormenta', type: 'frame', name: 'Tormenta', price: 7000, desc: 'Rayos blancos y azules' },
    { id: 'frame-dragon', type: 'frame', name: 'Dragón', price: 8500, desc: 'Fuego y oro alrededor del avatar' },
    { id: 'frame-divino', type: 'frame', name: 'Divino', price: 10000, desc: 'Halo dorado con destellos' },
    { id: 'grad-lava', type: 'grad', name: 'Lava', price: 2500, desc: 'Rojo a naranja fundido' },
    { id: 'grad-hielo', type: 'grad', name: 'Glaciar', price: 2500, desc: 'Blanco a celeste helado' },
    { id: 'grad-neon', type: 'grad', name: 'Neón', price: 3000, desc: 'Rosa a celeste eléctrico' },
    { id: 'grad-sangre', type: 'grad', name: 'Sangre', price: 3200, desc: 'Rojo oscuro a carmesí' },
    { id: 'grad-veneno', type: 'grad', name: 'Veneno', price: 3500, desc: 'Verde ácido a violeta' },
    { id: 'grad-oro', type: 'grad', name: 'Oro puro', price: 4500, desc: 'Dorado con brillo que se mueve' },
    { id: 'grad-cromo', type: 'grad', name: 'Cromo', price: 5000, desc: 'Metal plateado con reflejo' },
    { id: 'grad-galaxia', type: 'grad', name: 'Galaxia', price: 6000, desc: 'Violeta, azul y rosa animado' },
    { id: 'grad-aurora', type: 'grad', name: 'Aurora', price: 7500, desc: 'Luces del norte en movimiento' },
    { id: 'grad-infierno', type: 'grad', name: 'Infierno', price: 9000, desc: 'Fuego vivo que sube por las letras' },
    { id: 'fx-sombra', type: 'fx', name: 'Sombra táctica', price: 2000, desc: 'Sombra marcada detrás del nombre' },
    { id: 'fx-hielo', type: 'fx', name: 'Escarcha', price: 2500, desc: 'Brillo helado que titila' },
    { id: 'fx-flotar', type: 'fx', name: 'Flotante', price: 3000, desc: 'El nombre flota en el aire' },
    { id: 'fx-temblor', type: 'fx', name: 'Temblor', price: 3500, desc: 'Sacudidas como una explosión' },
    { id: 'fx-eco', type: 'fx', name: 'Eco', price: 4000, desc: 'Copias del nombre que se desvanecen' },
    { id: 'fx-holo', type: 'fx', name: 'Holograma', price: 4500, desc: 'Cambia de color sin parar' },
    { id: 'fx-sangre', type: 'fx', name: 'Sangriento', price: 5000, desc: 'Aura roja que late' },
    { id: 'fx-onda', type: 'fx', name: 'Onda', price: 6000, desc: 'Las letras se ondulan' },
    { id: 'fx-tormenta', type: 'fx', name: 'Tormenta', price: 7000, desc: 'Destellos de rayo' },
    { id: 'fx-supernova', type: 'fx', name: 'Supernova', price: 9000, desc: 'Explosión de luz de todos los colores' },
    { id: 'banner-lava', type: 'banner', name: 'Volcán', price: 3500, desc: 'Lava que fluye por tu perfil' },
    { id: 'banner-tormenta', type: 'banner', name: 'Tormenta', price: 4000, desc: 'Cielo oscuro con rayos' },
    { id: 'banner-sangre', type: 'banner', name: 'Zona roja', price: 4500, desc: 'Alerta roja con barrido' },
    { id: 'banner-neon', type: 'banner', name: 'Synthwave', price: 5000, desc: 'Grilla de neón retro' },
    { id: 'banner-dust', type: 'banner', name: 'Desierto', price: 5500, desc: 'Arena de Dust2 que vuela' },
    { id: 'banner-nieve', type: 'banner', name: 'Nevada', price: 6000, desc: 'Copos de nieve que caen' },
    { id: 'banner-circuito', type: 'banner', name: 'Circuito', price: 7000, desc: 'Pistas de circuito con energía' },
    { id: 'banner-aurora', type: 'banner', name: 'Aurora boreal', price: 8000, desc: 'Luces del norte' },
    { id: 'banner-radar', type: 'banner', name: 'Centro de mando', price: 9500, desc: 'Radar naranja de FORJAREX' },
    { id: 'banner-dragon', type: 'banner', name: 'Dragón', price: 12000, desc: 'Fuego, oro y brasas' },
    { id: 'title-mvp', type: 'title', name: 'MVP', price: 1800, desc: 'Título bajo tu nombre' },
    { id: 'title-ace', type: 'title', name: 'Ace Machine', price: 2200, desc: 'Título bajo tu nombre' },
    { id: 'title-ninja', type: 'title', name: 'Ninja Defuse', price: 2500, desc: 'Título bajo tu nombre' },
    { id: 'title-onetap', type: 'title', name: 'One Tap', price: 3000, desc: 'Título bajo tu nombre' },
    { id: 'title-wallbang', type: 'title', name: 'Rey del Wallbang', price: 3500, desc: 'Título bajo tu nombre' },
    { id: 'title-spray', type: 'title', name: 'Control de Spray', price: 4000, desc: 'Título bajo tu nombre' },
    { id: 'title-sinpiedad', type: 'title', name: 'Sin Piedad', price: 5000, desc: 'Título bajo tu nombre' },
    { id: 'title-nuke', type: 'title', name: 'Terror de Nuke', price: 6000, desc: 'Título bajo tu nombre' },
    { id: 'title-inmortal', type: 'title', name: 'Inmortal', price: 8000, desc: 'Título bajo tu nombre' },
    { id: 'title-viviente', type: 'title', name: 'Leyenda Viviente', price: 12000, desc: 'Título bajo tu nombre' },
    // ---- TÍTULOS CON EFECTO (rarity = efecto visual del título) ----
    { id: 'title-fx-sangre', type: 'title', rarity: 'tf-sangre', name: 'Sangre Fría', price: 6000, desc: 'Título con aura roja que late' },
    { id: 'title-fx-hielo', type: 'title', rarity: 'tf-hielo', name: 'Rey del Hielo', price: 7000, desc: 'Título helado con brillo' },
    { id: 'title-fx-neon', type: 'title', rarity: 'tf-neon', name: 'Neón Nocturno', price: 8000, desc: 'Título de neón que parpadea' },
    { id: 'title-fx-glitch', type: 'title', rarity: 'tf-glitch', name: 'Señal Perdida', price: 9000, desc: 'Título con interferencia digital' },
    { id: 'title-fx-rayo', type: 'title', rarity: 'tf-rayo', name: 'Tormenta Eléctrica', price: 10000, desc: 'Título que relampaguea' },
    { id: 'title-fx-fuego', type: 'title', rarity: 'tf-fuego', name: 'Fuego Eterno', price: 12000, desc: 'Título en llamas' },
    { id: 'title-fx-galaxia', type: 'title', rarity: 'tf-galaxia', name: 'Viajero Galáctico', price: 14000, desc: 'Título con estrellas que titilan' },
    { id: 'title-fx-oro', type: 'title', rarity: 'tf-oro', name: 'Oro Macizo', price: 16000, desc: 'Título de oro con destello' },
    { id: 'title-fx-arcoiris', type: 'title', rarity: 'tf-arcoiris', name: 'Arcoíris Infinito', price: 20000, desc: 'Título de todos los colores' },
    { id: 'title-fx-emperador', type: 'title', rarity: 'tf-emperador', name: 'Emperador FORJAREX', price: 25000, desc: 'El título más exclusivo, con corona' },
    // ---- EFECTOS DE NOMBRE "LEYENDA" (los mismos de los títulos con efecto) ----
    { id: 'fx-leg-sangre', type: 'fx', name: 'Sangre Fría', price: 6000, desc: 'Nombre rojo con aura que late' },
    { id: 'fx-leg-hielo', type: 'fx', name: 'Rey del Hielo', price: 7000, desc: 'Nombre de hielo con reflejo' },
    { id: 'fx-leg-neon', type: 'fx', name: 'Neón Nocturno', price: 8000, desc: 'Nombre de neón rosa que parpadea' },
    { id: 'fx-leg-glitch', type: 'fx', name: 'Señal Perdida', price: 9000, desc: 'Interferencia digital fuerte' },
    { id: 'fx-leg-rayo', type: 'fx', name: 'Tormenta Eléctrica', price: 10000, desc: 'El nombre relampaguea' },
    { id: 'fx-leg-fuego', type: 'fx', name: 'Fuego Eterno', price: 12000, desc: 'Nombre en llamas con resplandor' },
    { id: 'fx-leg-galaxia', type: 'fx', name: 'Viajero Galáctico', price: 14000, desc: 'Nombre de nebulosa con estrellas' },
    { id: 'fx-leg-oro', type: 'fx', name: 'Oro Macizo', price: 16000, desc: 'Nombre de oro con destello' },
    { id: 'fx-leg-arcoiris', type: 'fx', name: 'Arcoíris Infinito', price: 20000, desc: 'Nombre de todos los colores' },
    { id: 'fx-leg-emperador', type: 'fx', name: 'Emperador FORJAREX', price: 25000, desc: 'Nombre con corona y brillo naranja' },
    // ---- MARCOS DE PERFIL (rodean la cabecera del perfil) ----
    { id: 'pframe-naranja', type: 'pframe', name: 'Línea naranja', price: 2000, desc: 'Borde naranja alrededor de tu perfil' },
    { id: 'pframe-doble', type: 'pframe', name: 'Doble trazo', price: 2500, desc: 'Doble borde blanco y naranja' },
    { id: 'pframe-tactico', type: 'pframe', name: 'Esquinas tácticas', price: 3000, desc: 'Esquinas de mira en las 4 puntas' },
    { id: 'pframe-neon', type: 'pframe', name: 'Neón', price: 3500, desc: 'Borde de neón que parpadea' },
    { id: 'pframe-hielo', type: 'pframe', name: 'Hielo', price: 4000, desc: 'Borde helado con brillo' },
    { id: 'pframe-oro', type: 'pframe', name: 'Oro', price: 5000, desc: 'Borde dorado que gira' },
    { id: 'pframe-fuego', type: 'pframe', name: 'Fuego', price: 6000, desc: 'Llamas alrededor de tu perfil' },
    { id: 'pframe-tormenta', type: 'pframe', name: 'Tormenta', price: 7000, desc: 'Rayos alrededor de tu perfil' },
    { id: 'pframe-arcoiris', type: 'pframe', name: 'Arcoíris', price: 8500, desc: 'Borde de todos los colores que gira' },
    { id: 'pframe-elite', type: 'pframe', name: 'Élite FORJAREX', price: 10000, desc: 'El marco más exclusivo de la plataforma' },
    // ---- TITULOS EXCLUSIVOS DE CAJAS (crate: true = no se venden sueltos, solo salen de las cajas) ----
    { id: 'ct-veterano', type: 'title', crate: true, rarity: 'comun', name: 'Veterano de la 1.6', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-rusher', type: 'title', crate: true, rarity: 'comun', name: 'Rusher Nato', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-pistolero', type: 'title', crate: true, rarity: 'comun', name: 'Rey del Pistol Round', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-fantasma', type: 'title', crate: true, rarity: 'raro', name: 'Fantasma de Inferno', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-cuchillo', type: 'title', crate: true, rarity: 'raro', name: 'Señor del Cuchillo', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-ultimo', type: 'title', crate: true, rarity: 'raro', name: 'El Último en Pie', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-sniper', type: 'title', crate: true, rarity: 'epico', name: 'Francotirador Silencioso', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-dust2', type: 'title', crate: true, rarity: 'epico', name: 'Dueño de Dust2', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-eterna', type: 'title', crate: true, rarity: 'legendario', name: 'Leyenda Eterna', price: 0, desc: 'Título exclusivo de cajas' },
    { id: 'ct-mito', type: 'title', crate: true, rarity: 'legendario', name: 'Mito de Counter-Strike', price: 0, desc: 'Título exclusivo de cajas' }
];
// ---- CAJAS FORJAREX ----
// odds = probabilidad (%) de cada rareza; dentro de la rareza, todos los títulos
// tienen la misma chance. Si te sale uno que ya tenés, se devuelve parte del precio.
const CRATE_RARITIES = ['comun', 'raro', 'epico', 'legendario'];
const CRATE_RARITY_NAME = { comun: 'Común', raro: 'Raro', epico: 'Épico', legendario: 'Legendario' };
const CRATES = [
    { id: 'bronce', name: 'Caja Bronce', price: 250, color: '#cd7f32', refund: 0.4, odds: { comun: 70, raro: 25, epico: 4.5, legendario: 0.5 } },
    { id: 'plata', name: 'Caja Plata', price: 600, color: '#c0c8d4', refund: 0.4, odds: { comun: 45, raro: 38, epico: 14, legendario: 3 } },
    { id: 'oro', name: 'Caja Oro', price: 1500, color: '#f5c542', refund: 0.4, odds: { comun: 15, raro: 40, epico: 33, legendario: 12 } }
];
const SHOP_SLOTS = ['frame', 'grad', 'fx', 'title', 'banner', 'pframe'];
// ---- TIENDA DE EQUIPOS ----
// Los miembros compran con SUS ForjCoins; el objeto queda en el inventario del
// equipo y solo el dueño lo equipa. Cada compra queda en el historial del equipo.
// Usan los mismos efectos visuales que los de jugador (css = id del objeto base).
const TEAM_SLOTS = ['banner', 'frame', 'grad', 'fx', 'pframe'];
const TEAM_SLOT_DESC = { banner: 'Fondo de la cabecera', frame: 'Marco del logo', grad: 'Color del nombre', fx: 'Efecto del nombre', pframe: 'Marco de la cabecera' };
const TEAM_SHOP_ITEMS = SHOP_ITEMS.filter(i => !i.crate && TEAM_SLOTS.includes(i.type))
    .map(i => ({ id: 'team-' + i.id, css: i.id, type: i.type, name: i.name, desc: TEAM_SLOT_DESC[i.type] + ' · ' + i.desc, price: Math.round(i.price * 1.5 / 50) * 50 }));
function teamCx(t) {
    const eq = (t && t.equipped) || {}, inv = (t && t.inventory) || [];
    const pick = slot => { const it = TEAM_SHOP_ITEMS.find(i => i.id === eq[slot] && i.type === slot); return it && inv.includes(it.id) ? it.css : null; };
    return { banner: pick('banner'), frame: pick('frame'), grad: pick('grad'), fx: pick('fx'), pframe: pick('pframe') };
}

// ============================================================
//  VALIDACION DE ENTRADAS (anti XSS almacenado)
//  Todo lo que despues se pinta en el HTML pasa por aca al guardarse.
// ============================================================
const HEX_COLOR_RE = /^#[0-9A-Fa-f]{6}$/;
const NICK_RE = /^[A-Za-z0-9_\-\.\[\]]{3,20}$/;
// Abreviacion (tag) de equipo: 2-6 caracteres, letras, numeros y . , - _
// (se muestra delante del nombre en el juego, por eso es tan estricta).
const TEAM_TAG_RE = /^[A-Za-z0-9.,_\-]{2,6}$/;
const TEAM_TAG_MSG = "Abreviación de 2 a 6 caracteres: letras, números y . , - _ (sin espacios).";
const IMAGE_RE = /^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const MAX_IMAGE_LEN = 3 * 1024 * 1024; // ~2MB de imagen en base64
const FORUM_CATEGORIES = ["general", "soporte", "sugerencias", "anuncios"];
const TOURNAMENT_STATUSES = ["open", "in_progress", "finished", "closed"];
const SECURITY_QUESTIONS = [
    "¿Nombre de tu primera mascota?",
    "¿Ciudad donde naciste?",
    "¿Nombre de tu mejor amigo de infancia?",
    "¿Modelo de tu primer auto?",
    "¿Nombre de tu escuela primaria?"
];
function isHexColor(c) { return typeof c === 'string' && HEX_COLOR_RE.test(c); }
function isValidImage(img) { return typeof img === 'string' && img.length <= MAX_IMAGE_LEN && IMAGE_RE.test(img); }
function cleanText(s, max) { return String(s ?? '').trim().slice(0, max); }

// Bloqueo por CUENTA (ademas del bloqueo por IP): frena la fuerza bruta del
// PIN numerico aunque el atacante rote IPs. 10 fallos en 15 min = 15 min bloqueada.
const accountAttempts = new Map();
const ACCOUNT_MAX_FAILS = 10;
const ACCOUNT_LOCK_MS = 15 * 60 * 1000;
function isAccountLocked(key) {
    if (!key) return false;
    const e = accountAttempts.get(String(key).toLowerCase());
    if (!e) return false;
    if (Date.now() - e.first > ACCOUNT_LOCK_MS) { accountAttempts.delete(String(key).toLowerCase()); return false; }
    return e.fails >= ACCOUNT_MAX_FAILS;
}
function recordAccountFail(key) {
    if (!key) return;
    const k = String(key).toLowerCase(); const now = Date.now();
    const e = accountAttempts.get(k) || { fails: 0, first: now };
    if (now - e.first > ACCOUNT_LOCK_MS) { e.fails = 0; e.first = now; }
    e.fails++; accountAttempts.set(k, e);
}
function clearAccountFails(key) { if (key) accountAttempts.delete(String(key).toLowerCase()); }

// Normaliza IPs para comparar (quita prefijo IPv4-mapeado y zona/puerto).
function normIP(ip) {
    if (!ip) return '';
    ip = String(ip).trim();
    if (ip.startsWith('::ffff:')) ip = ip.slice(7);
    const pct = ip.indexOf('%'); if (pct >= 0) ip = ip.slice(0, pct);
    return ip;
}
function claveServidorOk(k) {
    if (typeof k !== 'string' || !k) return false;
    const a = crypto.createHash('sha256').update(k).digest(), b = crypto.createHash('sha256').update(SERVER_KEY).digest();
    return crypto.timingSafeEqual(a, b);
}
// Autentica una peticion proveniente del plugin del servidor de juego.
// Requiere serverKey correcta y un timestamp (segundos) fresco (ventana 60s)
// para limitar replays de peticiones capturadas.
function checkServerAuth(req) {
    const key = (req.body && req.body.serverKey) || req.headers['x-forj-server-key'] || (req.query && req.query.serverKey);
    if (!claveServidorOk(key)) return false;
    const ts = parseInt((req.body && req.body.ts) || req.headers['x-forj-ts'] || (req.query && req.query.ts) || '0', 10);
    if (!ts) return false;
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > 60) return false;
    return true;
}

// ==================== VERSIONES ====================
// Compara "3.9.5" / "3.10" / "1.0.0" numero por numero: <0 si a es mas vieja.
// La version del panel es la MINIMA: lo que sea igual o mas nuevo funciona.
function verCmp(a, b) {
    const x = String(a || '').match(/\d+/g) || [], y = String(b || '').match(/\d+/g) || [];
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
        const d = (parseInt(x[i] || '0', 10)) - (parseInt(y[i] || '0', 10));
        if (d) return d < 0 ? -1 : 1;
    }
    return 0;
}
const VER_RE = /^\d{1,4}(\.\d{1,4}){0,3}$/;
function launcherViejo(db, version) { return verCmp(version, db.config.launcher_version) < 0; }
function launcherViejoMsg(db, version) {
    return `LAUNCHER DESACTUALIZADO (tenés v${cleanText(version, 20) || '?'}, se necesita v${db.config.launcher_version} o más nueva). Descargá el nuevo en forjarex.com/productos`;
}

// ==================== LAUNCHER ORIGINAL (hash del .exe) ====================
// El launcher v9.5+ manda "exeHash" = SHA-256 de su propio .exe. El
// Desarrollador aprueba en el panel los hashes de los launchers que publica.
// Con "Exigir launcher original" activado, un launcher modificado (o uno sin
// hash) no puede activar la proteccion y el modulo no lo da por protegido.
const HASH_RE = /^[a-f0-9]{64}$/;
const seenLauncherHashes = new Map();   // hash -> { count, nicks:Set, lastSeen, version }
function cleanExeHash(h) { const x = String(h || '').toLowerCase().trim(); return HASH_RE.test(x) ? x : ''; }
function notarHashLauncher(hash, nick, version) {
    const h = cleanExeHash(hash) || '(sin hash)';
    let e = seenLauncherHashes.get(h);
    if (!e) { e = { count: 0, nicks: new Set(), lastSeen: 0, version: '' }; seenLauncherHashes.set(h, e); }
    e.count++; e.lastSeen = Date.now(); if (version) e.version = cleanText(version, 20);
    if (nick && e.nicks.size < 8) e.nicks.add(String(nick).slice(0, 32));
    if (seenLauncherHashes.size > 300) { const viejo = [...seenLauncherHashes.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)[0]; if (viejo) seenLauncherHashes.delete(viejo[0]); }
}
function launcherOriginalOk(db, hash) {
    if (!db.config.requireOriginal) return true;
    const h = cleanExeHash(hash);
    return !!h && (db.config.launcherHashes || []).some(x => x.hash === h);
}
const LAUNCHER_NO_ORIGINAL_MSG = 'LAUNCHER NO ORIGINAL o modificado o desactualizado. Descargá el launcher oficial en forjarex.com/productos';

// ==================== ESTADO ====================
// CORTE DE LATIDOS: si una sesion YA VERIFICADA (mandando latidos) pasa mas de
// LATIDO_CORTE_MS sin latir (launcher suspendido, congelado o sin internet),
// la sesion se CORTA: el launcher tiene que cerrar el juego y reactivar con
// un token nuevo (el juego se reinicia => se pierde cualquier cheat inyectado
// mientras no habia vigilancia).
// Los huecos que coinciden con un reinicio de esta API NO cuentan.
const API_INICIO = Date.now();
// 45 s: un latido puede tardar hasta ~14 s en fallar (lag de red) y el launcher
// reintenta; con 20 s un solo latido perdido cortaba la sesion.
const LATIDO_CORTE_MS = 45000;
// Sin latido por mas de esto, verify-session responde no_heartbeat (el modulo
// marca al jugador SIN ANTI-CHEAT). El launcher late cada 3 s (~3 latidos
// perdidos) y el modulo pregunta cada 5 s: la etiqueta aparece en 9-14 s.
const SIN_LATIDO_MS = 9000;
const activeProtections = new Map();
const tokenIndex = new Map();
// Tokens que estuvieron VERIFICADOS hace poco (token -> { nick, until }).
// Sirve para no perder stats que llegan despues de que el jugador cerro el
// launcher o renovo el token (el modulo manda el lote unos segundos despues).
const recentTokens = new Map();
const RECENT_TOKEN_MS = 6 * 60 * 60 * 1000;
const loginAttempts = new Map();
const webSessions = new Map();
const registerAttempts = new Map();
const captchaStore = new Map();
let activeServers = new Map();
let playerStats = new Map();

const MAX_ATTEMPTS = 8;
const BLOCK_MS = 10 * 60 * 1000;
const MAX_REGISTER_ATTEMPTS = 5;
const CAPTCHA_TTL = 5 * 60 * 1000;

const DISPOSABLE_EMAIL_DOMAINS = [
    'mailinator.com', 'tempmail.com', 'guerrillamail.com', '10minutemail.com',
    'throwawaymail.com', 'yopmail.com', 'trashmail.com', 'getnada.com',
    'sharklasers.com', 'maildrop.cc', 'temp-mail.org', 'fakeinbox.com'
];

const PLAYER_COLORS = ['#2f81f7', '#ff4d6d'];
const ADMIN_COLOR = '#00e676';

function checkRateLimit(ip) {
    const now = Date.now();
    const entry = loginAttempts.get(ip) || { attempts: 0, firstAttempt: now };
    if (now - entry.firstAttempt > BLOCK_MS) { loginAttempts.delete(ip); return true; }
    if (entry.attempts >= MAX_ATTEMPTS) return false;
    return true;
}
function recordFailedAttempt(ip) {
    const now = Date.now();
    const entry = loginAttempts.get(ip) || { attempts: 0, firstAttempt: now };
    entry.attempts++;
    loginAttempts.set(ip, entry);
}
function clearAttempts(ip) { loginAttempts.delete(ip); }
function checkRegisterRateLimit(ip) {
    const now = Date.now();
    const entry = registerAttempts.get(ip) || { attempts: 0, firstAttempt: now };
    if (now - entry.firstAttempt > BLOCK_MS) { registerAttempts.delete(ip); return true; }
    if (entry.attempts >= MAX_REGISTER_ATTEMPTS) return false;
    return true;
}
function recordRegisterAttempt(ip) {
    const now = Date.now();
    const entry = registerAttempts.get(ip) || { attempts: 0, firstAttempt: now };
    entry.attempts++;
    registerAttempts.set(ip, entry);
}
function isDisposableEmail(email) {
    const domain = email.split('@')[1]?.toLowerCase();
    return DISPOSABLE_EMAIL_DOMAINS.includes(domain);
}

// ============================================================
//  ALMACENAMIENTO EN MEMORIA + ESCRITURA ATOMICA
//  Antes cada peticion (incluido cada heartbeat cada 5s por jugador) leia y
//  reescribia el JSON completo del disco. Ahora:
//   - Los archivos se cargan UNA vez y viven en memoria.
//   - Cada lectura devuelve una COPIA (asi un handler que valida a medias y
//     sale con error no deja cambios sueltos en memoria).
//   - Las escrituras se juntan y se bajan a disco cada ~0.5s, de forma
//     atomica: se escribe archivo.tmp y se renombra. Si el proceso muere a
//     mitad de una escritura, el archivo bueno sigue intacto (+ copia .bak).
//   - Al reiniciar/cerrar pm2 se fuerza la escritura pendiente.
//  Node ejecuta cada handler de principio a fin sin interrupciones (todo es
//  sincronico), asi que no hay condiciones de carrera entre peticiones.
// ============================================================
const jsonCache = new Map();   // file -> datos en memoria
const dirtyFiles = new Set();
let flushTimer = null;
function atomicWrite(file, text) {
    const tmp = file + '.tmp';
    const fd = fs.openSync(tmp, 'w', 0o600);
    try { fs.writeSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    if (fs.existsSync(file)) { try { fs.copyFileSync(file, file + '.bak'); } catch (e) {} }
    fs.renameSync(tmp, file);
}
function flushJson() {
    flushTimer = null;
    for (const file of [...dirtyFiles]) {
        try { atomicWrite(file, JSON.stringify(jsonCache.get(file), null, 2)); dirtyFiles.delete(file); }
        catch (e) { console.error('[storage] no se pudo escribir', file, e.message); }
    }
}
function loadJsonFromDisk(file, defaultData) {
    for (const candidate of [file, file + '.bak']) {
        if (!fs.existsSync(candidate)) continue;
        try { return JSON.parse(fs.readFileSync(candidate, 'utf8')); }
        catch (e) {
            // NUNCA se pisa un archivo corrupto con datos vacios (antes se perdian
            // todos los usuarios). Se aparta y se intenta con la copia .bak.
            const bad = candidate + '.corrupt-' + Date.now();
            try { fs.renameSync(candidate, bad); } catch (e2) {}
            console.error(`[storage] ${candidate} corrupto, movido a ${bad}`);
        }
    }
    return defaultData;
}
function makeJsonFile(file, defaultData) {
    if (!jsonCache.has(file)) {
        const existed = fs.existsSync(file) || fs.existsSync(file + '.bak');
        jsonCache.set(file, loadJsonFromDisk(file, defaultData));
        if (!existed) { dirtyFiles.add(file); flushJson(); }
    }
    return structuredClone(jsonCache.get(file));
}
// Solo lectura, SIN copia (para lecturas muy frecuentes). No modificar el resultado.
function peekJsonFile(file, defaultData) {
    if (!jsonCache.has(file)) makeJsonFile(file, defaultData);
    return jsonCache.get(file);
}
function saveJson(file, data) {
    jsonCache.set(file, structuredClone(data));
    dirtyFiles.add(file);
    if (!flushTimer) flushTimer = setTimeout(flushJson, 500);
}
function flushAndExit(code) {
    try { flushJson(); saveSessionsNow(); } catch (e) {}
    try { saveProtectionsNow(); } catch (e) {}
    process.exit(code);
}
process.on('SIGINT', () => flushAndExit(0));   // pm2 restart/stop
process.on('SIGTERM', () => flushAndExit(0));

// ==================== SESIONES WEB PERSISTENTES ====================
// Las sesiones vivían solo en memoria -> al reiniciar pm2 se perdían y el
// jugador tenía que loguear de nuevo. Ahora se guardan en disco y se
// recargan al arrancar, así la sesión queda iniciada aunque reinicies.
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
function loadSessions() {
    try {
        if (!fs.existsSync(SESSIONS_FILE)) return;
        const arr = JSON.parse(fs.readFileSync(SESSIONS_FILE, 'utf8'));
        const now = Date.now();
        if (Array.isArray(arr)) arr.forEach(([token, s]) => { if (s && s.expires > now) webSessions.set(token, s); });
    } catch (e) {}
}
let sessionsTimer = null;
function saveSessionsNow() {
    sessionsTimer = null;
    try {
        const now = Date.now();
        const arr = [...webSessions.entries()].filter(([t, s]) => s && s.expires > now);
        atomicWrite(SESSIONS_FILE, JSON.stringify(arr));
    } catch (e) {}
}
function saveSessions() { if (!sessionsTimer) sessionsTimer = setTimeout(saveSessionsNow, 500); }
loadSessions();

// ==================== PROTECCIONES ACTIVAS PERSISTENTES ====================
// Las sesiones del launcher (quien esta protegido, con que token, su IP, el
// ultimo forj_check) vivian solo en memoria: al reiniciar la API el modulo
// preguntaba por el token, la API no lo conocia ("unknown_token") y el jugador
// quedaba SIN anti-cheat con el cartel "tu sesion vencio" hasta reconectar.
// Ahora se guardan al apagar (pm2 restart) y cada 15 s, y se recargan al
// arrancar: un reinicio de unos segundos no le cambia nada al jugador.
const PROTECTIONS_FILE = path.join(DATA_DIR, 'protections.json');
function saveProtectionsNow() {
    const now = Date.now();
    const act = [...activeProtections.entries()].filter(([, d]) => d && now - (d.lastSeen || 0) < 120000);
    const rec = [...recentTokens.entries()].filter(([, v]) => v && v.until > now);
    atomicWrite(PROTECTIONS_FILE, JSON.stringify({ at: now, act, rec }));
}
function loadProtections() {
    try {
        if (!fs.existsSync(PROTECTIONS_FILE)) return;
        const j = JSON.parse(fs.readFileSync(PROTECTIONS_FILE, 'utf8'));
        const now = Date.now();
        for (const [t, v] of (j.rec || [])) if (v && v.until > now) recentTokens.set(t, v);
        let n = 0;
        // solo si estuvieron vivas hace poco (un reinicio, no un apagado largo)
        for (const [nick, d] of (j.act || [])) if (d && now - (d.lastSeen || 0) < 120000) { setProtection(nick, d); n++; }
        if (n) console.log(`🛡️  ${n} protecciones activas recuperadas despues del reinicio`);
    } catch (e) { console.log('protections.json no se pudo leer:', e.message); }
}
loadProtections();
let protSavedSig = '';
setInterval(() => {
    const sig = activeProtections.size + ':' + [...activeProtections.values()].reduce((a, d) => a + (d.lastSeen || 0), 0);
    if (sig === protSavedSig) return;
    protSavedSig = sig;
    try { saveProtectionsNow(); } catch (e) {}
}, 15000);
// Limpieza periódica de sesiones vencidas
setInterval(() => {
    const now = Date.now(); let changed = false;
    for (const [t, s] of webSessions) { if (!s || s.expires < now) { webSessions.delete(t); changed = true; } }
    if (changed) saveSessions();
}, 30 * 60 * 1000);

// ==================== DB HELPERS ====================
const DB_FILE = path.join(DATA_DIR, 'database.json');
// ==================== CAPTURAS DE PANTALLA (solo staff) ====================
// Carpeta PRIVADA: nunca se sirve como estatico (ver el guardia de estaticos,
// que bloquea /capturas). Las imagenes solo salen por /api/admin/... con token.
const SHOTS_DIR = path.join(DATA_DIR, 'capturas');
try { fs.mkdirSync(SHOTS_DIR, { recursive: true }); } catch (e) {}
const SHOTS_MAX_POR_JUGADOR = 40;        // se conservan las ultimas N por jugador
const SHOTS_MAX_DIAS = 30;               // y como mucho 30 dias
const SHOT_INTERVALO_MS = 5 * 60 * 1000; // se pide una captura cada ~5 min
// nick -> carpeta segura (sin ../, sin rutas). Si el nick tiene caracteres
// raros se usa un hash, asi siempre hay una carpeta valida y aislada.
function carpetaJugador(nick) {
    const safe = String(nick || '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
    const base = safe.length >= 2 ? safe : 'u_' + crypto.createHash('sha1').update(String(nick || '')).digest('hex').slice(0, 12);
    return path.join(SHOTS_DIR, base);
}
const SHOT_FILE_RE = /^\d{13}_[a-f0-9]{8}_[wfs]\.jpg$/;  // modo: w=ventana f=escritorio s=pantalla completa
function limpiarCapturasViejas(dir) {
    let files;
    try { files = fs.readdirSync(dir).filter(f => SHOT_FILE_RE.test(f)); } catch (e) { return; }
    const corte = Date.now() - SHOTS_MAX_DIAS * 86400 * 1000;
    const conTs = files.map(f => ({ f, ts: parseInt(f.slice(0, 13)) || 0 })).sort((a, b) => b.ts - a.ts);
    conTs.forEach((o, i) => {
        if (i >= SHOTS_MAX_POR_JUGADOR || o.ts < corte) {
            try { fs.unlinkSync(path.join(dir, o.f)); } catch (e) {}
        }
    });
}
function getDefaultDB() {
    return {
        users: [], blacklist: [], bans: [], detections: [], notifications: [], downloadRequests: [],
        config: { module_version: "1.0.0", launcher_version: "1.0.0", maintenance: false, message: "Servidor en mantenimiento.", autoScreenshots: true }
    };
}
function readDB() {
    const data = makeJsonFile(DB_FILE, getDefaultDB());
    if (!Array.isArray(data.users)) data.users = [];
    if (!Array.isArray(data.blacklist)) data.blacklist = [];
    if (!Array.isArray(data.bans)) data.bans = [];
    if (!Array.isArray(data.detections)) data.detections = []; // archivos detectados (etapa 1, sin ban)
    if (!Array.isArray(data.notifications)) data.notifications = [];
    if (!Array.isArray(data.downloadRequests)) data.downloadRequests = [];
    if (!data.config) data.config = { module_version: "1.0.0", launcher_version: "1.0.0", maintenance: false, message: "Servidor en mantenimiento.", autoScreenshots: true };
    if (typeof data.config.autoScreenshots !== 'boolean') data.config.autoScreenshots = true;
    data.users.forEach(u => {
        if (!Array.isArray(u.badges)) u.badges = [];
        if (!Array.isArray(u.detections)) u.detections = []; // historial de archivos detectados (solo staff)
        if (!Array.isArray(u.profileComments)) u.profileComments = [];
        if (!Array.isArray(u.likes)) u.likes = [];
        if (!Array.isArray(u.followers)) u.followers = [];
        if (!Array.isArray(u.following)) u.following = [];
        if (typeof u.mac !== 'string') u.mac = "";
        if (typeof u.acTestMode !== 'boolean') u.acTestMode = false; // modo prueba del anti-cheat (solo owner)
        if (typeof u.pcLinked !== 'boolean') u.pcLinked = !String(u.hwid || '').startsWith('PENDIENTE_');
        if (!isHexColor(u.nickColor)) u.nickColor = (u.role === 'admin' ? ADMIN_COLOR : PLAYER_COLORS[0]);
        if (u.avatar && !isValidImage(u.avatar)) u.avatar = null; // limpia avatares maliciosos ya guardados
        if (!['player', 'admin', 'owner'].includes(u.role)) u.role = 'player';
        if (u.role === 'admin') u.nickColor = ADMIN_COLOR;
        if (u.role === 'player' && !PLAYER_COLORS.includes(u.nickColor)) u.nickColor = PLAYER_COLORS[0];
        // ForjCoins, cosmeticos y perfil extendido
        if (!Number.isFinite(u.coins)) u.coins = ECONOMY.welcome;
        u.coins = Math.max(0, Math.floor(u.coins));
        if (!Array.isArray(u.coinHistory)) u.coinHistory = [];
        if (!Array.isArray(u.inventory)) u.inventory = [];
        u.inventory = u.inventory.filter(id => SHOP_ITEMS.some(i => i.id === id));
        if (!u.equipped || typeof u.equipped !== 'object') u.equipped = {};
        for (const slot of SHOP_SLOTS) { const id = u.equipped[slot]; if (id && !(u.inventory.includes(id) && SHOP_ITEMS.some(i => i.id === id && i.type === slot))) u.equipped[slot] = null; }
        if (!Array.isArray(u.wallPosts)) u.wallPosts = [];
        if (!Array.isArray(u.highlights)) u.highlights = [];
        if (!u.earnDay || typeof u.earnDay !== 'object') u.earnDay = { day: '', counts: {} };
        if (u.steamId && !/^\d{17}$/.test(String(u.steamId))) { u.steamId = null; u.steamName = null; }
        if (u.steamIdLauncher && !/^\d{17}$/.test(String(u.steamIdLauncher))) u.steamIdLauncher = null;
        if (!Array.isArray(u.achievements)) u.achievements = [];
        if (!Array.isArray(u.blocked)) u.blocked = [];
        if (!u.msgRead || typeof u.msgRead !== 'object') u.msgRead = {};
        if (!u.favorites || typeof u.favorites !== 'object') u.favorites = { maps: [], weapons: [], role: '', side: '' };
    });
    return data;
}
function writeDB(data) { saveJson(DB_FILE, data); }
// MOTIVO PUBLICO DE UN BAN. Los bans automaticos del anti-cheat se muestran
// SIEMPRE como "Baneo por uso de trampas": el motivo tecnico, el archivo, la
// ubicacion y el hash quedan SOLO para el staff (banReason/banDetails y el
// historial de detecciones). Asi nadie puede usar los avisos para probar que
// dispara cada deteccion. Los bans manuales muestran el motivo que escribio
// el staff.
const PUBLIC_CHEAT_REASON = 'Baneo por uso de trampas';
// SteamID "efectivo" de una cuenta: el verificado por OpenID (fuerte) o, si no
// hay, el que detecto el launcher en el registro de Steam (mas debil pero util
// como traba y rastro). Solo IDs de 17 digitos.
function steamValido(sid) { return /^\d{17}$/.test(String(sid || '')); }
function steamDeUsuario(u) {
    if (!u) return '';
    if (steamValido(u.steamId)) return String(u.steamId);
    if (steamValido(u.steamIdLauncher)) return String(u.steamIdLauncher);
    return '';
}
// Un SteamID esta baneado si esta en la blacklist o pertenece a una cuenta
// baneada (cualquiera de las dos cosas lo bloquea).
function steamBaneado(db, sid) {
    if (!steamValido(sid)) return false;
    if ((db.blacklist || []).some(b => b.steamId === sid)) return true;
    return (db.users || []).some(u => u.status === 'banned' && steamDeUsuario(u) === sid);
}
function publicBanReason(u, isAuto) {
    if (!u) return PUBLIC_CHEAT_REASON;
    if (isAuto || u.banType === 'auto') return PUBLIC_CHEAT_REASON;
    return u.banReason || 'Sin motivo especificado';
}
// Registra una deteccion de archivo en el historial del jugador y en el feed
// global. Guarda hash + ubicacion (esto lo ve SOLO el staff). No banea por si
// solo: 'banned' indica si vino de un ban in-game (etapa 2) o de un reporte de
// archivo sin ban (etapa 1). Se limita el tamaño para no inflar la base.
function pushDetection(db, user, rec) {
    const entry = {
        id: crypto.randomBytes(8).toString('hex'),
        nickname: user ? user.nickname : (rec.nickname || ''),
        hwid: rec.hwid || (user ? user.hwid : '') || '',
        mac: rec.mac || (user ? user.mac : '') || '',
        fileName: cleanText(rec.fileName, 160),
        fileHash: cleanText(rec.fileHash, 128),
        filePath: cleanText(rec.filePath, 400),
        reason: cleanText(rec.reason, 80),
        stage: cleanText(rec.stage, 24) || 'pre',
        word: cleanText(rec.word, 60),             // palabra de cheat encontrada
        evidence: cleanText(rec.evidence, 4000),   // modulos cargados, region, texto (solo staff)
        banned: !!rec.banned,
        reportId: cleanText(rec.reportId, 32),             // id unico del reporte (idempotencia)
        ip: cleanText(rec.ip, 64) || 'unknown',           // IP real (de la conexion)
        ipLocal: cleanText(rec.ipLocal, 64),               // IP que dice el launcher (LAN/VPN)
        date: Date.now()
    };
    if (user) {
        if (!Array.isArray(user.detections)) user.detections = [];
        user.detections.push(entry);
        if (user.detections.length > 200) user.detections = user.detections.slice(-200);
    }
    db.detections.push(entry);
    if (db.detections.length > 5000) db.detections = db.detections.slice(-5000);
    if (user) registrarSenalRiesgo(db, user, entry.reason, entry.date);
    return entry;
}

// ==================== CORRELACION TEMPORAL (riesgo por jugador) ====================
// Cada deteccion suma puntos al RIESGO del jugador. Los puntos se van
// "enfriando" con el tiempo (vida media 15 min): una senal suelta pesa poco,
// varias juntas en pocos minutos pesan mucho. Ademas hay COMBOS que suman
// extra (ej. hilo inyectado + codigo sin modulo en < 5 min).
// NO BANEA: al pasar a nivel ALTO avisa al staff y queda visible en el panel.
// Costo: se calcula en la API, CERO impacto en la PC del jugador.
const RIESGO_PESOS = {
    // Detecciones fuertes (ya banean por si solas)
    CHEAT_STRING: 100, CHEAT_HASH: 100, INYECCION_DLL: 100, MEMORIA_SOSPECHOSA: 100, MANUAL_MAP: 100,
    ARCHIVO_MODIFICADO: 60, DLL_INYECTADA_EN_LAUNCHER: 60, DEBUGGER_DETECTED: 40, PROCESO_SUSPENDIDO: 40,
    // Senales de revision
    ARCHIVO_CAMBIADO_TRAS_CARGA: 50, DLL_CARGADA_Y_DESCARGADA: 45, HILO_CONTROL_CONGELADO: 40, LAUNCHER_CONGELADO: 30, HL_ABIERTO_SIN_VIGILANCIA: 30, ETW_DETENIDO: 30, LATIDO_INTERRUMPIDO: 20, HILO_MODULO_OCULTO: 45, HILO_SIN_MODULO: 40, DRIVER_CHEAT: 40, MANUAL_MAP_PE_SOSPECHOSO: 35,
    RUTA_MODULO_NO_COINCIDE: 30, DRIVER_RUTA_SOSPECHOSA: 25, HILO_LOADLIBRARY: 20, MEMORIA_CODIGO_REVISAR: 20,
    WINDOWS_INSEGURO: 15, DEBUGGER_TIMING_LENTO: 15, DRIVER_VULNERABLE: 10, CODIGO_PRIVADO_SOSPECHOSO: 10, ARCHIVO_NO_AUTORIZADO: 8,
    MEMORIA_TEXTO_SOSPECHOSO: 3, SISTEMA_FIRMA_NO_VERIFICABLE: 3,
    // Procesos externos (Process Intelligence)
    HANDLE_ESCRITURA_JUEGO: 40, OVERLAY_SOBRE_JUEGO: 30, PADRE_SOSPECHOSO: 25, HANDLE_LECTURA_JUEGO: 20, PADRE_CERRADO: 8,
    // Entorno y cuentas (System Trust)
    CUENTA_BANEADA_MISMA_PC: 50, DESCONEXION_TRAS_DETECCION: 20, MAQUINA_VIRTUAL: 15, CUENTA_COMPARTE_PC: 10
};
const RIESGO_GRUPOS = {
    inyeccion: ['HILO_LOADLIBRARY', 'HILO_SIN_MODULO', 'HILO_MODULO_OCULTO', 'RUTA_MODULO_NO_COINCIDE', 'DRIVER_CHEAT', 'DRIVER_RUTA_SOSPECHOSA', 'HANDLE_ESCRITURA_JUEGO', 'PADRE_SOSPECHOSO', 'DLL_CARGADA_Y_DESCARGADA', 'ARCHIVO_CAMBIADO_TRAS_CARGA', 'LAUNCHER_CONGELADO', 'HILO_CONTROL_CONGELADO', 'ETW_DETENIDO', 'LATIDO_INTERRUMPIDO', 'HL_ABIERTO_SIN_VIGILANCIA'],
    codigo: ['MANUAL_MAP_PE_SOSPECHOSO', 'CODIGO_PRIVADO_SOSPECHOSO', 'MEMORIA_CODIGO_REVISAR', 'HILO_SIN_MODULO'],
    externo: ['OVERLAY_SOBRE_JUEGO', 'HANDLE_LECTURA_JUEGO', 'HANDLE_ESCRITURA_JUEGO']
};
const RIESGO_VIDA_MEDIA_MS = 15 * 60 * 1000;
const RIESGO_VENTANA_MS = 2 * 60 * 60 * 1000;
const RIESGO_MEDIO = 30, RIESGO_ALTO = 70;
function calcularRiesgo(senales, ahora) {
    let score = 0;
    const porMotivo = {};
    for (const s of senales) {
        const edad = ahora - s.t;
        if (edad < 0 || edad > RIESGO_VENTANA_MS) continue;
        const pts = s.w * Math.pow(0.5, edad / RIESGO_VIDA_MEDIA_MS);
        score += pts;
        porMotivo[s.r] = (porMotivo[s.r] || 0) + pts;
    }
    const combos = [];
    const en = (grupo, ms) => senales.filter(s => ahora - s.t <= ms && RIESGO_GRUPOS[grupo].includes(s.r));
    const iny5 = en('inyeccion', 5 * 60 * 1000), cod5 = en('codigo', 5 * 60 * 1000);
    if (iny5.length && cod5.some(c => iny5.some(i => i.r !== c.r))) { score += 40; combos.push('inyeccion + codigo sin modulo (< 5 min)'); }
    // ESP externo: ventana encima del juego + programa leyendo su memoria
    const ext5 = en('externo', 5 * 60 * 1000);
    if (ext5.some(x => x.r === 'OVERLAY_SOBRE_JUEGO') && ext5.some(x => x.r !== 'OVERLAY_SOBRE_JUEGO')) { score += 40; combos.push('ventana encima del juego + acceso a su memoria (< 5 min): ESP externo'); }
    const distintos = new Set(senales.filter(s => ahora - s.t <= 30 * 60 * 1000).map(s => s.r));
    if (distintos.size >= 3) { score += 20; combos.push(distintos.size + ' tipos de senal distintos (< 30 min)'); }
    score = Math.round(score);
    const motivos = Object.entries(porMotivo).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([r, p]) => `${r} (${Math.round(p)})`);
    return { score, nivel: score >= RIESGO_ALTO ? 'alto' : score >= RIESGO_MEDIO ? 'medio' : 'bajo', motivos, combos };
}
function registrarSenalRiesgo(db, user, reason, fecha) {
    const w = RIESGO_PESOS[reason];
    if (!w) return;   // motivos sin peso (PRUEBA:..., AUTODETECCION_LAUNCHER:...) no suman
    const ahora = fecha || Date.now();
    if (!Array.isArray(user.riesgoSenales)) user.riesgoSenales = [];
    user.riesgoSenales.push({ r: reason, w, t: ahora });
    user.riesgoSenales = user.riesgoSenales.filter(s => ahora - s.t <= RIESGO_VENTANA_MS).slice(-60);
    const prev = user.riesgo || {};
    const calc = calcularRiesgo(user.riesgoSenales, ahora);
    user.riesgo = {
        ...calc, at: ahora,
        max: Math.max(prev.max || 0, calc.score), maxAt: calc.score >= (prev.max || 0) ? ahora : prev.maxAt,
        avisadoAt: prev.avisadoAt || 0
    };
    // Aviso al staff al pasar a ALTO (como mucho uno cada 30 min por jugador)
    if (calc.nivel === 'alto' && ahora - (user.riesgo.avisadoAt || 0) > 30 * 60 * 1000) {
        user.riesgo.avisadoAt = ahora;
        const txt = `${user.nickname}: riesgo ${calc.score}. ${calc.motivos.join(', ')}${calc.combos.length ? ' | Combos: ' + calc.combos.join('; ') : ''}. Revisar historial y capturas.`;
        for (const st of db.users) if (st.role === 'owner' || st.role === 'admin') createNotification(db, st.nickname, '⚠️ Riesgo ALTO de cheat', txt, 'warning');
    }
}
function hashPassword(password, salt) {
    return crypto.createHash('sha256').update(PASSWORD_PEPPER + salt + password).digest('hex');
}
function hashIgual(a, b) {
    a = String(a || ''); b = String(b || '');
    if (a.length !== b.length || !a) return false;
    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
function hashAnswer(answer, salt) {
    return crypto.createHash('sha256').update(PASSWORD_PEPPER + salt + answer.toLowerCase().trim()).digest('hex');
}

const BADGES_FILE = path.join(DATA_DIR, 'badges.json');
function getDefaultBadges() {
    return { badges: [
        { id: 'founder', name: 'Fundador', icon: '👑', color: '#ffc107', desc: 'Miembro original', scope: 'user' },
        { id: 'verified', name: 'Verificado', icon: '✅', color: '#00e5ff', desc: 'Cuenta verificada', scope: 'user' },
        { id: 'helper', name: 'Helper', icon: '🤝', color: '#2f81f7', desc: 'Ayuda a la comunidad', scope: 'user' },
        { id: 'top_player', name: 'Top Player', icon: '🏆', color: '#ffc107', desc: 'Entre los mejores', scope: 'user' },
        { id: 'bug_hunter', name: 'Bug Hunter', icon: '🐛', color: '#ff4d6d', desc: 'Reportó bugs', scope: 'user' },
        { id: 'contributor', name: 'Contribuidor', icon: '💎', color: '#00e676', desc: 'Contribución destacada', scope: 'user' },
        { id: 'team_champion', name: 'Campeón', icon: '🥇', color: '#ffc107', desc: 'Ganador de torneo', scope: 'team' },
        { id: 'team_elite', name: 'Élite', icon: '⭐', color: '#00e5ff', desc: 'Equipo de élite', scope: 'team' },
        { id: 'server_verified', name: 'Servidor Verificado', icon: '🛡️', color: '#00e676', desc: 'Comunidad oficial', scope: 'server' },
        { id: 'donador', name: 'Donador', icon: '💖', color: '#ff5fa2', desc: 'Apoyó a FORJAREX con una donación', scope: 'user' }
    ]};
}
function readBadges() {
    const data = makeJsonFile(BADGES_FILE, getDefaultBadges());
    if (!Array.isArray(data.badges)) data.badges = [];
    return data;
}
function writeBadges(data) { saveJson(BADGES_FILE, data); }

const TEAMS_FILE = path.join(DATA_DIR, 'teams.json');
function readTeams() {
    const data = makeJsonFile(TEAMS_FILE, { teams: [] });
    if (!Array.isArray(data.teams)) data.teams = [];
    data.teams.forEach(t => {
        if (!Array.isArray(t.members)) t.members = [];
        if (!Array.isArray(t.invites)) t.invites = [];
        if (!Array.isArray(t.badges)) t.badges = [];
        if (!Array.isArray(t.followers)) t.followers = [];
        if (!Array.isArray(t.comments)) t.comments = [];
        if (!Array.isArray(t.inventory)) t.inventory = [];
        if (!t.equipped || typeof t.equipped !== 'object') t.equipped = {};
        if (!Array.isArray(t.shopLog)) t.shopLog = [];
        if (!isHexColor(t.color)) t.color = '#2f81f7';
        if (t.logo && !isValidImage(t.logo)) t.logo = null;
    });
    return data;
}
function writeTeams(data) { saveJson(TEAMS_FILE, data); }

const TOURNAMENTS_FILE = path.join(DATA_DIR, 'tournaments.json');
// Formatos de serie y tamaño de equipo (1v1 ... 10v10) para torneos y scrims.
const MATCH_SERIES = ['BO1', 'BO3', 'BO5', 'BO7'];
const TEAM_SIZE_MIN = 1, TEAM_SIZE_MAX = 10;
function clampTeamSize(v, def) { const n = parseInt(v); return Number.isFinite(n) && n >= TEAM_SIZE_MIN && n <= TEAM_SIZE_MAX ? n : def; }
// ELO individual de cada integrante (para mostrar al lado de los inscriptos).
function eloMapFor(db) { const m = new Map(); for (const u of db.users || []) m.set(u.nickname, u); return m; }
function rosterOf(team, umap) {
    if (!team) return [];
    return (team.members || []).map(n => { const u = umap.get(n); const e = u ? peloView(u) : null; return { nick: n, elo: e ? e.v : null, tier: e ? e.tier : null, tierColor: e ? e.color : null, color: u ? getEffectiveColor(u) : null, owner: n === team.owner }; });
}
function avgElo(r) { const v = r.filter(x => Number.isFinite(x.elo)); return v.length ? Math.round(v.reduce((a, b) => a + b.elo, 0) / v.length) : null; }
// ---- Chat de scrims y torneos ----
const CHAT_MAX_MSGS = 200;
const chatLastMsg = new Map();
function chatPush(obj, nick, textRaw) {
    const text = cleanText(textRaw, 300);
    if (!text) return { error: "Escribí un mensaje." };
    const now = Date.now();
    if (now - (chatLastMsg.get(nick) || 0) < 1500) return { error: "Más despacio: esperá un segundo." };
    chatLastMsg.set(nick, now);
    if (!Array.isArray(obj.chat)) obj.chat = [];
    const m = { id: crypto.randomBytes(5).toString('hex'), by: nick, text, at: now };
    obj.chat.push(m);
    if (obj.chat.length > CHAT_MAX_MSGS) obj.chat = obj.chat.slice(-CHAT_MAX_MSGS);
    return { msg: m };
}
function chatOut(arr, umap, since) {
    return (arr || []).filter(m => !since || m.at > since).map(m => { const u = umap.get(m.by); return { id: m.id, by: m.by, text: m.text, at: m.at, color: u ? getEffectiveColor(u) : null, avatar: u ? avatarOf(u) : null, role: u ? u.role : null }; });
}
function readTournaments() {
    const data = makeJsonFile(TOURNAMENTS_FILE, { tournaments: [] });
    if (!Array.isArray(data.tournaments)) data.tournaments = [];
    data.tournaments.forEach(t => {
        if (!Array.isArray(t.teams)) t.teams = [];
        if (!Array.isArray(t.matches)) t.matches = [];
        if (!Array.isArray(t.bracket)) t.bracket = [];
        if (!Array.isArray(t.ghostTeams)) t.ghostTeams = [];
        if (!t.customStatus) t.customStatus = "";
        if (!isHexColor(t.customStatusColor)) t.customStatusColor = "#2f81f7";
        if (!TOURNAMENT_STATUSES.includes(t.status)) t.status = 'closed';
        if (!MATCH_SERIES.includes(t.format)) t.format = 'BO3';
        t.teamSize = clampTeamSize(t.teamSize, 5);
        // El chat dura mientras el torneo esta activo: al finalizar o cerrarse se borra.
        if ((t.status === 'finished' || t.status === 'closed') && t.chat) delete t.chat;
        t.ghostTeams.forEach(g => {
            if (!isHexColor(g.color)) g.color = '#8a95a8';
            g.logo = null;
        });
    });
    return data;
}
function writeTournaments(data) { saveJson(TOURNAMENTS_FILE, data); }

const SERVERS_FILE = path.join(DATA_DIR, 'servers.json');
function readServers() {
    const data = makeJsonFile(SERVERS_FILE, { servers: [] });
    if (!Array.isArray(data.servers)) data.servers = [];
    data.servers.forEach(s => {
        if (!Array.isArray(s.followers)) s.followers = [];
        if (!Array.isArray(s.invites)) s.invites = [];
        if (!Array.isArray(s.badges)) s.badges = [];
        if (!Array.isArray(s.comments)) s.comments = [];
        if (!Array.isArray(s.inventory)) s.inventory = [];
        if (!s.equipped || typeof s.equipped !== 'object') s.equipped = {};
        if (!Array.isArray(s.shopLog)) s.shopLog = [];
        if (!isHexColor(s.color)) s.color = '#2f81f7';
        if (s.logo && !isValidImage(s.logo)) s.logo = null;
        const p = parseInt(s.port, 10);
        s.port = (p >= 1 && p <= 65535) ? p : 27015;
    });
    return data;
}
function writeServers(data) { saveJson(SERVERS_FILE, data); }

const FORUM_FILE = path.join(DATA_DIR, 'forum.json');
function readForum() {
    const data = makeJsonFile(FORUM_FILE, { threads: [], categories: ["general", "soporte", "sugerencias", "anuncios"] });
    if (!Array.isArray(data.threads)) data.threads = [];
    if (!Array.isArray(data.categories)) data.categories = ["general", "soporte", "sugerencias", "anuncios"];
    data.threads.forEach(t => {
        if (!Array.isArray(t.replies)) t.replies = [];
        if (!FORUM_CATEGORIES.includes(t.category)) t.category = 'general';
    });
    return data;
}
function writeForum(data) { saveJson(FORUM_FILE, data); }

// ==================== HELPERS ====================
function setProtection(nickLower, data) {
    const prev = activeProtections.get(nickLower);
    // Se recuerda la ultima IP publica IPv4 del launcher. Si la PC tiene IPv6,
    // el launcher a veces sale por IPv6 y a veces por IPv4, pero el servidor de
    // juego (CS 1.6) siempre lo ve por IPv4: sin esto daba ip_mismatch "a veces".
    const pip = normIP(data.pubip);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(pip)) data.pubip4 = pip;
    else if (!data.pubip4 && prev && prev.pubip4) data.pubip4 = prev.pubip4;
    if (prev && prev.token && prev.token !== data.token) tokenIndex.delete(prev.token);
    activeProtections.set(nickLower, data);
    if (data.token) tokenIndex.set(data.token, nickLower);
    if (data.token && data.verified === true) {
        recentTokens.set(data.token, { nick: nickLower, until: Date.now() + RECENT_TOKEN_MS });
        if (recentTokens.size > 5000) { const now = Date.now(); for (const [k, v] of recentTokens) if (v.until < now) recentTokens.delete(k); }
    }
}
function deleteProtection(nickLower) {
    const prev = activeProtections.get(nickLower);
    if (prev && prev.token) tokenIndex.delete(prev.token);
    activeProtections.delete(nickLower);
}
function createNotification(db, nickname, title, message, type = 'info', action = null) {
    if (!Array.isArray(db.notifications)) db.notifications = [];
    const n = { id: crypto.randomBytes(8).toString('hex'), nickname: nickname.toLowerCase(), title, message, type, read: false, date: Date.now() };
    if (action) n.action = action;   // ej: { kind: 'team-invite', id } -> el panel muestra Aceptar / Rechazar
    db.notifications.push(n);
}
// Devuelve la sesion web del request. El ROL se relee de la base en cada
// peticion: antes quedaba congelado al momento del login, asi que un admin
// degradado seguia con permisos 30 dias. Si la cuenta fue borrada, la sesion
// se invalida. Un jugador BANEADO puede seguir usando la web (foro, perfil,
// tickets): el ban solo le impide entrar a los servidores de juego.
function getUserFromToken(req) {
    const token = req.headers['authorization']?.replace('Bearer ', '');
    if (!token) return null;
    const session = webSessions.get(token);
    if (!session || session.expires < Date.now()) return null;
    // Lectura sin copia (se ejecuta en casi todas las peticiones).
    const db = peekJsonFile(DB_FILE, getDefaultDB());
    const user = (db.users || []).find(u => u.nickname === session.nickname);
    if (!user) {
        webSessions.delete(token); saveSessions();
        return null;
    }
    session.role = user.role;
    return session;
}
// Cierra todas las sesiones web de un usuario (ban, cambio de clave, borrado).
function killWebSessions(nickname) {
    let changed = false;
    for (const [t, s] of webSessions) {
        if (s && s.nickname && s.nickname.toLowerCase() === String(nickname).toLowerCase()) { webSessions.delete(t); changed = true; }
    }
    if (changed) saveSessions();
}
function requireOwnerSession(req) {
    const s = getUserFromToken(req);
    return (s && s.role === 'owner') ? s : null;
}
// Quita del objeto usuario todo lo que no debe salir nunca de la API
// (hashes, salt, token de sesion del launcher, desafio actual, respuestas).
function sanitizeUserForAdmin(u) {
    const { passwordHash, salt, sessionToken, currentChallenge, prevChallenge, prevChallengeAt, securityQuestions, profileComments, coinHistory, wallPosts, earnDay, wallDay, msgRead, quests, blocked, detections, riesgoSenales, ...rest } = u;
    // riesgo actual (enfriado a la hora de consultar)
    if (u.riesgo && Array.isArray(riesgoSenales)) rest.riesgo = { ...u.riesgo, ...calcularRiesgo(riesgoSenales, Date.now()) };
    rest.detectionsCount = Array.isArray(detections) ? detections.length : 0;
    return rest;
}
function getEffectiveColor(user) {
    if (!user) return '#8a95a8';
    if (user.role === 'admin') return ADMIN_COLOR;
    if (user.role === 'owner') return user.nickColor || PLAYER_COLORS[0];
    return PLAYER_COLORS.includes(user.nickColor) ? user.nickColor : PLAYER_COLORS[0];
}
function getBadgesForUser(user) {
    const badgesData = readBadges();
    return (user.badges || []).map(id => badgesData.badges.find(b => b.id === id)).filter(Boolean);
}
function getBadgesForTeam(team) {
    const badgesData = readBadges();
    return (team.badges || []).map(id => badgesData.badges.find(b => b.id === id)).filter(Boolean);
}
function getBadgesForServer(server) {
    const badgesData = readBadges();
    return (server.badges || []).map(id => badgesData.badges.find(b => b.id === id)).filter(Boolean);
}

// ==================== FORJCOINS HELPERS ====================
// Suma o resta monedas y deja registro en el historial del usuario.
function addCoins(user, amount, reason) {
    if (!user) return false;
    amount = Math.trunc(amount);
    if (!amount) return true;
    if (!Number.isFinite(user.coins)) user.coins = 0;
    if (amount < 0 && user.coins + amount < 0) return false;
    user.coins += amount;
    if (!Array.isArray(user.coinHistory)) user.coinHistory = [];
    user.coinHistory.unshift({ amount, reason: String(reason).slice(0, 120), balance: user.coins, date: Date.now() });
    if (user.coinHistory.length > 60) user.coinHistory.length = 60;
    return true;
}
function todayKey() {
    // Dia calendario de Argentina (UTC-3) para los topes diarios.
    return new Date(Date.now() - 3 * 3600 * 1000).toISOString().slice(0, 10);
}
// ==================== STATS DE JUEGO ====================
// Minimo de kills para entrar en los Top de K/D y HS% (evita que uno con 2
// kills y 2 HS encabece con 100%).
const STATS_MIN_KILLS = 50;
// Tope por reporte, para que un server comprometido no infle numeros de golpe.
const STATS_CAP = 10000;
function ensureStats(user) {
    if (!user.stats || typeof user.stats !== 'object') {
        user.stats = { kills: 0, deaths: 0, hs: 0, damage: 0, roundsWon: 0, roundsPlayed: 0, weapons: {}, updatedAt: 0 };
    }
    if (!user.stats.weapons || typeof user.stats.weapons !== 'object') user.stats.weapons = {};
    return user.stats;
}
function intClamp(v) { v = parseInt(v, 10); if (!Number.isFinite(v) || v < 0) return 0; return Math.min(v, STATS_CAP); }
// Vista de stats para el perfil: totales + derivados + armas mas usadas.
function statsView(user) {
    const st = user.stats;
    if (!st || !(st.kills || st.deaths || st.damage)) return null;
    const kills = st.kills || 0, deaths = st.deaths || 0, hs = st.hs || 0;
    const kd = Math.round((kills / Math.max(deaths, 1)) * 100) / 100;
    const hsPct = kills ? Math.round((hs / kills) * 1000) / 10 : 0;
    const allW = Object.entries(st.weapons || {})
        .map(([weapon, k]) => ({ weapon, kills: Number(k) || 0 }))
        .filter(w => w.kills > 0)
        .sort((a, b) => b.kills - a.kills);
    // total de kills con arma conocida (para el % de cada arma en el perfil)
    const weaponKills = allW.reduce((a, w) => a + w.kills, 0);
    const weapons = allW.slice(0, 6);
    const allWeapons = allW;   // todas (el perfil muestra 6 y "ver todas")
    return {
        kills, deaths, kd, hs, hsPct, damage: st.damage || 0,
        roundsWon: st.roundsWon || 0, roundsPlayed: st.roundsPlayed || 0,
        weapons, allWeapons, weaponKills, updatedAt: st.updatedAt || 0,
        maps: mapsPlayedView(st)
    };
}
// ==================== NIVELES Y XP ====================
// El XP se CALCULA con lo que ya esta guardado (no se puede inflar a mano):
// combate con el launcher + tiempo + logros + XP extra de misiones.
const LEVEL_MAX = 100;
const LEVEL_TIERS = [ // desde que nivel arranca cada rango (t = numero de rango para el CSS)
    { from: 1, t: 1, name: 'Recluta' }, { from: 5, t: 2, name: 'Soldado' }, { from: 10, t: 3, name: 'Veterano' },
    { from: 20, t: 4, name: 'Élite' }, { from: 30, t: 5, name: 'Maestro' }, { from: 50, t: 6, name: 'Leyenda' }, { from: 75, t: 7, name: 'Mito' }
];
function xpOf(u) {
    const st = (u && u.stats) || {};
    return (st.kills || 0) * 10 + (st.hs || 0) * 5 + (st.roundsWon || 0) * 20 + (st.roundsPlayed || 0) * 5
        + Math.floor((u.serverPlaytime || 0) / 60) * 3          // minutos jugando EN un servidor protegido
        + Math.floor((u.totalPlaytime || 0) / 60)               // minutos con el launcher abierto
        + (u.achievements || []).length * 150 + (Number(u.xpBonus) || 0);
}
const xpForLevel = L => L <= 1 ? 0 : Math.round(400 * Math.pow(L - 1, 1.6));
function levelInfo(u) {
    const xp = xpOf(u);
    let n = 1; while (n < LEVEL_MAX && xp >= xpForLevel(n + 1)) n++;
    const tier = LEVEL_TIERS.slice().reverse().find(x => n >= x.from);
    const cur = xpForLevel(n), next = n >= LEVEL_MAX ? cur : xpForLevel(n + 1);
    return { n, t: tier.t, tier: tier.name, xp, cur, next, pct: next > cur ? Math.min(100, Math.floor((xp - cur) / (next - cur) * 100)) : 100 };
}
// Version corta para listas (foro, rankings...): { n, t }
function lvlOf(u) { const l = levelInfo(u); return { n: l.n, t: l.t }; }

// ==================== ELO DE JUGADORES ====================
// Arranca en 250. En cada reporte del modulo se compara cómo jugaste (kills
// contra muertes, con un extra por % de headshots) con lo que se espera para
// tu ELO actual: si jugaste mejor de lo esperado sube, si peor baja.
// Cuanto más ELO tenés, más hay que rendir para seguir subiendo.
const PELO_START = 250;
const PELO_SCALE = 500;       // diferencia de ELO que equivale a 10x de rendimiento esperado
const PELO_MAX_STEP = 25;     // como mucho +/-25 por reporte
const PELO_TIERS = [
    { min: 0, name: 'Hierro', color: '#8b8f98' }, { min: 150, name: 'Bronce', color: '#cd7f32' }, { min: 250, name: 'Plata', color: '#c0c8d4' },
    { min: 350, name: 'Oro', color: '#f5c542' }, { min: 450, name: 'Platino', color: '#4fd1c5' }, { min: 550, name: 'Diamante', color: '#7fb2ff' }, { min: 700, name: 'Maestro', color: '#ff4d6d' }
];
function peloTier(elo) { return PELO_TIERS.slice().reverse().find(t => elo >= t.min) || PELO_TIERS[0]; }
// rendimiento 0..1: kills / (kills + muertes), +/- un poco segun el % de HS
function peloPerf(k, d, hs) {
    if (k + d <= 0) return null;
    const hsRate = k > 0 ? Math.min(1, hs / k) : 0;
    return Math.min(0.97, Math.max(0.03, k / (k + d) + (hsRate - 0.35) * 0.2));
}
const peloExpected = elo => 1 / (1 + Math.pow(10, (PELO_START - elo) / PELO_SCALE));
// Jugadores que ya tenian stats antes de que existiera el ELO: arrancan en el
// ELO que corresponde a su historial (con menos de 50 kills, en 250).
function ensurePelo(u) {
    if (Number.isFinite(u.elo)) return u.elo;
    const st = u.stats || {};
    let elo = PELO_START;
    if ((st.kills || 0) >= 50) {
        const p = peloPerf(st.kills || 0, st.deaths || 0, st.hs || 0);
        elo = Math.round(PELO_START + PELO_SCALE * Math.log10(p / (1 - p)));
    }
    u.elo = Math.max(0, Math.min(3000, elo)); u.eloPeak = u.elo; u.eloHist = [{ d: Date.now(), e: u.elo }];
    return u.elo;
}
// Aplica un lote de stats al ELO. Devuelve el cambio.
function applyPelo(db, u, k, d, hs) {
    ensurePelo(u);
    const perf = peloPerf(k, d, hs);
    if (perf === null) return 0;
    const n = k + d;
    const K = ((u.stats && u.stats.kills) || 0) < 100 ? 4 : 2;   // las primeras 100 kills se calibra mas rapido
    let delta = Math.round(K * n * (perf - peloExpected(u.elo)));
    delta = Math.max(-PELO_MAX_STEP, Math.min(PELO_MAX_STEP, delta));
    if (!delta) return 0;
    const before = peloTier(u.elo);
    u.elo = Math.max(0, u.elo + delta);
    u.eloPeak = Math.max(u.eloPeak || 0, u.elo);
    // historial: un punto por hora como mucho (para el grafico del perfil)
    if (!Array.isArray(u.eloHist)) u.eloHist = [];
    const last = u.eloHist[u.eloHist.length - 1];
    // (el primer punto es el de partida y no se pisa)
    if (last && u.eloHist.length > 1 && Date.now() - last.d < 3600000) last.e = u.elo; else u.eloHist.push({ d: Date.now(), e: u.elo });
    if (u.eloHist.length > 40) u.eloHist = u.eloHist.slice(-40);
    const after = peloTier(u.elo);
    if (after.min > before.min) {
        createNotification(db, u.nickname, `🎖️ ¡Subiste a ${after.name}!`, `Tu ELO llegó a ${u.elo}. Rango ${after.name}.`, 'success');
        pushActivity(db, 'elo', `🎖️ ${u.nickname} subió a ${after.name} (${u.elo} ELO)`, u.nickname);
    }
    return delta;
}
// Vista del ELO para las paginas
function peloView(u, full) {
    const elo = Number.isFinite(u.elo) ? u.elo : PELO_START;
    const t = peloTier(elo);
    const v = { v: elo, tier: t.name, color: t.color };
    if (full) {
        const hist = Array.isArray(u.eloHist) ? u.eloHist : [];
        const weekAgo = hist.filter(h => h.d <= Date.now() - 7 * 86400000).pop() || hist[0];
        Object.assign(v, { peak: Math.max(u.eloPeak || elo, elo), start: PELO_START, hist: hist.map(h => h.e), week: weekAgo ? elo - weekAgo.e : 0,
            next: (PELO_TIERS.find(x => x.min > elo) || null) });
    }
    return v;
}

// ==================== RACHA DIARIA ====================
// Cuenta dias SEGUIDOS jugando en un servidor con FORJAREX. Cada dia nuevo de
// racha paga ForjCoins (crece con la racha, con tope).
function dayKeyOffset(off) { return new Date(Date.now() - 3 * 3600 * 1000 + off * 86400000).toISOString().slice(0, 10); }
function streakView(u) {
    const s = (u && u.streak) || {};
    const alive = s.last === todayKey() || s.last === dayKeyOffset(-1);
    return { count: alive ? (s.count || 0) : 0, best: s.best || 0, playedToday: s.last === todayKey() };
}
const STREAK_MILESTONES = [3, 7, 14, 30, 60, 100];
function markPlayedDay(db, u) {
    if (!u) return;
    const today = todayKey();
    if (!u.streak || typeof u.streak !== 'object') u.streak = { count: 0, best: 0, last: '' };
    if (u.streak.last === today) return;
    u.streak.count = u.streak.last === dayKeyOffset(-1) ? (u.streak.count || 0) + 1 : 1;
    u.streak.last = today;
    u.streak.best = Math.max(u.streak.best || 0, u.streak.count);
    const reward = Math.min(10 + (u.streak.count - 1) * 5, 60);
    addCoins(u, reward, `Racha de ${u.streak.count} día${u.streak.count > 1 ? 's' : ''} jugando`);
    if (STREAK_MILESTONES.includes(u.streak.count)) {
        createNotification(db, u.nickname, `🔥 Racha de ${u.streak.count} días`, `Jugaste ${u.streak.count} días seguidos con FORJAREX. ¡Seguí así!`, 'success');
        pushActivity(db, 'racha', `🔥 ${u.nickname} lleva ${u.streak.count} días seguidos jugando`, u.nickname);
    }
}

// ==================== ACTIVIDAD EN VIVO ====================
// Hitos de la comunidad para la franja de la pagina principal. Texto plano
// (se escapa al mostrarlo). Se guardan los ultimos 60.
function pushActivity(db, type, text, nick) {
    if (!Array.isArray(db.activity)) db.activity = [];
    db.activity.unshift({ id: crypto.randomBytes(5).toString('hex'), type: String(type).slice(0, 16), text: cleanText(text, 140), nick: nick || null, date: Date.now() });
    if (db.activity.length > 60) db.activity.length = 60;
}
const KILL_MILESTONES = [100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000];

// ==================== MENCIONES (@nick) ====================
// Devuelve los nicks REALES mencionados en un texto (como mucho 5, sin repetir).
const MENTION_RE = /@([A-Za-z0-9_\-\.\[\]]{3,20})/g;
function mentionsIn(db, text) {
    const out = [];
    for (const m of String(text || '').matchAll(MENTION_RE)) {
        const nick = m[1].replace(/[.\]]+$/, '');   // "@Pac0." al final de una oracion
        const u = db.users.find(x => x.nickname.toLowerCase() === nick.toLowerCase() || x.nickname.toLowerCase() === m[1].toLowerCase());
        if (u && !out.includes(u.nickname)) out.push(u.nickname);
        if (out.length >= 5) break;
    }
    return out;
}
// Avisa a los mencionados (no a quien escribe). prevText: en una edicion solo
// se avisa a los que no estaban mencionados antes.
function notifyMentions(db, text, from, where, prevText) {
    const before = prevText ? mentionsIn(db, prevText) : [];
    for (const nick of mentionsIn(db, text)) {
        if (nick === from || before.includes(nick)) continue;
        const u = db.users.find(x => x.nickname === nick);
        if (u && (u.blocked || []).includes(from)) continue;
        createNotification(db, nick, `📣 ${from} te mencionó`, `${from} te mencionó ${where}: "${cleanText(String(text).replace(/\s+/g, ' '), 90)}"`, 'info');
    }
}

// ==================== TEMPORADAS (mensual) ====================
// Id de temporada = "YYYY-MM" en hora de Argentina. Para cambiar a trimestral,
// agrupar el mes en bloques de 3 aca.
function seasonId() { return new Date(Date.now() - 3 * 3600 * 1000).toISOString().slice(0, 7); }
// Puntos de la temporada: kills + headshots + rondas ganadas x2.
function seasonPoints(se) { if (!se) return 0; return (se.kills || 0) + (se.hs || 0) + (se.roundsWon || 0) * 2; }
function freshSeason(id) { return { id, kills: 0, deaths: 0, hs: 0, roundsWon: 0, roundsPlayed: 0 }; }
function ensureSeason(st) {
    const id = seasonId();
    if (!st.season || st.season.id !== id) st.season = freshSeason(id);
    return st.season;
}
// Cierra la temporada anterior (premia al top y archiva) cuando cambia el mes.
// Devuelve true si cerro algo (hay que escribir la base). Idempotente.
function maybeCloseSeason(db) {
    const cur = seasonId();
    if (!db.meta) db.meta = {};
    if (!db.meta.season) { db.meta.season = cur; return true; }
    if (db.meta.season === cur) return false;
    const old = db.meta.season;
    const ranked = db.users
        .filter(u => u.stats && u.stats.season && u.stats.season.id === old && seasonPoints(u.stats.season) > 0)
        .map(u => ({ u, pts: seasonPoints(u.stats.season) }))
        .sort((a, b) => b.pts - a.pts);
    const prizes = [500, 300, 150];
    const champions = [];
    ranked.slice(0, 3).forEach((r, i) => {
        addCoins(r.u, prizes[i], `Top ${i + 1} de la temporada ${old}`);
        if (!Array.isArray(r.u.seasonTitles)) r.u.seasonTitles = [];
        r.u.seasonTitles.push({ season: old, rank: i + 1 });
        createNotification(db, r.u.nickname, `🏆 Temporada ${old}`, `Terminaste #${i + 1} de la temporada. +${prizes[i]} ForjCoins.`, 'success');
        champions.push({ rank: i + 1, nickname: r.u.nickname, points: r.pts });
    });
    if (!Array.isArray(db.seasonHistory)) db.seasonHistory = [];
    db.seasonHistory.unshift({ season: old, champions, closedAt: Date.now() });
    db.seasonHistory = db.seasonHistory.slice(0, 24);
    for (const u of db.users) if (u.stats && u.stats.season) u.stats.season = freshSeason(cur);
    db.meta.season = cur;
    return true;
}
// Premio por actividad con tope diario. Devuelve lo que efectivamente sumo.
function earnCoins(user, kind, amount, max, reason) {
    if (!user || amount <= 0) return 0;
    const day = todayKey();
    if (!user.earnDay || user.earnDay.day !== day) user.earnDay = { day, counts: {} };
    const n = user.earnDay.counts[kind] || 0;
    if (n >= max) return 0;
    user.earnDay.counts[kind] = n + 1;
    addCoins(user, amount, reason);
    return amount;
}
// Cosmeticos equipados que se muestran en foro y perfil (solo ids del catalogo).
function getCx(user) {
    const eq = (user && user.equipped) || {};
    const pick = slot => (eq[slot] && SHOP_ITEMS.some(i => i.id === eq[slot] && i.type === slot)) ? eq[slot] : null;
    const titleItem = SHOP_ITEMS.find(i => i.id === pick('title'));
    return { frame: pick('frame'), grad: pick('grad'), fx: pick('fx'), banner: pick('banner'), pframe: pick('pframe'), title: titleItem ? titleItem.name : null, titleRarity: titleItem && titleItem.rarity ? titleItem.rarity : null };
}
// Extrae el ID de un video de YouTube de cualquier formato de link comun.
function youtubeId(url) {
    const s = String(url || '').trim();
    const m = s.match(/^(?:https?:\/\/)?(?:www\.|m\.|music\.)?(?:youtube\.com\/(?:watch\?(?:.*&)?v=|shorts\/|embed\/|live\/)|youtu\.be\/)([A-Za-z0-9_-]{11})(?:[?&#\/].*)?$/);
    return m ? m[1] : null;
}
// ============ INTEGRITY ============
app.post('/api/integrity/report-math', (req, res) => {
    const { nickname, hwid, result, sessionToken, signature } = req.body;
    if (!nickname || result === undefined || !sessionToken || !signature) return res.json({ success: false, message: "Payload incompleto" });
    // Firma por sesion: SHA256(result + sessionToken + hwid). Sin clave global.
    const expectedSig = crypto.createHash('sha256').update(String(result) + String(sessionToken) + String(hwid || '')).digest('hex');
    if (signature !== expectedSig) return res.json({ success: false, message: "Error de firma" });
    const nickLower = String(nickname).toLowerCase();
    // FIX CRITICO: antes, si el jugador no tenia una proteccion activa, se
    // aceptaba CUALQUIER token y se creaba una sesion "verified" a nombre de
    // otro. Ahora el token tiene que ser el que emitio el login del launcher.
    const existing = activeProtections.get(nickLower);
    if (!existing || !existing.token || existing.token !== sessionToken) return res.json({ success: false, message: "Sesión inválida" });
    if (!existing.hwid || existing.hwid !== hwid) return res.json({ success: false, message: "HWID inválido" });
    const dbu = readDB().users.find(u => u.nickname.toLowerCase() === nickLower);
    if (!dbu || dbu.status === 'banned' || dbu.sessionToken !== sessionToken || dbu.hwid !== hwid) return res.json({ success: false, message: "Sesión inválida" });
    // Solo se acepta como respuesta a un desafio que haya puesto el plugin.
    if (!existing.pendingChallenge) return res.json({ success: false, message: "Sin desafío pendiente" });
    {
        const { num1, num2, server } = existing.pendingChallenge;
        if (parseInt(result) !== (num1 + num2)) return res.json({ success: false, message: "Resultado incorrecto" });
        // El launcher tiene que confirmar que SU juego esta conectado al servidor
        // que pidio el desafio ('server' lo manda el modulo v3.6+ en set-challenge
        // y el launcher v9.0+ en report-math).
        const launcherServer = cleanText(req.body.server, 64) || '';
        if (launcherServer !== (server || '')) {
            // Log para probar con el interruptor apagado antes de activarlo
            console.log(`[forj_check] ${nickLower}: desafio="${server || '(servidor sin IP)'}" launcher="${launcherServer || '(vacio)'}"`
                + (REQUIRE_GAME_SERVER_MATCH ? ' -> RECHAZADO' : ' (solo aviso)'));
        }
        if (REQUIRE_GAME_SERVER_MATCH) {
            // Sin IP del servidor no se puede comprobar: se rechaza (poner
            // forjarex_public_ip en el servidor de juego).
            if (!server) return res.json({ success: false, message: "Servidor sin IP" });
            if (launcherServer !== server) return res.json({ success: false, message: "Servidor distinto" });
        }
    }
    setProtection(nickLower, { ...existing, lastSeen: Date.now(), hwid: hwid || existing.hwid, token: sessionToken, verified: true, pendingChallenge: null, lastMathOk: Date.now() });
    res.json({ success: true });
});

// Tiempo jugando dentro de un servidor protegido. El modulo verifica a cada
// jugador cada ~10 s: se suman los intervalos (si pasan mas de 30 s sin
// verificar, no cuenta ese hueco) y se guarda en la base cada 1 minuto.
const playAcc = new Map();
function trackServerPlay(nickLower) {
    const now = Date.now();
    const a = playAcc.get(nickLower) || { last: 0, acc: 0 };
    if (a.last && now - a.last <= 30000) a.acc += now - a.last;
    a.last = now;
    playAcc.set(nickLower, a);
    if (a.acc < 60000) return;
    const sec = Math.floor(a.acc / 1000);
    a.acc -= sec * 1000;
    const db = readDB();
    const u = db.users.find(x => x.nickname.toLowerCase() === nickLower);
    if (!u) return;
    u.serverPlaytime = (u.serverPlaytime || 0) + sec;
    bumpQuest(u, 'playsec', sec);
    markPlayedDay(db, u);
    writeDB(db);
}
setInterval(() => { const lim = Date.now() - 10 * 60000; for (const [k, v] of playAcc) if (v.last < lim) playAcc.delete(k); }, 10 * 60000);
// --- VERIFICACION POR TOKEN (usada por el plugin del servidor de juego) ---
// Esta es la verificacion fuerte: identifica al jugador por su sessionToken
// (secreto, ligado a HWID y a una sesion de login), NO por el nickname.
// Ademas liga la sesion a la IP publica: el launcher y el cliente de juego
// deben salir por la misma IP -> impide usar el launcher en otra PC.
app.post('/api/integrity/verify-session', (req, res) => {
    if (!checkServerAuth(req)) return res.json({ verified: false, reason: "auth" });
    const { token, playerIP } = req.body;
    // SteamID64 que ve el SERVIDOR DE JUEGO (lo manda el modulo). Vacio en LAN/no-steam.
    const gameSteam = steamValido(req.body.steamId) ? String(req.body.steamId) : '';
    if (!token) return res.json({ verified: false, reason: "no_token" });
    const nickLower = tokenIndex.get(token);
    if (!nickLower) return res.json({ verified: false, reason: "unknown_token" });
    const data = activeProtections.get(nickLower);
    if (!data || data.token !== token) return res.json({ verified: false, reason: "stale" });
    // SIN_LATIDO_MS (9 s) sin latido: si suspenden el launcher, el modulo
    // (pregunta cada 5 s) lo marca SIN ANTI-CHEAT en 9-14 s (antes 20-30 s).
    if (Date.now() - data.lastSeen > SIN_LATIDO_MS) return res.json({ verified: false, reason: "no_heartbeat" });
    if (data.verified !== true) return res.json({ verified: false, reason: "unverified" });

    // Binding por IP publica (anti "launcher en otra PC / cuenta compartida").
    const sessionIP = normIP(data.pubip);
    const gameIP = normIP(playerIP);
    // Jugador en la MISMA red que el servidor de juego (LAN o la misma PC): el
    // servidor lo ve con IP privada. Vale si la IP publica del servidor (la que
    // llega a esta API) es la misma IP publica del launcher.
    const esPrivada = ip => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip) || ip === 'loopback' || ip === '::1';
    const sessionIP4 = normIP(data.pubip4);
    const serverIP = normIP(req.ip);
    const mismaRed = esPrivada(gameIP) && ((!!sessionIP && sessionIP === serverIP) || (!!sessionIP4 && sessionIP4 === serverIP));
    const mismaIP = !!gameIP && (gameIP === sessionIP || gameIP === sessionIP4);
    if (!mismaRed && !mismaIP) {
        return res.json({ verified: false, reason: "ip_mismatch" });
    }

    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === nickLower);
    if (user && user.status === 'banned') return res.json({ verified: false, reason: "banned" });
    // Launcher mas viejo que la version minima del panel: no se lo protege
    // (el modulo le muestra "launcher desactualizado, descarga el nuevo").
    if (data.lver && launcherViejo(db, data.lver)) return res.json({ verified: false, reason: "launcher_viejo" });
    if (!launcherOriginalOk(db, data.exeHash)) return res.json({ verified: false, reason: "launcher_modificado" });
    // SteamID baneado (aunque entre con otra cuenta)
    if (gameSteam && steamBaneado(db, gameSteam)) return res.json({ verified: false, reason: "banned" });

    // ---- VALIDACION POR STEAMID ----
    // Si el launcher detecto Steam abierto al loguear (data.steam), el jugador
    // esta en Steam: el SteamID que ve el servidor TIENE que ser ese.
    // Si ademas vinculo Steam en la web (OpenID, fuerte), tambien debe coincidir.
    const sessSteam = steamValido(data.steam) ? String(data.steam) : '';
    const webSteam = (user && steamValido(user.steamId)) ? String(user.steamId) : '';
    if (sessSteam) {
        if (!gameSteam || gameSteam !== sessSteam) return res.json({ verified: false, reason: "steam_mismatch" });
        if (webSteam && webSteam !== sessSteam) return res.json({ verified: false, reason: "steam_mismatch" });
    }
    // ---- SESION = TOKEN + STEAMID ----
    // El token queda atado al primer SteamID que ve un servidor de juego.
    // Asi no sirve en otra cuenta de Steam aunque el launcher diga "sin Steam"
    // (el SteamID del registro se puede tocar). Se borra al volver a loguearse.
    if (gameSteam) {
        if (!data.boundSteam) data.boundSteam = gameSteam;
        else if (data.boundSteam !== gameSteam) return res.json({ verified: false, reason: "steam_mismatch" });
        // Cuenta con Steam vinculado en la web: tiene que jugar con ESE Steam
        if (webSteam && gameSteam !== webSteam) return res.json({ verified: false, reason: "steam_mismatch" });
    }
    // coLocated = el launcher resolvio un desafio leido de la RAM del propio
    // cliente de juego hace poco -> prueba de que el launcher corre en ESA PC.
    const coLocated = !!(data.lastMathOk && (Date.now() - data.lastMathOk < 90000));
    const realNick = user ? user.nickname : nickLower;
    // En que servidor esta jugando (lo manda el modulo v3.9+; si no, la IP del pedido)
    data.gameServer = cleanText(req.body.server, 64) || normIP(req.ip);
    data.gameServerAt = Date.now();
    // Tag del equipo elegido para mostrar en el juego ("" = sin tag)
    const tag = user ? gameTagFor(user) : '';
    trackServerPlay(nickLower);   // tiempo jugando EN un servidor (misiones, racha, XP)
    res.json({ verified: true, nickname: realNick, coLocated, steam: sessSteam ? 'ok' : 'nosteam', tag });
});

// Endpoints legados: ahora exigen serverKey y NO exponen HWID ni token.
app.get('/api/integrity/check-player/:nickname', (req, res) => {
    if (!claveServidorOk(req.query.serverKey)) return res.json({ protected: false });
    const nick = req.params.nickname.toLowerCase();
    const data = activeProtections.get(nick);
    if (!data || (Date.now() - data.lastSeen > SIN_LATIDO_MS)) return res.json({ protected: false });
    res.json({ protected: data.verified === true });
});
app.get('/api/integrity/check-token/:token', (req, res) => {
    if (!claveServidorOk(req.query.serverKey)) return res.json({ protected: false });
    const nickLower = tokenIndex.get(req.params.token);
    if (!nickLower) return res.json({ protected: false });
    const data = activeProtections.get(nickLower);
    if (!data || (Date.now() - data.lastSeen > SIN_LATIDO_MS)) return res.json({ protected: false });
    res.json({ protected: data.verified === true, nickname: nickLower });
});
app.post('/api/integrity/set-challenge', (req, res) => {
    if (!checkServerAuth(req)) return res.json({ success: false, message: "auth" });
    const { nickname, num1, num2 } = req.body;
    if (!nickname || num1 === undefined || num2 === undefined) return res.json({ success: false, message: "Payload incompleto" });
    const nickLower = String(nickname).toLowerCase();
    const existing = activeProtections.get(nickLower);
    // Solo se pone desafio a sesiones reales del launcher (con token); antes se
    // creaban entradas vacias que despues podian secuestrarse.
    if (!existing || !existing.token) return res.json({ success: false, message: "Jugador sin sesión activa" });
    // NO se toca 'verified' (lo gobierna el heartbeat); solo se fija el desafio pendiente.
    // 'server' = IP:puerto del servidor de juego que pide el desafio (modulo v3.6+)
    // Si el modulo no sabe su IP, se usa la IP publica de la que llega el pedido.
    let server = cleanText(req.body.server, 64) || '';
    const sport = parseInt(req.body.port, 10) || 0;
    if (!server && sport > 0 && normIP(req.ip)) server = `${normIP(req.ip)}:${sport}`;
    setProtection(nickLower, { ...existing, pendingChallenge: { num1: parseInt(num1), num2: parseInt(num2), server, issuedAt: Date.now() } });
    res.json({ success: true });
});

// ============ TAG DE EQUIPO EN EL JUEGO ============
// user.gameTeam: undefined/'auto' = automatico (equipo del que es dueño; si no,
// el primero en el que esta) | 'none' = sin tag | <id> = ese equipo.
function cleanGameTag(tag) { return String(tag || '').replace(/[^A-Za-z0-9.,_\-]/g, '').slice(0, 6); }
function teamsOfUser(nick) {
    return (peekJsonFile(TEAMS_FILE, { teams: [] }).teams || []).filter(t => (t.members || []).includes(nick));
}
function gameTeamOf(user) {
    if (!user || user.gameTeam === 'none') return null;
    const mine = teamsOfUser(user.nickname);
    if (!mine.length) return null;
    if (user.gameTeam && user.gameTeam !== 'auto') {
        const elegido = mine.find(t => t.id === user.gameTeam);
        if (elegido) return elegido;
    }
    return mine.find(t => t.owner === user.nickname) || mine[0];
}
function gameTagFor(user) {
    const t = gameTeamOf(user);
    if (!t) return '';
    const tag = cleanGameTag(t.tag);
    return tag.length >= 1 ? tag : '';
}
// Opciones para el selector del panel
app.get('/api/users/me/game-team', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = peekJsonFile(DB_FILE, getDefaultDB());
    const me = (db.users || []).find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const teams = teamsOfUser(me.nickname).map(t => ({ id: t.id, name: t.name, tag: t.tag, color: t.color, logo: t.logo || null, owner: t.owner === me.nickname }));
    const actual = gameTeamOf(me);
    const tag = gameTagFor(me);
    res.json({ success: true, choice: me.gameTeam || 'auto', teams, current: actual ? actual.id : null, preview: (tag ? tag + ' ' : '') + me.nickname });
});
app.post('/api/users/me/game-team', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const choice = String(req.body.teamId || 'auto');
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    if (choice === 'auto') delete me.gameTeam;
    else if (choice === 'none') me.gameTeam = 'none';
    else {
        if (!teamsOfUser(me.nickname).some(t => t.id === choice)) return res.json({ success: false, message: "No sos miembro de ese equipo." });
        me.gameTeam = choice;
    }
    writeDB(db);
    const tag = gameTagFor(me);
    res.json({ success: true, choice: me.gameTeam || 'auto', preview: (tag ? tag + ' ' : '') + me.nickname });
});

// ============ ¿DONDE ESTA JUGANDO? ============
// Un jugador "esta jugando" si un servidor de juego lo verifico hace < 30 s.
function registeredServerFor(ip, port) {
    const srv = (peekJsonFile(SERVERS_FILE, { servers: [] }).servers || []).find(x => String(x.ip) === String(ip) && Number(x.port) === Number(port));
    return srv ? { id: srv.id, name: srv.name, color: srv.color, logo: srv.logo || null } : null;
}
function liveServerByAddr(addr) {
    if (!addr) return null;
    if (activeServers.has(addr)) return activeServers.get(addr);
    // modulo viejo (sin puerto): se busca por IP si hay un solo servidor en esa IP
    const ip = String(addr).split(':')[0];
    const enEsaIP = [...activeServers.values()].filter(x => x.ip === ip);
    return enEsaIP.length === 1 ? enEsaIP[0] : null;
}
function playingInfo(nickLower) {
    const d = activeProtections.get(String(nickLower).toLowerCase());
    if (!d || !d.gameServer || Date.now() - (d.gameServerAt || 0) > 30000) return null;
    const live = liveServerByAddr(d.gameServer);
    const addr = live ? `${live.ip}:${live.port}` : d.gameServer;
    return {
        addr,
        hostname: live ? (live.hostname || '') : '',
        map: live ? live.map : '',
        players: live ? live.players : null,
        maxPlayers: live ? live.max_players : null,
        protected: !!(d.lastMathOk && Date.now() - d.lastMathOk < 90000),
        server: live ? registeredServerFor(live.ip, live.port) : null
    };
}

// ============ HORAS JUGADAS = TIEMPO CON EL LAUNCHER ABIERTO ============
// Se cuentan en el servidor con los latidos del launcher: el heartbeat (cada
// 5 s con la proteccion activa) y el ping (cada 60 s con la sesion iniciada).
// Cada latido suma el tiempo desde el anterior, si no pasaron mas de 90 s (un
// corte o el launcher cerrado no suman). Antes se sumaba lo que mandaba el
// launcher al cerrarse: si se colgaba no contaba nada, y al cerrar sesion sin
// haber activado la proteccion podia sumar horas de mas.
const PLAYTIME_MAX_GAP_MS = 90 * 1000;
function addPlaytime(user) {
    if (!user) return;
    const now = Date.now();
    const last = Number(user.lastPlaytimeAt) || 0;
    if (last && now > last && now - last <= PLAYTIME_MAX_GAP_MS)
        user.totalPlaytime = (user.totalPlaytime || 0) + Math.round((now - last) / 1000);
    user.lastPlaytimeAt = now;
}
// Ping del launcher con la sesion iniciada (aunque la proteccion no este activa)
app.post('/api/launcher/ping', (req, res) => {
    const { nickname, hwid, sessionToken } = req.body;
    if (!nickname || !hwid || !sessionToken) return res.json({ success: false });
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(nickname).toLowerCase() && u.hwid === hwid);
    if (!user || !user.sessionToken || user.sessionToken !== String(sessionToken)) return res.json({ success: false, message: "Sesión inválida." });
    addPlaytime(user);
    user.lastLauncherSeen = Date.now();
    writeDB(db);
    res.json({ success: true });
});

// ============ PLATAFORMA DENTRO DEL LAUNCHER ============
// El launcher muestra la web (perfil, stats, equipos, torneos...) en un panel
// propio mientras la proteccion esta APAGADA. Para no pedir login dos veces,
// cambia su sesion de launcher (nick + HWID + token de sesion, que solo tiene
// ese launcher) por una sesion WEB normal, igual a la de /api/web/login.
// - Se marca launcher:true y vence en 7 dias.
// - Cada usuario tiene como maximo UNA sesion web "de launcher": al pedir una
//   nueva se borran las anteriores (no se acumulan tokens en disco).
// - Las sesiones web normales (navegador) NO se tocan.
const LAUNCHER_WEB_SESSION_MS = 7 * 24 * 60 * 60 * 1000;
function borrarSesionesWebLauncher(nickname) {
    const nl = String(nickname).toLowerCase();
    let cambio = false;
    for (const [t, s] of webSessions) {
        if (s && s.launcher === true && String(s.nickname || '').toLowerCase() === nl) { webSessions.delete(t); cambio = true; }
    }
    if (cambio) saveSessions();
}
function usuarioDeLauncher(db, body) {
    const { nickname, hwid, sessionToken } = body || {};
    if (!nickname || !hwid || !sessionToken) return null;
    const user = db.users.find(u => u.nickname.toLowerCase() === String(nickname).toLowerCase() && u.hwid === hwid);
    if (!user || !user.sessionToken || user.sessionToken !== String(sessionToken)) return null;
    return user;
}
app.post('/api/launcher/web-session', (req, res) => {
    if (!rateLimitOk('websess:' + String(req.body && req.body.nickname || '').toLowerCase(), 20, 10 * 60 * 1000))
        return res.json({ success: false, message: "Demasiados intentos. Esperá unos minutos." });
    const db = readDB();
    const user = usuarioDeLauncher(db, req.body);
    if (!user) return res.json({ success: false, message: "Sesión inválida." });
    borrarSesionesWebLauncher(user.nickname);
    const token = crypto.randomBytes(24).toString('hex');
    webSessions.set(token, { nickname: user.nickname, role: user.role, ip: normIP(req.ip), expires: Date.now() + LAUNCHER_WEB_SESSION_MS, launcher: true });
    saveSessions();
    res.json({ success: true, token });
});
// Cerrar sesion en el launcher => tambien se cierra la sesion web del panel.
app.post('/api/launcher/web-logout', (req, res) => {
    const db = readDB();
    const user = usuarioDeLauncher(db, req.body);
    if (!user) return res.json({ success: false });
    borrarSesionesWebLauncher(user.nickname);
    res.json({ success: true });
});

// ============ LAUNCHER ============
// Registro desde el launcher: crea la cuenta COMPLETA (sirve tambien para
// la web). Guarda HWID + MAC y marca la PC como vinculada.
app.post('/api/register-launcher', (req, res) => {
    const { nickname, hwid, mac, password, email, ip } = req.body;
    const steamId = steamValido(req.body.steamId) ? String(req.body.steamId) : '';
    const legacyHwid = cleanText(req.body.legacyHwid, 128);
    if (!nickname || !hwid || !password || !email) return res.json({ success: false, message: "Datos incompletos." });
    if (!/^\d{4,20}$/.test(password)) return res.json({ success: false, message: "Contraseña solo números." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json({ success: false, message: "Email inválido." });
    if (isDisposableEmail(email)) return res.json({ success: false, message: "Emails desechables no permitidos." });
    if (!NICK_RE.test(nickname)) return res.json({ success: false, message: "Nickname inválido: 3-20 caracteres (letras, números, _ - . [ ])." });
    // El rate limit usa SIEMPRE la IP real de la conexion, nunca la del body
    // (antes mandando otra 'ip' en el JSON se saltaba el limite).
    const clientIP = req.ip || 'unknown';
    if (!checkRegisterRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados registros." });
    const db = readDB();
    const hwids = [hwid]; if (legacyHwid) hwids.push(legacyHwid);
    if (db.blacklist.find(b => hwids.includes(b.hwid) || (mac && b.mac && b.mac === mac))) return res.json({ success: false, message: "PC BANEADA." });
    if (steamBaneado(db, steamId)) return res.json({ success: false, message: "CUENTA DE STEAM BANEADA." });
    if (db.users.find(u => u.nickname.toLowerCase() === nickname.toLowerCase() || hwids.includes(u.hwid) || u.email === email.toLowerCase())) return res.json({ success: false, message: "Nickname, PC o email ya registrados." });
    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = hashPassword(password, salt);
    const newUser = { nickname, hwid, mac: mac || "", pcLinked: true, email: email.toLowerCase(), passwordHash, salt, ip: ip || clientIP, role: 'player', status: 'active', banReason: "", banDetails: "", banDate: null, lastHeartbeat: Date.now(), currentChallenge: "", sessionToken: "", registeredAt: Date.now(), totalPlaytime: 0, avatar: null, nickColor: PLAYER_COLORS[0], securityQuestions: [], badges: [], profileComments: [], likes: [], followers: [], following: [], steamIdLauncher: steamId || null };
    db.users.push(newUser);
    createNotification(db, nickname, "¡Bienvenido a FORJAREX!", "Cuenta creada. Ya puedes entrar en la web con tu email y contraseña.", "success");
    writeDB(db);
    recordRegisterAttempt(clientIP);
    res.json({ success: true, message: "Registro exitoso. Tu cuenta ya funciona en el launcher y en la web." });
});

// Login desde el launcher. Acepta nickname O email en 'nickname'.
// Si la cuenta se creo en la web (hwid PENDIENTE_), vincula esta PC
// guardando HWID + MAC y responde pcLinked:true.
app.post('/api/validate-secure', (req, res) => {
    const { nickname, hwid, mac, password, version, ip } = req.body;
    const steamId = steamValido(req.body.steamId) ? String(req.body.steamId) : '';
    const legacyHwid = cleanText(req.body.legacyHwid, 128);
    if (!nickname || !hwid || !password || !version) return res.json({ success: false, message: "Datos incompletos." });
    const clientIP = req.ip || 'unknown'; // nunca la IP del body (era falseable)
    if (!checkRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados intentos." });
    const db = readDB();
    if (launcherViejo(db, version)) return res.json({ success: false, message: launcherViejoMsg(db, version) });
    notarHashLauncher(req.body.exeHash, nickname, version);
    if (!launcherOriginalOk(db, req.body.exeHash)) return res.json({ success: false, message: LAUNCHER_NO_ORIGINAL_MSG });
    if (db.config.maintenance) return res.json({ success: false, message: db.config.message });
    if (db.blacklist.find(b => b.hwid === hwid || (legacyHwid && b.hwid === legacyHwid) || (mac && b.mac && b.mac === mac))) return res.json({ success: false, message: "PC BANEADA." });
    if (steamBaneado(db, steamId)) return res.json({ success: false, message: "CUENTA DE STEAM BANEADA." });

    const key = String(nickname).toLowerCase();
    const user = db.users.find(u => u.nickname.toLowerCase() === key || (u.email && u.email === key));
    if (!user) { recordFailedAttempt(clientIP); return res.json({ success: false, message: "Usuario o contraseña incorrectos." }); }
    if (isAccountLocked(user.nickname)) return res.json({ success: false, message: "Cuenta bloqueada temporalmente por intentos fallidos. Probá en 15 minutos." });
    const passwordHash = hashPassword(password, user.salt);
    if (!hashIgual(passwordHash, user.passwordHash)) { recordFailedAttempt(clientIP); recordAccountFail(user.nickname); return res.json({ success: false, message: "Usuario o contraseña incorrectos." }); }
    clearAccountFails(user.nickname);
    if (user.status === 'banned') return res.json({ success: false, message: `BANEADO: ${publicBanReason(user)}` });

    // BAN POR PC: si esta PC (HWID) tiene una cuenta BANEADA, no se puede usar
    // con ninguna otra cuenta (antes el control de conflicto ignoraba las
    // cuentas baneadas y se podia vincular una cuenta nueva). Si el staff
    // desbanea esa cuenta, la PC se libera sola.
    const hwidsPC = [hwid]; if (legacyHwid) hwidsPC.push(legacyHwid);
    const baneadaEnPC = db.users.find(u => u !== user && u.status === 'banned' && hwidsPC.includes(u.hwid));
    if (baneadaEnPC) {
        const ya = (user.detections || []).some(d => d.reason === 'CUENTA_BANEADA_MISMA_PC' && Date.now() - d.date < 60 * 60 * 1000);
        if (!ya) {
            pushDetection(db, user, {
                reason: 'CUENTA_BANEADA_MISMA_PC', stage: 'pre', banned: false, hwid, mac, ip: clientIP,
                fileName: 'Cuenta baneada en esta PC', filePath: '-',
                evidence: `Detector: Login del launcher (API)\nLa PC (HWID ${hwid}) pertenece a la cuenta baneada "${baneadaEnPC.nickname}" (motivo: ${baneadaEnPC.banReason || '-'}).\nDecision: acceso BLOQUEADO a esta cuenta en esa PC.`
            });
            writeDB(db);
        }
        return res.json({ success: false, message: "PC BANEADA: esta PC tiene una cuenta baneada. Si creés que es un error, pedí el desbaneo en forjarex.com/desban" });
    }

    let pcLinked = false;
    const isPending = String(user.hwid || '').startsWith('PENDIENTE_');
    if (isPending) {
        // Vincular esta PC a la cuenta creada en la web.
        const conflict = db.users.find(u => u.nickname !== user.nickname && u.hwid === hwid && u.status !== 'banned');
        if (conflict) { recordFailedAttempt(clientIP); return res.json({ success: false, message: "Esta PC ya está vinculada a otra cuenta." }); }
        user.hwid = hwid;
        user.mac = mac || user.mac || "";
        user.pcLinked = true;
        pcLinked = true;
    } else {
        if (user.hwid === hwid) {
            // ok
        } else if (legacyHwid && user.hwid === legacyHwid) {
            // MIGRACION: la cuenta tenia el HWID viejo (serial C:). El launcher
            // v8.7 manda el HWID nuevo (hash); se actualiza sin trabar al jugador.
            const conflicto = db.users.find(u => u.nickname !== user.nickname && u.hwid === hwid && u.status !== 'banned');
            if (conflicto) { recordFailedAttempt(clientIP); return res.json({ success: false, message: "Esta PC ya está vinculada a otra cuenta." }); }
            user.hwid = hwid;
        } else {
            recordFailedAttempt(clientIP); return res.json({ success: false, message: "Cuenta no registrada en esta PC." });
        }
        if (!user.mac && mac) user.mac = mac; // completar MAC si faltaba
        user.pcLinked = true;
    }

    if (steamId) user.steamIdLauncher = steamId;   // detectado por el launcher
    // CUENTAS RELACIONADAS: otra cuenta con la MISMA MAC pero OTRO HWID es
    // senal de un cambiador de HWID (spoofer). No bloquea (una MAC se puede
    // repetir en adaptadores virtuales): suma al riesgo y queda en el historial.
    if (mac) {
        const rel = db.users.filter(u => u !== user && u.mac && u.mac === mac && !hwidsPC.includes(u.hwid));
        if (rel.length) {
            const motivo = rel.some(u => u.status === 'banned') ? 'CUENTA_BANEADA_MISMA_PC' : 'CUENTA_COMPARTE_PC';
            const ya = (user.detections || []).some(d => d.reason === motivo && Date.now() - d.date < 24 * 60 * 60 * 1000);
            if (!ya) pushDetection(db, user, {
                reason: motivo, stage: 'pre', banned: false, hwid, mac, ip: clientIP,
                fileName: 'Misma MAC que otra cuenta', filePath: '-',
                evidence: `Detector: Login del launcher (API)\nMAC ${mac} compartida con otro HWID: ` +
                    rel.slice(0, 5).map(u => `${u.nickname} (${u.status === 'banned' ? 'BANEADA' : 'activa'})`).join(', ') +
                    `\nPosible cambiador de HWID. Decision: SIN BLOQUEO (revisar).`
            });
        }
    }
    clearAttempts(clientIP);
    if (user.sessionToken) deleteProtection(user.nickname.toLowerCase());
    const sessionToken = crypto.randomBytes(16).toString('hex').toUpperCase();
    const challenge = crypto.randomBytes(16).toString('hex');
    user.currentChallenge = challenge; user.prevChallenge = null; user.lastHeartbeat = Date.now(); user.sessionToken = sessionToken; user.ip = ip || user.ip;
    user.sesionCortada = false;
    user.lastPlaytimeAt = Date.now();   // empieza a contar el tiempo con el launcher abierto
    bumpDailyStat(db, 'sessions');
    writeDB(db);
    setProtection(user.nickname.toLowerCase(), { lastSeen: Date.now(), hwid, mac: user.mac, token: sessionToken, ip, pubip: normIP(req.ip), verified: false, pendingChallenge: null, lastMathOk: 0, steam: steamId || '', lver: cleanText(version, 20), exeHash: cleanExeHash(req.body.exeHash) });
    res.json({ success: true, challenge, sessionToken, nickname: user.nickname, pcLinked, acTestMode: user.acTestMode === true, message: pcLinked ? "PC vinculada correctamente a tu cuenta." : "" });
});

// TOKEN NUEVO EN CADA ACTIVACION. El launcher lo pide al apretar "Activar
// proteccion": se invalida el token anterior (deja de servir cualquier copia
// vieja que haya quedado en el juego o en los .cfg) y se emite uno nuevo.
// Se autentica con el token de sesion actual (solo lo tiene ese launcher).
app.post('/api/launcher/renew-token', (req, res) => {
    const { nickname, hwid, mac, sessionToken, version } = req.body;
    if (!nickname || !hwid || !sessionToken) return res.json({ success: false, message: "Datos incompletos." });
    if (!rateLimitOk('renew:' + String(nickname).toLowerCase(), 20, 10 * 60 * 1000))
        return res.json({ success: false, message: "Demasiados intentos. Esperá unos minutos." });
    const db = readDB();
    if (version && launcherViejo(db, version)) return res.json({ success: false, message: launcherViejoMsg(db, version) });
    notarHashLauncher(req.body.exeHash, nickname, version);
    if (!launcherOriginalOk(db, req.body.exeHash)) return res.json({ success: false, message: LAUNCHER_NO_ORIGINAL_MSG });
    if (db.config.maintenance) return res.json({ success: false, message: db.config.message });
    const user = db.users.find(u => u.nickname.toLowerCase() === String(nickname).toLowerCase() && u.hwid === hwid);
    if (!user || !user.sessionToken || user.sessionToken !== String(sessionToken))
        return res.json({ success: false, message: "Tu sesión venció. Cerrá sesión y volvé a entrar." });
    if (user.status === 'banned') return res.json({ success: false, message: `BANEADO: ${publicBanReason(user)}` });
    if (db.blacklist.find(b => b.hwid === hwid || (mac && b.mac && b.mac === mac))) return res.json({ success: false, message: "PC BANEADA." });
    const steamId = steamValido(req.body.steamId) ? String(req.body.steamId) : '';
    if (steamBaneado(db, steamId)) return res.json({ success: false, message: "CUENTA DE STEAM BANEADA." });

    const nickLower = user.nickname.toLowerCase();
    const prev = activeProtections.get(nickLower);
    deleteProtection(nickLower);   // el token viejo deja de existir
    const newToken = crypto.randomBytes(16).toString('hex').toUpperCase();
    const challenge = crypto.randomBytes(16).toString('hex');
    addPlaytime(user);
    user.sessionToken = newToken; user.currentChallenge = challenge; user.prevChallenge = null; user.lastHeartbeat = Date.now();
    user.sesionCortada = false;   // reactivo con token nuevo: vuelve a valer
    if (steamId) user.steamIdLauncher = steamId;
    writeDB(db);
    setProtection(nickLower, {
        lastSeen: Date.now(), hwid, mac: user.mac, token: newToken, ip: cleanText(req.body.ip, 64) || (prev && prev.ip) || 'unknown',
        pubip: normIP(req.ip), pubip4: prev && prev.pubip4, verified: false, pendingChallenge: null, lastMathOk: 0,
        steam: steamId || (prev && prev.steam) || '',
        lver: cleanText(version, 20) || (prev && prev.lver) || '', exeHash: cleanExeHash(req.body.exeHash) || (prev && prev.exeHash) || ''
    });
    res.json({ success: true, sessionToken: newToken, challenge });
});

app.post('/api/heartbeat', (req, res) => {
    const { nickname, hwid, mac, responseToken, ip } = req.body;
    const lver = cleanText(req.body.version, 20);
    const exeHash = cleanExeHash(req.body.exeHash);
    if (!nickname || !hwid || !responseToken) return res.json({ success: false });
    notarHashLauncher(req.body.exeHash, nickname, req.body.version);
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === nickname.toLowerCase() && u.hwid === hwid);
    if (!user || user.status === 'banned') return res.json({ success: false });
    // Verificacion firmada con el sessionToken de la sesion (sin clave global).
    const tokOf = c => crypto.createHash('sha256').update(c + hwid + (user.sessionToken || '')).digest('hex');
    let graced = false;
    if (responseToken !== tokOf(user.currentChallenge)) {
        // Tolerancia a UNA respuesta perdida: si el latido anterior llego pero la
        // respuesta (con el desafio nuevo) no le llego al launcher (micro-corte,
        // tildada), el launcher vuelve a firmar con el desafio anterior. Antes eso
        // lo dejaba desincronizado para siempre -> 3 fallos -> se cerraba el juego.
        // Se acepta UNA sola vez y solo dentro de 60 s.
        if (user.prevChallenge && Date.now() - (user.prevChallengeAt || 0) < 60000 && responseToken === tokOf(user.prevChallenge)) graced = true;
        else return res.json({ success: false });
    }
    // Sesion cortada: hasta que el launcher reactive (renew-token) no se acepta nada.
    if (user.sesionCortada) return res.json({ success: false, sesionCortada: true, message: "SESION_INTERRUMPIDA" });
    {
        const nl = nickname.toLowerCase();
        const pp = activeProtections.get(nl);
        const hueco = pp ? Date.now() - (pp.lastSeen || 0) : 0;
        if (pp && pp.verified === true && pp.token === user.sessionToken && hueco > LATIDO_CORTE_MS && (pp.lastSeen || 0) > API_INICIO) {
            user.sesionCortada = true;
            deleteProtection(nl);   // el token del juego deja de servir: el modulo lo da por desprotegido
            pushDetection(db, user, {
                reason: 'LATIDO_INTERRUMPIDO', stage: 'runtime-file', banned: false, hwid, mac, ip: normIP(req.ip),
                fileName: 'Latidos interrumpidos', filePath: '-',
                evidence: `Detector: Latidos del launcher (API)\nEl launcher estuvo ${Math.round(hueco / 1000)} s sin latir con la proteccion activa (limite ${LATIDO_CORTE_MS / 1000} s).\n` +
                    `Causas posibles: launcher suspendido/congelado (para inyectar sin vigilancia) o corte de internet.\n` +
                    `Decision: SIN BAN. Se corto la sesion: tiene que cerrar el juego y reactivar con un token nuevo.`
            });
            writeDB(db);
            return res.json({ success: false, sesionCortada: true, message: "SESION_INTERRUMPIDA" });
        }
    }
    if (!user.mac && mac) user.mac = mac;
    const newChallenge = crypto.randomBytes(16).toString('hex');
    user.prevChallenge = graced ? null : user.currentChallenge; user.prevChallengeAt = Date.now();
    user.currentChallenge = newChallenge; user.lastHeartbeat = Date.now();
    addPlaytime(user);
    writeDB(db);
    const nickLower = nickname.toLowerCase();
    const existing = activeProtections.get(nickLower);
    if (existing) { if (existing.hwid && existing.hwid !== hwid) return res.json({ success: false }); setProtection(nickLower, { ...existing, lastSeen: Date.now(), verified: true, ip: ip || existing.ip, pubip: normIP(req.ip), lver: lver || existing.lver || '', exeHash: exeHash || existing.exeHash || '' }); }
    else setProtection(nickLower, { lastSeen: Date.now(), hwid, mac: user.mac, token: user.sessionToken || null, verified: true, ip: ip || 'unknown', pubip: normIP(req.ip), pendingChallenge: null, lastMathOk: 0, steam: steamValido(user.steamIdLauncher) ? String(user.steamIdLauncher) : '', lver, exeHash });
    // v6.5: se avisa al launcher si el plugin dejo un desafio forj_check sin
    // responder. El launcher SOLO escanea la memoria del juego en ese caso
    // (antes lo hacia cada segundo, haya o no desafio -> bajones de FPS).
    // Un desafio de mas de 2 minutos se da por vencido para no escanear
    // eternamente si el cliente nunca recibio el texto.
    const prot = activeProtections.get(nickLower);
    const pc = prot && prot.pendingChallenge;
    const challengePending = !!(pc && (!pc.issuedAt || Date.now() - pc.issuedAt < 120000));
    // Captura de pantalla: en promedio cada SHOT_INTERVALO_MS, en un momento
    // variable (no un reloj fijo que el cheat pueda prever).
    let screenshotRequest = false, screenshotFull = false, screenshotScreen = false;
    if (prot) {
        if (prot.manualShot) {
            // Captura pedida a mano por el staff: SIEMPRE, sin importar el toggle.
            screenshotRequest = true;
            screenshotFull = prot.manualShot === 'f';     // escritorio (BitBlt)
            screenshotScreen = prot.manualShot === 's';   // pantalla completa (DXGI)
            setProtection(nickLower, { ...prot, manualShot: null, lastShotReq: Date.now() });
        } else if (db.config.autoScreenshots !== false) {
            const ultimo = prot.lastShotReq || 0;
            const vencido = Date.now() - ultimo > SHOT_INTERVALO_MS;
            if (vencido && Math.random() < 0.34) {
                screenshotRequest = true;          // automatica = ventana del juego
                setProtection(nickLower, { ...prot, lastShotReq: Date.now() });
            }
        }
    }
    // Launcher mas viejo que la version minima del panel: el launcher (1.0.1+)
    // cierra el juego y muestra el motivo. El latido sigue OK para que no diga
    // "conexion perdida" (que no es el motivo real).
    const outdated = !!(lver && launcherViejo(db, lver));
    // Scrim en servidor propio hoy: el launcher dice si su CS esta conectado ahi.
    const watch = watchIndex.get(nickLower);
    if (watch && req.body.watchOk === true && String(req.body.watchServer || '').toLowerCase() === watch.addr) noteLauncherSeen(watch.id, nickLower);
    res.json({ success: true, challenge: newChallenge, challengePending, screenshotRequest, screenshotFull, screenshotScreen,
        watchServer: watch ? watch.addr : '',
        // servidor que pidio el desafio: el launcher comprueba que SU juego este
        // conectado a ESE (busca esa direccion exacta en la memoria del CS)
        challengeServer: challengePending ? (pc.server || '') : '',
        ...(outdated ? { launcherOutdated: true, outdatedMsg: launcherViejoMsg(db, lver) } : {}) });
});

// Toma los campos estructurados que manda el launcher v8.1 (fileName, filePath,
// fileHash, word). Si llegan vacios (launcher viejo) los saca de 'details'.
function camposDeteccion(body) {
    const d = String(body.details || "");
    const g = re => { const m = d.match(re); return m ? m[1].trim() : ""; };
    const hashOk = h => /^[0-9a-fA-F]{8,64}$/.test(String(h || '').trim()) ? String(h).trim().toLowerCase() : '';
    return {
        fileName: cleanText(body.fileName, 160) || g(/Archivo(?: modificado)?:\s*([^|]+?)(?:\s*\||$)/i) || g(/DLL no autorizada:\s*([^|]+?)(?:\s*\||$)/i),
        filePath: cleanText(body.filePath, 400) || g(/Ubicacion:\s*([^|]+?)(?:\s*\||$)/i),
        fileHash: hashOk(body.fileHash) || hashOk(g(/SHA256:\s*([0-9a-fA-F]{8,64})/)),
        word: cleanText(body.word, 60) || g(/Palabra:\s*([^|]+?)(?:\s*\||$)/i),
    };
}
const STAGES_VALIDOS = ['pre', 'runtime-file', 'runtime-inject', 'runtime-memory'];

app.post('/api/auto-ban', (req, res) => {
    const { nickname, hwid, mac, reason, details, sessionToken, evidence } = req.body;
    const ip = req.ip || 'unknown';              // IP real, no la que manda el cliente
    const ipLocal = cleanText(req.body.ip, 64);  // la que reporta el launcher (puede ser LAN/VPN)
    const campos = camposDeteccion(req.body);
    if (!nickname || !hwid || !sessionToken) return res.json({ success: false });
    const db = readDB();
    const now = Date.now();
    // FIX CRITICO: antes cualquiera podia banear a cualquier jugador sabiendo su
    // nick y HWID. Ahora el reporte tiene que venir firmado con el token de la
    // sesion activa de ESE jugador (solo lo tiene su propio launcher).
    const userIndex = db.users.findIndex(u => u.nickname === nickname && u.hwid === hwid && u.sessionToken && u.sessionToken === sessionToken);
    if (userIndex === -1) return res.json({ success: false });
    // IDEMPOTENCIA: si este reporte ya se proceso (reenvio tras un corte de red),
    // se confirma sin volver a banear ni notificar de nuevo.
    const reportId = cleanText(req.body.reportId, 32);
    if (reportId && (db.users[userIndex].detections || []).some(d => d.reportId === reportId))
        return res.json({ success: true, duplicate: true });
    // FALSO POSITIVO CONOCIDO: el launcher detectandose a si mismo. Si el
    // archivo "detectado" tiene el MISMO SHA-256 que el .exe del launcher de
    // esta sesion (o que un launcher aprobado en el panel), no se banea: se
    // registra en el historial para revisar. Cubre los launchers ya
    // distribuidos con el bug del Watchdog (renombrados a Forjarex-AC.exe, etc.).
    {
        const prot = activeProtections.get(String(nickname).toLowerCase());
        const exeSesion = cleanExeHash(prot && prot.exeHash) || cleanExeHash(req.body.exeHash);
        const h = cleanExeHash(campos.fileHash);
        const esLauncher = !!h && (h === exeSesion || (db.config.launcherHashes || []).some(x => x.hash === h));
        if (esLauncher) {
            pushDetection(db, db.users[userIndex], {
                hwid, mac, ip, ipLocal, reportId, reason: 'AUTODETECCION_LAUNCHER:' + cleanText(reason, 60),
                ...campos,
                evidence: evidence || '', stage: 'runtime-file', banned: false
            });
            writeDB(db);
            return res.json({ success: true, ignored: 'launcher_propio' });
        }
    }
    // MODO PRUEBA (lo activa el owner por cuenta): la deteccion se registra en
    // el historial para verificar que funciona, pero NO banea, no notifica y
    // no mete el HWID en la lista negra.
    if (db.users[userIndex].acTestMode === true) {
        pushDetection(db, db.users[userIndex], {
            hwid, mac, ip, ipLocal, reportId, reason: 'PRUEBA:' + cleanText(reason, 60),
            ...campos,
            evidence: evidence || '', stage: 'test', banned: false
        });
        writeDB(db);
        return res.json({ success: true, testMode: true });
    }
    if (userIndex !== -1) { db.users[userIndex].status = 'banned'; db.users[userIndex].banReason = reason; db.users[userIndex].banDetails = details || ""; db.users[userIndex].banEvidence = cleanText(evidence, 4000); db.users[userIndex].banDate = now; db.users[userIndex].banType = 'auto'; createNotification(db, nickname, "Has sido BANEADO", `${PUBLIC_CHEAT_REASON}. No podés entrar a los servidores. Podés pedir el desbaneo en /desban`, "danger"); }
    db.bans.push({ nickname, hwid, mac: mac || "", reason: cleanText(reason, 80), details: cleanText(details, 800), fileName: campos.fileName, filePath: campos.filePath, fileHash: campos.fileHash, word: campos.word, ip, ipLocal, date: now });
    if (reason && (reason.toUpperCase().includes("INYECCION") || reason.toUpperCase().includes("CHEAT"))) {
        if (!db.blacklist.find(b => b.hwid === hwid)) db.blacklist.push({ hwid, mac: mac || "", reason: cleanText(reason + ": " + (details || ""), 300), date: now });
        const sidBan = steamDeUsuario(db.users[userIndex]);
        if (sidBan && !db.blacklist.find(b => b.steamId === sidBan)) db.blacklist.push({ steamId: sidBan, hwid: "", reason: cleanText("Steam de " + nickname + " (" + reason + ")", 300), date: now });
    }
    // Historial de detecciones (etapa 2 = ban in-game) con TODOS los datos:
    // archivo, ruta, SHA256, palabra y la evidencia completa del launcher.
    pushDetection(db, db.users[userIndex], {
        hwid, mac, ip, ipLocal, reportId, reason,
        ...campos,
        evidence: evidence || "",
        stage: STAGES_VALIDOS.includes(req.body.stage) ? req.body.stage : 'runtime-inject',
        banned: true
    });
    writeDB(db);
    deleteProtection(nickname.toLowerCase());
    res.json({ success: true });
});

// REPORTE DE ARCHIVO DETECTADO (etapa 1 / rescan). NO BANEA: solo deja
// constancia en el historial del jugador para que el staff lo revise.
// Igual que auto-ban, exige el sessionToken de la sesion activa de ESE jugador
// (asi nadie puede inflar el historial de otra cuenta). Guarda hash+ubicacion.
app.post('/api/integrity/report-file', (req, res) => {
    const { nickname, hwid, mac, sessionToken, reason, stage, evidence } = req.body;
    if (!nickname || !hwid || !sessionToken) return res.json({ success: false });
    const campos = camposDeteccion(req.body);
    if (!campos.fileName) campos.fileName = '(sin archivo)';
    const db = readDB();
    const user = db.users.find(u => u.nickname === nickname && u.hwid === hwid && u.sessionToken && u.sessionToken === sessionToken);
    if (!user) return res.json({ success: false });
    const reportId = cleanText(req.body.reportId, 32);
    if (reportId && (user.detections || []).some(d => d.reportId === reportId))
        return res.json({ success: true, duplicate: true });
    pushDetection(db, user, {
        hwid, mac, reportId,
        ip: req.ip || 'unknown',
        ipLocal: cleanText(req.body.ip, 64),
        ...campos,
        evidence: evidence || '',
        reason: reason || 'ARCHIVO_NO_AUTORIZADO',
        stage: STAGES_VALIDOS.includes(stage) ? stage : 'pre',
        banned: false
    });
    writeDB(db);
    res.json({ success: true });
});

// Desconexion del jugador: suma playtime y libera la proteccion activa.
// RECEPCION DE CAPTURA. Autenticada igual que report-file: nick + hwid +
// sessionToken de la sesion activa de ESE jugador. Guarda el JPEG en la
// carpeta privada del jugador. No toca la base de datos.
app.post('/api/integrity/screenshot', (req, res) => {
    const { nickname, hwid, sessionToken, image } = req.body;
    if (!nickname || !hwid || !sessionToken || !image) return res.json({ success: false });
    const db = peekJsonFile(DB_FILE, getDefaultDB());
    const user = (db.users || []).find(u => u.nickname === nickname && u.hwid === hwid && u.sessionToken && u.sessionToken === sessionToken);
    if (!user || user.status === 'banned') return res.json({ success: false });
    let buf;
    try { buf = Buffer.from(String(image), 'base64'); } catch (e) { return res.json({ success: false }); }
    // Tiene que ser un JPEG de verdad y de tamano razonable.
    if (!buf || buf.length < 1024 || buf.length > 4 * 1024 * 1024) return res.json({ success: false });
    if (!(buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF)) return res.json({ success: false });
    const modo = ['w', 'f', 's'].includes(req.body.mode) ? req.body.mode : 'w';
    const dir = carpetaJugador(user.nickname);
    try { fs.mkdirSync(dir, { recursive: true }); } catch (e) {}
    const name = Date.now().toString().padStart(13, '0') + '_' + crypto.randomBytes(4).toString('hex') + '_' + modo + '.jpg';
    try { fs.writeFileSync(path.join(dir, name), buf); } catch (e) { return res.json({ success: false }); }
    limpiarCapturasViejas(dir);
    res.json({ success: true });
});

app.post('/api/player/disconnect', (req, res) => {
    const { nickname, hwid, sessionToken, playtimeSeconds } = req.body;
    if (!nickname || !hwid) return res.json({ success: false });
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(nickname).toLowerCase() && u.hwid === hwid);
    // Solo el propio launcher (con su token de sesion) puede cerrar su sesion.
    // Antes cualquiera con nick+HWID tiraba la proteccion de otro jugador.
    if (!user || !sessionToken || user.sessionToken !== sessionToken) return res.json({ success: false });
    // Cerro el launcher hasta 2 min despues de una senal de revision (las que
    // NO cierran el juego): puede estar escapando de la revision.
    const recientes = (user.detections || []).filter(d => !d.banned && Date.now() - d.date < 2 * 60 * 1000 &&
        RIESGO_PESOS[d.reason] && !['ARCHIVO_NO_AUTORIZADO', 'DESCONEXION_TRAS_DETECCION', 'CUENTA_COMPARTE_PC', 'CUENTA_BANEADA_MISMA_PC', 'LATIDO_INTERRUMPIDO', 'LAUNCHER_CONGELADO', 'HILO_CONTROL_CONGELADO', 'DEBUGGER_TIMING_LENTO', 'HL_ABIERTO_SIN_VIGILANCIA'].includes(d.reason));
    if (recientes.length) pushDetection(db, user, {
        reason: 'DESCONEXION_TRAS_DETECCION', stage: 'runtime-file', banned: false, hwid, ip: normIP(req.ip),
        fileName: 'Cerró el launcher tras una detección', filePath: '-',
        evidence: `Detector: Cierre del launcher (API)\nSe cerro ${Math.round((Date.now() - recientes[recientes.length - 1].date) / 1000)} s despues de: ` +
            recientes.map(d => d.reason).join(', ') + `\nDecision: SIN BAN (suma al riesgo)`
    });
    // El tiempo ya se fue sumando con los latidos: aca solo se cierra el tramo final.
    void playtimeSeconds;
    addPlaytime(user);
    user.lastPlaytimeAt = 0;
    user.lastHeartbeat = Date.now();
    writeDB(db);
    deleteProtection(user.nickname.toLowerCase());
    res.json({ success: true });
});
// ============ WEB AUTH ============
app.post('/api/web/login', (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.json({ success: false, message: "Datos incompletos." });
    const clientIP = req.ip || 'unknown';
    if (!checkRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados intentos." });
    const db = readDB();
    const user = db.users.find(u => u.email === String(email).toLowerCase());
    if (!user) { recordFailedAttempt(clientIP); return res.json({ success: false, message: "Email o contraseña incorrectos." }); }
    if (!/^\d{4,20}$/.test(password)) return res.json({ success: false, message: "Contraseña solo números." });
    if (isAccountLocked(user.nickname)) return res.json({ success: false, message: "Cuenta bloqueada temporalmente por intentos fallidos. Probá en 15 minutos." });
    const passwordHash = hashPassword(password, user.salt);
    if (!hashIgual(passwordHash, user.passwordHash)) { recordFailedAttempt(clientIP); recordAccountFail(user.nickname); return res.json({ success: false, message: "Email o contraseña incorrectos." }); }
    clearAttempts(clientIP);
    clearAccountFails(user.nickname);
    const token = crypto.randomBytes(24).toString('hex');
    webSessions.set(token, { nickname: user.nickname, role: user.role, ip: clientIP, expires: Date.now() + 30 * 24 * 60 * 60 * 1000 });
    saveSessions();
    res.json({ success: true, token, user: { nickname: user.nickname, email: user.email, role: user.role, status: user.status, totalPlaytime: user.totalPlaytime || 0, registeredAt: user.registeredAt, avatar: avatarOf(user), nickColor: getEffectiveColor(user) } });
});
app.get('/api/web/check-session', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false });
    const db = readDB();
    const user = db.users.find(u => u.nickname === session.nickname);
    if (!user) return res.json({ success: false });
    res.json({ success: true, user: { nickname: user.nickname, email: user.email, role: user.role, status: user.status, avatar: avatarOf(user), nickColor: getEffectiveColor(user) } });
});
app.get('/api/web/captcha', (req, res) => {
    const ip = req.ip || 'unknown';
    const num1 = Math.floor(Math.random() * 10) + 1;
    const num2 = Math.floor(Math.random() * 10) + 1;
    captchaStore.set(ip, { expected: num1 + num2, expires: Date.now() + CAPTCHA_TTL });
    res.json({ question: `${num1} + ${num2} = ?` });
});
// Registro web: crea la cuenta con HWID PENDIENTE. Se vincula la PC la
// primera vez que el usuario inicia sesion desde el launcher.
app.post('/api/web/register', (req, res) => {
    const { nickname, email, password, securityQuestions, captchaAnswer } = req.body;
    const clientIP = req.ip || 'unknown';
    if (!checkRegisterRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados registros." });
    if (!nickname || !email || !password) return res.json({ success: false, message: "Datos incompletos." });
    if (!/^\d{4,20}$/.test(password)) return res.json({ success: false, message: "Contraseña solo números." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json({ success: false, message: "Email inválido." });
    if (isDisposableEmail(email)) return res.json({ success: false, message: "Emails desechables no permitidos." });
    if (!NICK_RE.test(nickname)) return res.json({ success: false, message: "Nickname inválido: 3-20 caracteres (letras, números, _ - . [ ])." });
    const cap = captchaStore.get(clientIP);
    if (!cap || cap.expires < Date.now()) return res.json({ success: false, message: "Captcha expirado." });
    if (parseInt(captchaAnswer) !== cap.expected) { recordRegisterAttempt(clientIP); return res.json({ success: false, message: "Captcha incorrecto." }); }
    captchaStore.delete(clientIP);
    if (!Array.isArray(securityQuestions) || securityQuestions.length < 2) return res.json({ success: false, message: "2 preguntas de seguridad requeridas." });
    for (const q of securityQuestions) {
        if (!SECURITY_QUESTIONS.includes(q.question) || !q.answer || String(q.answer).trim().length < 2) return res.json({ success: false, message: "Respuesta inválida." });
    }
    const db = readDB();
    if (db.users.find(u => u.nickname.toLowerCase() === nickname.toLowerCase())) return res.json({ success: false, message: "Nickname ya existe." });
    if (db.users.find(u => u.email === email.toLowerCase())) return res.json({ success: false, message: "Email ya registrado." });
    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = hashPassword(password, salt);
    const hashedQuestions = securityQuestions.map(q => ({ question: q.question, answerHash: hashAnswer(q.answer, salt) }));
    const newUser = { nickname, hwid: "PENDIENTE_" + crypto.randomBytes(8).toString('hex'), mac: "", pcLinked: false, email: email.toLowerCase(), passwordHash, salt, ip: clientIP, role: 'player', status: 'active', banReason: "", banDetails: "", banDate: null, lastHeartbeat: 0, currentChallenge: "", sessionToken: "", registeredAt: Date.now(), totalPlaytime: 0, webRegistered: true, avatar: null, nickColor: PLAYER_COLORS[0], securityQuestions: hashedQuestions, badges: [], profileComments: [], likes: [], followers: [], following: [], coins: 0, coinHistory: [], inventory: [], equipped: {}, wallPosts: [], highlights: [] };
    addCoins(newUser, ECONOMY.welcome, 'Regalo de bienvenida');
    db.users.push(newUser);
    pushActivity(db, 'nuevo', `🆕 ${nickname} se unió a FORJAREX`, nickname);
    createNotification(db, nickname, "¡Bienvenido a FORJAREX!", "Cuenta creada. Inicia sesión desde el launcher para vincular tu PC.", "success");
    writeDB(db);
    recordRegisterAttempt(clientIP);
    res.json({ success: true, message: "Cuenta creada. Vincula tu PC iniciando sesión en el launcher." });
});
app.get('/api/web/me', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "No autorizado." });
    const db = readDB();
    const user = db.users.find(u => u.nickname === session.nickname);
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    if (checkAchievements(db, user)) writeDB(db);
    const unreadNotifs = (db.notifications || []).filter(n => n.nickname === session.nickname.toLowerCase() && !n.read).length;
    res.json({ success: true, user: { nickname: user.nickname, email: user.email, role: user.role, status: user.status, totalPlaytime: user.totalPlaytime || 0, registeredAt: user.registeredAt, banReason: user.status === 'banned' ? publicBanReason(user) : '', pcLinked: user.pcLinked === true, unreadNotifications: unreadNotifs, avatar: avatarOf(user), avatarCustom: !!user.avatar, defaultAvatar: defaultAvatarIndex(user), nickColor: getEffectiveColor(user), securityQuestions: (user.securityQuestions || []).map(q => ({ question: q.question })), badges: getBadgesForUser(user), likes: (user.likes || []).length, followers: (user.followers || []).length, following: (user.following || []).length, coins: user.coins || 0, cx: getCx(user) } });
});
app.post('/api/web/logout', (req, res) => {
    const token = req.headers['authorization']?.replace('Bearer ', '');
    if (token) { webSessions.delete(token); saveSessions(); }
    res.json({ success: true });
});
app.post('/api/web/recover/get-questions', (req, res) => {
    const { email } = req.body;
    if (!email) return res.json({ success: false, message: "Email requerido." });
    const db = readDB();
    const user = db.users.find(u => u.email === email.toLowerCase());
    if (!user) return res.json({ success: false, message: "Email no registrado." });
    if (user.role === 'admin' || user.role === 'owner') return res.json({ success: false, message: "Las cuentas de staff no se recuperan por acá. Pedíselo al Desarrollador." });
    if (!user.securityQuestions || user.securityQuestions.length === 0) return res.json({ success: false, message: "Sin preguntas configuradas. Configúralas en tu panel tras iniciar sesión." });
    res.json({ success: true, questions: user.securityQuestions.map(q => q.question) });
});
app.post('/api/web/recover/reset', (req, res) => {
    const { email, answers, newPassword } = req.body;
    if (!email || !Array.isArray(answers) || !newPassword) return res.json({ success: false, message: "Datos incompletos." });
    if (!/^\d{4,20}$/.test(newPassword)) return res.json({ success: false, message: "Contraseña solo números." });
    // Antes no tenia limite: se podian probar respuestas sin parar.
    const clientIP = req.ip || 'unknown';
    if (!checkRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados intentos. Probá más tarde." });
    const db = readDB();
    const user = db.users.find(u => u.email === String(email).toLowerCase());
    if (!user) { recordFailedAttempt(clientIP); return res.json({ success: false, message: "Email no registrado." }); }
    if (user.role === 'admin' || user.role === 'owner') return res.json({ success: false, message: "Las cuentas de staff no se recuperan por acá. Pedíselo al Desarrollador." });
    if (isAccountLocked('recover:' + user.nickname)) return res.json({ success: false, message: "Recuperación bloqueada temporalmente por intentos fallidos. Probá en 15 minutos." });
    if (!user.securityQuestions || user.securityQuestions.length === 0) return res.json({ success: false, message: "Sin preguntas." });
    for (let i = 0; i < user.securityQuestions.length; i++) {
        const expected = hashAnswer(String(answers[i] || ''), user.salt);
        if (!hashIgual(expected, user.securityQuestions[i].answerHash)) {
            recordFailedAttempt(clientIP); recordAccountFail('recover:' + user.nickname);
            return res.json({ success: false, message: "Alguna respuesta es incorrecta." });
        }
    }
    clearAccountFails('recover:' + user.nickname);
    user.passwordHash = hashPassword(newPassword, user.salt);
    writeDB(db);
    killWebSessions(user.nickname);
    res.json({ success: true, message: "Contraseña actualizada." });
});
app.post('/api/web/update-profile', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "No autorizado." });
    const { avatar, nickColor, securityQuestions } = req.body;
    const db = readDB();
    const user = db.users.find(u => u.nickname === session.nickname);
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    if (avatar !== undefined) {
        // Antes bastaba con empezar con 'data:image/' y se podia inyectar HTML
        // en el atributo src. Ahora tiene que ser una imagen base64 valida.
        if (avatar && !isValidImage(avatar)) return res.json({ success: false, message: "Avatar inválido (PNG, JPG, GIF o WEBP de hasta 2MB)." });
        user.avatar = avatar || null;
    }
    if (req.body.defaultAvatar !== undefined) {
        const n = Number(req.body.defaultAvatar);
        if (!Number.isInteger(n) || n < 1 || n > OPERATOR_COUNT) return res.json({ success: false, message: "Avatar inválido." });
        user.defaultAvatar = n;
    }
    if (nickColor !== undefined) {
        if (user.role === 'admin') user.nickColor = ADMIN_COLOR;
        else if (user.role === 'player') { if (!PLAYER_COLORS.includes(nickColor)) return res.json({ success: false, message: "Solo azul o rojo." }); user.nickColor = nickColor; }
        else if (user.role === 'owner') { if (!/^#[0-9A-Fa-f]{6}$/.test(nickColor)) return res.json({ success: false, message: "Color inválido." }); user.nickColor = nickColor; }
    }
    if (Array.isArray(securityQuestions)) {
        if (securityQuestions.length < 2) return res.json({ success: false, message: "Mínimo 2 preguntas." });
        for (const q of securityQuestions) { if (!SECURITY_QUESTIONS.includes(q.question) || !q.answer || String(q.answer).trim().length < 2) return res.json({ success: false, message: "Respuesta inválida." }); }
        user.securityQuestions = securityQuestions.map(q => ({ question: q.question, answerHash: hashAnswer(q.answer, user.salt) }));
    }
    writeDB(db);
    res.json({ success: true, avatar: avatarOf(user), avatarCustom: !!user.avatar, nickColor: getEffectiveColor(user) });
});
app.get('/api/web/notifications', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, notifications: [] });
    const db = readDB();
    const pend = pendingInvitesOf(session.nickname);
    const isPend = a => !!a && pend.some(p => p.kind === a.kind && p.id === a.id);
    const notifs = (db.notifications || []).filter(n => n.nickname === session.nickname.toLowerCase()).sort((a, b) => b.date - a.date)
        .map(n => n.action ? { ...n, actionPending: isPend(n.action) } : n);
    res.json({ success: true, notifications: notifs, invites: pend });
});
app.post('/api/web/notifications/read', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false });
    const db = readDB();
    if (db.notifications) db.notifications.forEach(n => { if (n.nickname === session.nickname.toLowerCase()) n.read = true; });
    writeDB(db);
    res.json({ success: true });
});

// ============ FOLLOWERS / SIGUIENDO ============
app.post('/api/users/:nick/follow', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!target || !me) return res.json({ success: false, message: "Usuario no encontrado." });
    if (target.nickname === me.nickname) return res.json({ success: false, message: "No puedes seguirte a ti mismo." });
    if (!Array.isArray(me.following)) me.following = [];
    if (!Array.isArray(target.followers)) target.followers = [];
    const idx = me.following.indexOf(target.nickname);
    let following;
    if (idx === -1) { me.following.push(target.nickname); target.followers.push(me.nickname); following = true; createNotification(db, target.nickname, "Nuevo seguidor", `${me.nickname} te ha empezado a seguir`, "info"); }
    else { me.following.splice(idx, 1); target.followers = target.followers.filter(n => n !== me.nickname); following = false; }
    writeDB(db);
    res.json({ success: true, following, followersTotal: target.followers.length });
});

// ============ PUBLIC PROFILE ============
// ============================================================
//  BUSCADOR DE JUGADORES (sugerencias mientras se escribe + lista)
//  (va ANTES de /api/users/:nick, si no "search" se toma como un nick)
//  ?q= texto (vacio = los de mas nivel) · ?limit= hasta 40
// ============================================================
app.get('/api/users/search', (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase().slice(0, 20);
    const limit = Math.min(40, Math.max(1, parseInt(req.query.limit) || 8));
    if (!rateLimitOk('search:' + normIP(req.ip), 120, 60000)) return res.json({ success: false, message: 'Muchas búsquedas, esperá un momento.' });
    const db = peekDB();
    const teams = peekJsonFile(TEAMS_FILE, { teams: [] }).teams || [];
    let list = db.users.filter(u => u.nickname);
    if (q) {
        // primero los que EMPIEZAN con el texto, despues los que lo contienen
        list = list.filter(u => u.nickname.toLowerCase().includes(q))
            .sort((a, b) => (b.nickname.toLowerCase().startsWith(q) - a.nickname.toLowerCase().startsWith(q)) || a.nickname.length - b.nickname.length || a.nickname.localeCompare(b.nickname));
    } else list = list.slice().sort((a, b) => xpOf(b) - xpOf(a));
    const out = list.slice(0, limit).map(u => {
        const t = teams.find(x => (x.members || []).includes(u.nickname));
        const st = u.stats || {};
        return { nickname: u.nickname, avatar: avatarOf(u), color: getEffectiveColor(u), cx: getCx(u), lvl: lvlOf(u), role: u.role, banned: u.status === 'banned',
            team: t ? { id: t.id, tag: t.tag, name: t.name, color: t.color } : null, kills: st.kills || 0, kd: Math.round(((st.kills || 0) / Math.max(st.deaths || 0, 1)) * 100) / 100,
            online: !!(activeProtections.get(u.nickname.toLowerCase()) && Date.now() - activeProtections.get(u.nickname.toLowerCase()).lastSeen < 30000) };
    });
    res.json({ success: true, total: list.length, users: out });
});
app.get('/api/users/:nick', (req, res) => {
    const db = readDB();
    const forum = readForum();
    const user = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    const lastThreads = (forum.threads || []).filter(t => t.author.toLowerCase() === user.nickname.toLowerCase()).sort((a, b) => b.date - a.date).slice(0, 5).map(t => ({ id: t.id, title: t.title, date: t.date, category: t.category, replies: (t.replies || []).length }));
    const lastReplies = [];
    (forum.threads || []).forEach(t => { (t.replies || []).forEach(r => { if (r.author.toLowerCase() === user.nickname.toLowerCase()) lastReplies.push({ threadId: t.id, threadTitle: t.title, content: r.content, date: r.date }); }); });
    lastReplies.sort((a, b) => b.date - a.date);
    const comments = (user.profileComments || []).sort((a, b) => b.date - a.date);
    const followersList = (user.followers || []).map(n => { const u = db.users.find(x => x.nickname === n); return { nickname: n, avatar: avatarOf(u), color: getEffectiveColor(u), role: u?.role || 'player' }; });
    const followingList = (user.following || []).map(n => { const u = db.users.find(x => x.nickname === n); return { nickname: n, avatar: avatarOf(u), color: getEffectiveColor(u), role: u?.role || 'player' }; });

    const myTeams = readTeams().teams.filter(t => t.owner === user.nickname).map(t => ({ id: t.id, name: t.name, color: t.color, role: 'Dueño' }));
    const inTeams = readTeams().teams.filter(t => t.members.includes(user.nickname) && t.owner !== user.nickname).map(t => ({ id: t.id, name: t.name, color: t.color, role: 'Miembro' }));
    const myServers = readServers().servers.filter(s => s.owner === user.nickname).map(s => ({ id: s.id, name: s.name, color: s.color, role: 'Dueño' }));

    res.json({
        success: true,
        user: {
            nickname: user.nickname, role: user.role, avatar: avatarOf(user), nickColor: getEffectiveColor(user),
            registeredAt: user.registeredAt, totalPlaytime: user.totalPlaytime || 0, status: user.status,
            // Última vez conectado = último latido del launcher que recibió la API
            lastSeen: (() => { const pr = activeProtections.get(user.nickname.toLowerCase()); return Math.max(user.lastHeartbeat || 0, (pr && pr.lastSeen) || 0) || null; })(),
            online: (() => { const pr = activeProtections.get(user.nickname.toLowerCase()); return !!(pr && Date.now() - (pr.lastSeen || 0) < 30000); })(),
            banReason: user.status === 'banned' ? publicBanReason(user) : '', banDate: user.status === 'banned' ? (user.banDate || null) : null,
            likes: (user.likes || []).length, badges: getBadgesForUser(user), followers: followersList, following: followingList,
            teams: [...myTeams, ...inTeams], servers: myServers,
            cx: getCx(user), coins: user.coins || 0,
            wall: (user.wallPosts || []).slice().sort((a, b) => b.date - a.date),
            highlights: user.highlights || [],
            steam: user.steamId ? { id: user.steamId, name: user.steamName || null, url: 'https://steamcommunity.com/profiles/' + user.steamId } : null,
            favorites: user.favorites || { maps: [], weapons: [], role: '', side: '' },
            stats: statsView(user),
            level: levelInfo(user), streak: streakView(user), elo: peloView(user, true),
            seasonTitles: (user.seasonTitles || []).slice().reverse().slice(0, 12),
            achievements: achievementsView(user)
        },
        lastThreads, lastReplies: lastReplies.slice(0, 5), comments
    });
});
app.post('/api/users/:nick/like', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión para dar like." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    if (target.nickname === session.nickname) return res.json({ success: false, message: "No puedes darte like." });
    if (!Array.isArray(target.likes)) target.likes = [];
    const idx = target.likes.indexOf(session.nickname);
    let liked;
    if (idx === -1) { target.likes.push(session.nickname); liked = true; }
    else { target.likes.splice(idx, 1); liked = false; }
    writeDB(db);
    res.json({ success: true, liked, total: target.likes.length });
});
app.post('/api/users/:nick/comment', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión para comentar." });
    const { content } = req.body;
    if (!content || content.trim().length < 2) return res.json({ success: false, message: "Comentario muy corto." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    if (!Array.isArray(target.profileComments)) target.profileComments = [];
    target.profileComments.push({ id: crypto.randomBytes(6).toString('hex'), author: session.nickname, content: content.trim().slice(0, 300), date: Date.now() });
    if (target.nickname !== session.nickname) {
        bumpQuest(db.users.find(u => u.nickname === session.nickname), 'comment');
        createNotification(db, target.nickname, "💭 Nuevo comentario", `${session.nickname} comentó en tu perfil.`, "info");
    }
    notifyMentions(db, content, session.nickname, `en el perfil de ${target.nickname}`);
    writeDB(db);
    res.json({ success: true });
});

// ============ BADGES ============
app.get('/api/badges', (req, res) => { res.json(readBadges().badges); });
app.post('/api/badges', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador crea insignias." });
    const { name, icon, color, desc, scope } = req.body;
    if (!name || !icon || !/^#[0-9A-Fa-f]{6}$/.test(color) || !['user','team','server'].includes(scope)) return res.json({ success: false });
    const data = readBadges();
    const id = 'badge_' + crypto.randomBytes(4).toString('hex');
    data.badges.push({ id, name, icon, color, desc: desc || '', scope });
    writeBadges(data);
    res.json({ success: true, id });
});
app.delete('/api/badges/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador." });
    const data = readBadges();
    const idx = data.badges.findIndex(b => b.id === req.params.id);
    if (idx === -1) return res.json({ success: false });
    data.badges.splice(idx, 1); writeBadges(data);
    const db = readDB(); db.users.forEach(u => { if (Array.isArray(u.badges)) u.badges = u.badges.filter(b => b !== req.params.id); }); writeDB(db);
    const teams = readTeams(); teams.teams.forEach(t => { if (Array.isArray(t.badges)) t.badges = t.badges.filter(b => b !== req.params.id); }); writeTeams(teams);
    const servers = readServers(); servers.servers.forEach(s => { if (Array.isArray(s.badges)) s.badges = s.badges.filter(b => b !== req.params.id); }); writeServers(servers);
    res.json({ success: true });
});
app.post('/api/users/:nick/badge', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador." });
    const { badgeId, action } = req.body;
    const badges = readBadges(); const badge = badges.badges.find(b => b.id === badgeId);
    if (!badge || badge.scope !== 'user') return res.json({ success: false });
    const db = readDB(); const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!target) return res.json({ success: false });
    if (!Array.isArray(target.badges)) target.badges = [];
    if (action === 'add') { if (!target.badges.includes(badgeId)) target.badges.push(badgeId); createNotification(db, target.nickname, "¡Nueva insignia!", `Has recibido: ${badge.icon} ${badge.name}`, "success"); }
    else { target.badges = target.badges.filter(b => b !== badgeId); }
    writeDB(db);
    res.json({ success: true, badges: getBadgesForUser(target) });
});

// ============ FORO ============
app.get('/api/forum/threads', (req, res) => {
    const forum = readForum();
    const db = readDB();
    const { category } = req.query;
    let threads = forum.threads || [];
    if (category) threads = threads.filter(t => t.category === category);
    const threadsWithAuthor = threads.map(t => {
        const author = db.users.find(u => u.nickname === t.author);
        return { id: t.id, title: t.title, author: t.author, authorAvatar: avatarOf(author), authorColor: getEffectiveColor(author), authorRole: author?.role || 'player', authorCx: getCx(author), authorLvl: author ? lvlOf(author) : null, category: t.category, replies: (t.replies || []).length, date: t.date, pinned: t.pinned || false, locked: t.locked || false, views: t.views || 0, likes: (t.likes || []).length, useful: !!t.useful };
    });
    res.json(threadsWithAuthor.sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || b.date - a.date));
});
app.get('/api/forum/announcements', (req, res) => {
    const forum = readForum();
    const db = readDB();
    const announcements = (forum.threads || []).filter(t => t.category === 'anuncios').sort((a, b) => b.date - a.date).slice(0, 5).map(t => {
        const author = db.users.find(u => u.nickname === t.author);
        return { id: t.id, title: t.title, author: t.author, authorAvatar: avatarOf(author), authorColor: getEffectiveColor(author), authorRole: author?.role || 'player', date: t.date, replies: (t.replies || []).length };
    });
    res.json(announcements);
});
app.get('/api/forum/thread/:id', (req, res) => {
    const forum = readForum();
    const db = readDB();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    thread.views = (thread.views || 0) + 1;
    writeForum(forum);
    const author = db.users.find(u => u.nickname === thread.author);
    const repliesWithAuthor = (thread.replies || []).map(r => {
        const replyAuthor = db.users.find(u => u.nickname === r.author);
        return { ...r, authorAvatar: avatarOf(replyAuthor), authorColor: getEffectiveColor(replyAuthor), authorRole: replyAuthor?.role || 'player', authorCx: getCx(replyAuthor), authorLvl: replyAuthor ? lvlOf(replyAuthor) : null };
    });
    const viewer = getUserFromToken(req);
    const { likes, rewardedLikes, ...pub } = thread;
    res.json({ success: true, thread: { ...pub, likes: (likes || []).length, likedByMe: !!(viewer && (likes || []).includes(viewer.nickname)), useful: !!thread.useful, authorAvatar: avatarOf(author), authorColor: getEffectiveColor(author), authorRole: author?.role || 'player', authorCx: getCx(author), authorLvl: author ? lvlOf(author) : null, replies: repliesWithAuthor } });
});
app.post('/api/forum/thread', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Debes iniciar sesión." });
    const title = cleanText(req.body.title, 120);
    const content = cleanText(req.body.content, 10000);
    const category = req.body.category || 'general';
    if (!title || !content) return res.json({ success: false, message: "Título y contenido obligatorios." });
    if (!FORUM_CATEGORIES.includes(category)) return res.json({ success: false, message: "Categoría inválida." });
    if (category === 'anuncios' && session.role !== 'admin' && session.role !== 'owner') return res.json({ success: false, message: "Solo admins publican anuncios." });
    const forum = readForum();
    const thread = { id: crypto.randomBytes(8).toString('hex'), title, content, author: session.nickname, category, date: Date.now(), pinned: category === 'anuncios', locked: false, replies: [], views: 0 };
    forum.threads.push(thread);
    writeForum(forum);
    let earned = 0;
    const db = readDB();
    notifyMentions(db, title + ' ' + content, session.nickname, `en el hilo "${title.slice(0, 60)}"`);
    const me = db.users.find(u => u.nickname === session.nickname);
    if (content.length >= ECONOMY.threadMinChars) {
        earned = earnCoins(me, 'thread', ECONOMY.thread, ECONOMY.threadDailyMax, 'Hilo creado: ' + title);
        bumpQuest(me, 'thread');
    }
    writeDB(db);
    res.json({ success: true, id: thread.id, earned });
});
app.post('/api/forum/thread/:id/reply', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Debes iniciar sesión." });
    const content = cleanText(req.body.content, 5000);
    if (!content) return res.json({ success: false, message: "Contenido obligatorio." });
    const forum = readForum();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    if (thread.locked) return res.json({ success: false, message: "Hilo cerrado." });
    // Cualquier usuario puede responder cualquier hilo, tambien los anuncios
    // (crear anuncios sigue siendo solo para admins).
    if (!Array.isArray(thread.replies)) thread.replies = [];
    thread.replies.push({ id: crypto.randomBytes(8).toString('hex'), author: session.nickname, content, date: Date.now() });
    writeForum(forum);
    let earned = 0;
    const db = readDB();
    if (content.length >= ECONOMY.replyMinChars && thread.author !== session.nickname) {
        const me = db.users.find(u => u.nickname === session.nickname);
        earned = earnCoins(me, 'reply', ECONOMY.reply, ECONOMY.replyDailyMax, 'Respuesta en el foro');
        bumpQuest(me, 'reply');
    }
    // Aviso al autor del hilo (y no a si mismo)
    if (thread.author !== session.nickname) createNotification(db, thread.author, "💬 Nueva respuesta", `${session.nickname} respondió en tu hilo "${thread.title.slice(0, 60)}".`, "info");
    notifyMentions(db, content, session.nickname, `en el hilo "${thread.title.slice(0, 60)}"`);
    writeDB(db);
    res.json({ success: true, earned });
});
// EDITAR UN HILO: el autor edita el suyo; el Desarrollador (owner) puede editar cualquiera.
app.put('/api/forum/thread/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Debes iniciar sesión." });
    const forum = readForum();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    if (thread.author !== session.nickname && session.role !== 'owner' && session.role !== 'admin') return res.json({ success: false, message: "Solo podés editar tus propios hilos." });
    const title = cleanText(req.body.title, 120);
    const content = cleanText(req.body.content, 10000);
    if (!title || !content) return res.json({ success: false, message: "Título y contenido obligatorios." });
    const prev = thread.title + ' ' + thread.content;
    thread.title = title;
    thread.content = content;
    thread.editedAt = Date.now();
    thread.editedBy = session.nickname;
    writeForum(forum);
    { const db = readDB(); notifyMentions(db, title + ' ' + content, session.nickname, `en el hilo "${title.slice(0, 60)}"`, prev); writeDB(db); }
    res.json({ success: true });
});
// BORRAR UNA RESPUESTA: el autor o el staff.
app.delete('/api/forum/thread/:id/reply/:rid', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Debes iniciar sesión." });
    const forum = readForum();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    const idx = (thread.replies || []).findIndex(r => r.id === req.params.rid);
    if (idx === -1) return res.json({ success: false, message: "Respuesta no encontrada." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (thread.replies[idx].author !== session.nickname && !isStaff) return res.json({ success: false, message: "Solo podés borrar tus respuestas." });
    thread.replies.splice(idx, 1);
    writeForum(forum);
    res.json({ success: true });
});
// EDITAR UNA RESPUESTA: el autor edita la suya; el staff cualquiera.
app.put('/api/forum/thread/:id/reply/:rid', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Debes iniciar sesión." });
    const forum = readForum();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    const reply = (thread.replies || []).find(r => r.id === req.params.rid);
    if (!reply) return res.json({ success: false, message: "Respuesta no encontrada." });
    if (reply.author !== session.nickname && session.role !== 'owner' && session.role !== 'admin') return res.json({ success: false, message: "Solo podés editar tus propias respuestas." });
    const content = cleanText(req.body.content, 5000);
    if (!content) return res.json({ success: false, message: "Contenido obligatorio." });
    const prev = reply.content;
    reply.content = content;
    reply.editedAt = Date.now();
    reply.editedBy = session.nickname;
    writeForum(forum);
    { const db = readDB(); notifyMentions(db, content, session.nickname, `en el hilo "${thread.title.slice(0, 60)}"`, prev); writeDB(db); }
    res.json({ success: true });
});
app.delete('/api/forum/thread/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Debes iniciar sesión." });
    const forum = readForum();
    const threadIndex = forum.threads.findIndex(t => t.id === req.params.id);
    if (threadIndex === -1) return res.json({ success: false, message: "Hilo no encontrado." });
    const thread = forum.threads[threadIndex];
    // el autor borra su hilo; el staff (admin y owner) cualquiera
    if (thread.author !== session.nickname && session.role !== 'admin' && session.role !== 'owner') return res.json({ success: false, message: "Solo podés borrar tus propios hilos." });
    forum.threads.splice(threadIndex, 1);
    writeForum(forum);
    res.json({ success: true, message: "Hilo eliminado." });
});
// ============ TEAMS ============
app.get('/api/teams', (req, res) => {
    const teams = readTeams();
    const db = readDB();
    res.json((teams.teams || []).map(t => {
        const owner = db.users.find(u => u.nickname === t.owner);
        return { id: t.id, name: t.name, tag: t.tag, color: t.color, logo: t.logo, owner: t.owner, members: (t.members || []).length, followers: (t.followers || []).length, ownerColor: getEffectiveColor(owner), ownerRole: owner?.role || 'player', badges: getBadgesForTeam(t), cx: teamCx(t) };
    }));
});
// Miembros del equipo que estan jugando ahora (para refrescar el perfil del clan)
app.get('/api/teams/:id/live', (req, res) => {
    const team = readTeams().teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    const db = peekJsonFile(DB_FILE, getDefaultDB());
    const members = (team.members || []).map(nick => {
        const u = (db.users || []).find(x => x.nickname === nick);
        return { nickname: nick, avatar: avatarOf(u), color: getEffectiveColor(u), playing: playingInfo(nick) };
    });
    res.json({ success: true, tag: team.tag, members, playingCount: members.filter(m => m.playing).length });
});
// Stats de combate de un equipo: suma de TODOS sus miembros (kills, K/D, HS y armas).
function teamCombatStats(db, team) {
    const mem = (team.members || []).map(n => db.users.find(u => u.nickname === n)).filter(Boolean);
    let kills = 0, deaths = 0, hs = 0, roundsWon = 0, roundsPlayed = 0; const weapons = {};
    const members = mem.map(u => {
        const st = u.stats || {};
        kills += st.kills || 0; deaths += st.deaths || 0; hs += st.hs || 0; roundsWon += st.roundsWon || 0; roundsPlayed += st.roundsPlayed || 0;
        for (const [w, k] of Object.entries(st.weapons || {})) weapons[w] = (weapons[w] || 0) + (Number(k) || 0);
        const top = Object.entries(st.weapons || {}).sort((a, b) => b[1] - a[1])[0];
        return { nickname: u.nickname, avatar: avatarOf(u), color: getEffectiveColor(u), lvl: lvlOf(u), kills: st.kills || 0,
            kd: Math.round(((st.kills || 0) / Math.max(st.deaths || 0, 1)) * 100) / 100, topWeapon: top ? top[0] : null };
    }).sort((a, b) => b.kills - a.kills);
    const all = Object.entries(weapons).map(([weapon, k]) => ({ weapon, kills: k })).filter(w => w.kills > 0).sort((a, b) => b.kills - a.kills);
    return { kills, deaths, hs, roundsWon, roundsPlayed, kd: Math.round((kills / Math.max(deaths, 1)) * 100) / 100, hsPct: kills ? Math.round(hs / kills * 1000) / 10 : 0,
        weapons: all.slice(0, 6), allWeapons: all, weaponKills: all.reduce((a, w) => a + w.kills, 0), members };
}
app.get('/api/teams/:id', (req, res) => {
    const teams = readTeams();
    const db = readDB();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    const members = (team.members || []).map(nick => { const u = db.users.find(x => x.nickname === nick); return { nickname: nick, avatar: avatarOf(u), color: getEffectiveColor(u), role: u?.role || 'player', playing: playingInfo(nick) }; });
    const invites = (team.invites || []).map(nick => { const u = db.users.find(x => x.nickname === nick); return { nickname: nick, avatar: avatarOf(u), color: getEffectiveColor(u) }; });
    const followersList = (team.followers || []).map(nick => { const u = db.users.find(x => x.nickname === nick); return { nickname: nick, avatar: avatarOf(u), color: getEffectiveColor(u), role: u?.role || 'player' }; });
    const comments = (team.comments || []).sort((a, b) => b.date - a.date).map(c => { const u = db.users.find(x => x.nickname === c.author); return { ...c, authorColor: getEffectiveColor(u), authorAvatar: avatarOf(u) }; });

    res.json({ success: true, team: { ...team, membersList: members, invitesList: invites, followersList, commentsList: comments, badges: getBadgesForTeam(team), combat: teamCombatStats(db, team), cx: teamCx(team) } });
});
app.post('/api/teams', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const name = cleanText(req.body.name, 60), tag = cleanText(req.body.tag, 20);
    const { color, logo } = req.body;
    if (!name || name.length < 3 || name.length > 30) return res.json({ success: false, message: "Nombre 3-30 caracteres." });
    if (!tag || !TEAM_TAG_RE.test(tag)) return res.json({ success: false, message: TEAM_TAG_MSG });
    if (!isHexColor(color)) return res.json({ success: false, message: "Color inválido." });
    if (logo && !isValidImage(logo)) return res.json({ success: false, message: "Logo inválido (PNG, JPG, GIF o WEBP)." });
    const teams = readTeams();
    if (teams.teams.find(t => t.owner === session.nickname)) return res.json({ success: false, message: "Ya eres dueño de un equipo." });
    if (teams.teams.find(t => t.name.toLowerCase() === name.toLowerCase())) return res.json({ success: false, message: "Nombre ya existe." });
    if (teams.teams.find(t => t.tag.toLowerCase() === tag.toLowerCase())) return res.json({ success: false, message: "Tag ya existe." });
    const team = { id: crypto.randomBytes(8).toString('hex'), name, tag, color, logo: logo || null, owner: session.nickname, members: [session.nickname], invites: [], followers: [], badges: [], comments: [], createdAt: Date.now() };
    teams.teams.push(team);
    writeTeams(teams);
    res.json({ success: true, id: team.id });
});
app.patch('/api/teams/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (team.owner !== session.nickname && session.role !== 'owner' && session.role !== 'admin') return res.json({ success: false, message: "No autorizado." });

    const { color, logo, newOwner } = req.body;
    const name = req.body.name !== undefined ? cleanText(req.body.name, 60) : '';
    const tag = req.body.tag !== undefined ? cleanText(req.body.tag, 20) : '';
    if (name) {
        if (name.length < 3 || name.length > 30) return res.json({ success: false, message: "Nombre 3-30 caracteres." });
        if (teams.teams.find(t => t.id !== team.id && t.name.toLowerCase() === name.toLowerCase())) return res.json({ success: false, message: "Nombre ya existe." });
        team.name = name;
    }
    if (tag) {
        if (!TEAM_TAG_RE.test(tag)) return res.json({ success: false, message: TEAM_TAG_MSG });
        if (teams.teams.find(t => t.id !== team.id && t.tag.toLowerCase() === tag.toLowerCase())) return res.json({ success: false, message: "Tag ya existe." });
        team.tag = tag;
    }
    if (color !== undefined) { if (!isHexColor(color)) return res.json({ success: false, message: "Color inválido." }); team.color = color; }
    if (logo !== undefined) { if (logo && !isValidImage(logo)) return res.json({ success: false, message: "Logo inválido." }); team.logo = logo || null; }

    if (newOwner && team.owner === session.nickname) {
        const db = readDB();
        const target = db.users.find(u => u.nickname.toLowerCase() === newOwner.toLowerCase());
        if (target) {
            team.owner = target.nickname;
            if (!team.members.includes(target.nickname)) team.members.push(target.nickname);
            createNotification(db, target.nickname, "Propiedad de Equipo", `Ahora eres el dueño de ${team.name}`, "success");
            writeDB(db);
        }
    }
    writeTeams(teams);
    res.json({ success: true });
});
app.post('/api/teams/:id/follow', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (!Array.isArray(team.followers)) team.followers = [];
    const idx = team.followers.indexOf(session.nickname);
    let following;
    if (idx === -1) { team.followers.push(session.nickname); following = true; }
    else { team.followers.splice(idx, 1); following = false; }
    writeTeams(teams);
    res.json({ success: true, following, total: team.followers.length });
});
app.post('/api/teams/:id/comment', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const { content } = req.body;
    if (!content || content.trim().length < 2) return res.json({ success: false, message: "Comentario muy corto." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (!Array.isArray(team.comments)) team.comments = [];
    team.comments.push({ id: crypto.randomBytes(6).toString('hex'), author: session.nickname, content: content.trim().slice(0, 300), date: Date.now() });
    writeTeams(teams);
    { const db = readDB(); notifyMentions(db, content, session.nickname, `en el equipo ${team.name}`); writeDB(db); }
    res.json({ success: true });
});
app.post('/api/teams/:id/invite', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const { nickname } = req.body;
    const teams = readTeams();
    const db = readDB();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (team.owner !== session.nickname) return res.json({ success: false, message: "Solo el dueño invita." });
    const target = db.users.find(u => u.nickname.toLowerCase() === String(nickname || '').toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    if (team.members.includes(target.nickname)) return res.json({ success: false, message: "Ya es miembro." });
    if (!Array.isArray(team.invites)) team.invites = [];
    if (team.invites.includes(target.nickname)) return res.json({ success: false, message: "Ya invitado." });
    team.invites.push(target.nickname);
    writeTeams(teams);
    createNotification(db, target.nickname, "Invitación a equipo", `${session.nickname} te invitó a ${team.name} [${team.tag}]`, "info", { kind: 'team-invite', id: team.id });
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/teams/:id/accept', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (!Array.isArray(team.invites)) team.invites = [];
    if (!team.invites.includes(session.nickname)) return res.json({ success: false, message: "No tienes invitación." });
    team.invites = team.invites.filter(n => n !== session.nickname);
    if (!team.members.includes(session.nickname)) team.members.push(session.nickname);
    writeTeams(teams);
    { const db = readDB(); createNotification(db, team.owner, "Invitación aceptada", `${session.nickname} aceptó unirse a ${team.name}.`, "success"); writeDB(db); }
    res.json({ success: true, link: '/equipo/' + team.id });
});
app.post('/api/teams/:id/reject', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    const had = (team.invites || []).includes(session.nickname);
    team.invites = (team.invites || []).filter(n => n !== session.nickname);
    writeTeams(teams);
    if (had) { const db = readDB(); createNotification(db, team.owner, "Invitación rechazada", `${session.nickname} rechazó la invitación a ${team.name}.`, "warning"); writeDB(db); }
    res.json({ success: true });
});
app.post('/api/teams/:id/leave', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (team.owner === session.nickname) return res.json({ success: false, message: "El dueño no puede salir. Elimina el equipo." });
    team.members = (team.members || []).filter(n => n !== session.nickname);
    writeTeams(teams);
    res.json({ success: true });
});
app.post('/api/teams/:id/remove-member', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    const isStaff = session.role === 'owner' || session.role === 'admin';
    if (team.owner !== session.nickname && !isStaff) return res.json({ success: false, message: "Solo el dueño puede expulsar." });
    const nick = String((req.body && req.body.nickname) || '');
    if (!nick) return res.json({ success: false, message: "Falta el jugador." });
    if (nick === team.owner) return res.json({ success: false, message: "No se puede expulsar al dueño." });
    if (!(team.members || []).includes(nick)) return res.json({ success: false, message: "No es miembro del equipo." });
    team.members = team.members.filter(n => n !== nick);
    writeTeams(teams);
    const db = readDB();
    createNotification(db, nick, "Expulsado del equipo", `Fuiste removido de ${team.name}`, "warning");
    writeDB(db);
    res.json({ success: true });
});
app.delete('/api/teams/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const teams = readTeams();
    const idx = teams.teams.findIndex(t => t.id === req.params.id);
    if (idx === -1) return res.json({ success: false, message: "Equipo no encontrado." });
    if (teams.teams[idx].owner !== session.nickname && session.role !== 'owner' && session.role !== 'admin') return res.json({ success: false, message: "No autorizado." });
    teams.teams.splice(idx, 1);
    writeTeams(teams);
    res.json({ success: true });
});
app.post('/api/teams/:id/badge', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador asigna insignias." });
    const { badgeId, action } = req.body;
    const badges = readBadges();
    const badge = badges.badges.find(b => b.id === badgeId);
    if (!badge || badge.scope !== 'team') return res.json({ success: false, message: "Insignia inválida." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (!Array.isArray(team.badges)) team.badges = [];
    if (action === 'add') { if (!team.badges.includes(badgeId)) team.badges.push(badgeId); }
    else { team.badges = team.badges.filter(b => b !== badgeId); }
    writeTeams(teams);
    res.json({ success: true, badges: getBadgesForTeam(team) });
});

// ============ SERVERS ============
app.get('/api/servers', (req, res) => {
    const servers = readServers();
    const db = readDB();
    res.json((servers.servers || []).map(s => {
        const owner = db.users.find(u => u.nickname === s.owner);
        return { id: s.id, name: s.name, ip: s.ip, port: s.port, description: s.description, color: s.color, logo: s.logo, owner: s.owner, followers: (s.followers || []).length, scrimsOk: s.scrimsOk === true, live: !!liveServerAt(`${String(s.ip).toLowerCase()}:${s.port}`), ownerColor: getEffectiveColor(owner), ownerRole: owner?.role || 'player', badges: getBadgesForServer(s), cx: teamCx(s) };
    }));
});
app.get('/api/servers/:id', (req, res) => {
    const servers = readServers();
    const db = readDB();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "Servidor no encontrado." });
    const followersList = (server.followers || []).map(nick => { const u = db.users.find(x => x.nickname === nick); return { nickname: nick, avatar: avatarOf(u), color: getEffectiveColor(u), role: u?.role || 'player' }; });
    const comments = (server.comments || []).sort((a, b) => b.date - a.date).map(c => { const u = db.users.find(x => x.nickname === c.author); return { ...c, authorColor: getEffectiveColor(u), authorAvatar: avatarOf(u) }; });

    res.json({ success: true, server: { ...server, followersList, commentsList: comments, badges: getBadgesForServer(server), cx: teamCx(server) } });
});
app.post('/api/servers', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const name = cleanText(req.body.name, 80), ip = cleanText(req.body.ip, 64), description = cleanText(req.body.description, 1000);
    const { color, logo } = req.body;
    const port = req.body.port ? parseInt(req.body.port, 10) : 27015;
    if (!name || name.length < 3 || name.length > 50) return res.json({ success: false, message: "Nombre 3-50 caracteres." });
    if (!/^[A-Za-z0-9.\-]{7,64}$/.test(ip)) return res.json({ success: false, message: "IP inválida." });
    if (!(port >= 1 && port <= 65535)) return res.json({ success: false, message: "Puerto inválido." });
    if (!isHexColor(color)) return res.json({ success: false, message: "Color inválido." });
    if (logo && !isValidImage(logo)) return res.json({ success: false, message: "Logo inválido (PNG, JPG, GIF o WEBP)." });
    const servers = readServers();
    if (servers.servers.find(s => s.name.toLowerCase() === name.toLowerCase())) return res.json({ success: false, message: "Nombre ya existe." });
    if (servers.servers.find(s => s.ip === ip && s.port === port)) return res.json({ success: false, message: "IP:puerto ya registrados." });
    const server = { id: crypto.randomBytes(8).toString('hex'), name, ip, port, description, color, logo: logo || null, owner: session.nickname, followers: [session.nickname], badges: [], comments: [], createdAt: Date.now() };
    servers.servers.push(server);
    writeServers(servers);
    res.json({ success: true, id: server.id });
});
app.patch('/api/servers/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "Servidor no encontrado." });
    if (server.owner !== session.nickname && session.role !== 'owner' && session.role !== 'admin') return res.json({ success: false, message: "No autorizado." });

    const { color, logo, newOwner } = req.body;
    const name = req.body.name !== undefined ? cleanText(req.body.name, 80) : '';
    const ip = req.body.ip !== undefined ? cleanText(req.body.ip, 64) : '';
    if (name) {
        if (name.length < 3 || name.length > 50) return res.json({ success: false, message: "Nombre 3-50 caracteres." });
        if (servers.servers.find(s => s.id !== server.id && s.name.toLowerCase() === name.toLowerCase())) return res.json({ success: false, message: "Nombre ya existe." });
        server.name = name;
    }
    if (ip) { if (!/^[A-Za-z0-9.\-]{7,64}$/.test(ip)) return res.json({ success: false, message: "IP inválida." }); server.ip = ip; }
    if (req.body.port) { const p = parseInt(req.body.port, 10); if (!(p >= 1 && p <= 65535)) return res.json({ success: false, message: "Puerto inválido." }); server.port = p; }
    if (req.body.description !== undefined) server.description = cleanText(req.body.description, 1000);
    if (color !== undefined) { if (!isHexColor(color)) return res.json({ success: false, message: "Color inválido." }); server.color = color; }
    if (logo !== undefined) { if (logo && !isValidImage(logo)) return res.json({ success: false, message: "Logo inválido." }); server.logo = logo || null; }
    // El dueno decide si su servidor se puede elegir para scrims verificadas
    if (req.body.scrimsOk !== undefined) server.scrimsOk = req.body.scrimsOk === true;

    if (newOwner && server.owner === session.nickname) {
        const db = readDB();
        const target = db.users.find(u => u.nickname.toLowerCase() === newOwner.toLowerCase());
        if (target) {
            server.owner = target.nickname;
            if (!server.followers.includes(target.nickname)) server.followers.push(target.nickname);
            createNotification(db, target.nickname, "Propiedad de Servidor", `Ahora eres el dueño de ${server.name}`, "success");
            writeDB(db);
        }
    }
    writeServers(servers);
    res.json({ success: true });
});
// ---- Invitaciones a comunidades (servidores) ----
// El dueño invita; el jugador acepta (pasa a ser miembro / seguidor) o rechaza desde sus notificaciones.
app.post('/api/servers/:id/invite', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const servers = readServers(); const db = readDB();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "Servidor no encontrado." });
    if (server.owner !== session.nickname) return res.json({ success: false, message: "Solo el dueño de la comunidad invita." });
    const target = db.users.find(u => u.nickname.toLowerCase() === String(req.body.nickname || '').trim().toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    if (target.nickname === server.owner || server.followers.includes(target.nickname)) return res.json({ success: false, message: "Ya es parte de la comunidad." });
    if (server.invites.includes(target.nickname)) return res.json({ success: false, message: "Ya está invitado." });
    if (server.invites.length >= 200) return res.json({ success: false, message: "Hay demasiadas invitaciones pendientes." });
    server.invites.push(target.nickname);
    writeServers(servers);
    createNotification(db, target.nickname, "Invitación a comunidad", `${session.nickname} te invitó a la comunidad ${server.name}`, "info", { kind: 'server-invite', id: server.id });
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/servers/:id/invite/cancel', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server || server.owner !== session.nickname) return res.json({ success: false, message: "No autorizado." });
    server.invites = server.invites.filter(n => n !== req.body.nickname);
    writeServers(servers);
    res.json({ success: true });
});
app.post('/api/servers/:id/accept', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "La comunidad ya no existe." });
    if (!server.invites.includes(session.nickname)) return res.json({ success: false, message: "No tenés invitación pendiente." });
    server.invites = server.invites.filter(n => n !== session.nickname);
    if (!server.followers.includes(session.nickname)) server.followers.push(session.nickname);
    writeServers(servers);
    const db = readDB(); createNotification(db, server.owner, "Invitación aceptada", `${session.nickname} se unió a la comunidad ${server.name}.`, "success"); writeDB(db);
    res.json({ success: true, link: '/servidor/' + server.id });
});
app.post('/api/servers/:id/reject', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: true });
    const had = server.invites.includes(session.nickname);
    server.invites = server.invites.filter(n => n !== session.nickname);
    writeServers(servers);
    if (had) { const db = readDB(); createNotification(db, server.owner, "Invitación rechazada", `${session.nickname} rechazó la invitación a ${server.name}.`, "warning"); writeDB(db); }
    res.json({ success: true });
});
// Invitaciones pendientes del usuario (equipos + comunidades) para el panel.
function pendingInvitesOf(nick) {
    const out = [];
    for (const t of readTeams().teams) if ((t.invites || []).includes(nick)) out.push({ kind: 'team-invite', id: t.id, name: t.name, tag: t.tag, color: t.color, logo: t.logo || null, by: t.owner, members: (t.members || []).length });
    for (const s of readServers().servers) if ((s.invites || []).includes(nick)) out.push({ kind: 'server-invite', id: s.id, name: s.name, color: s.color, logo: s.logo || null, by: s.owner, members: 1 + (s.followers || []).length });
    return out;
}
app.get('/api/web/invites', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, invites: [] });
    res.json({ success: true, invites: pendingInvitesOf(session.nickname) });
});
app.post('/api/servers/:id/follow', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "Servidor no encontrado." });
    if (!Array.isArray(server.followers)) server.followers = [];
    const idx = server.followers.indexOf(session.nickname);
    let following;
    if (idx === -1) { server.followers.push(session.nickname); following = true; }
    else { server.followers.splice(idx, 1); following = false; }
    writeServers(servers);
    res.json({ success: true, following, total: server.followers.length });
});
// ============================================================
//  EDITAR / BORRAR COMENTARIOS (perfil, equipo y servidor)
//  kind: profile | team | server · target: nick / id de equipo / id de servidor
//  - Editar: el autor o el staff (admin/owner).
//  - Borrar: el autor, el staff o el dueño de la pagina (su perfil, su equipo, su servidor).
// ============================================================
function commentHost(kind, target) {
    if (kind === 'profile') {
        const db = readDB(); const u = db.users.find(x => x.nickname.toLowerCase() === String(target).toLowerCase());
        if (!u) return null; if (!Array.isArray(u.profileComments)) u.profileComments = [];
        return { list: u.profileComments, owner: u.nickname, where: `en el perfil de ${u.nickname}`, save: () => writeDB(db), db };
    }
    if (kind === 'team') {
        const data = readTeams(); const t = data.teams.find(x => x.id === target);
        if (!t) return null; if (!Array.isArray(t.comments)) t.comments = [];
        return { list: t.comments, owner: t.owner, where: `en el equipo ${t.name}`, save: () => writeTeams(data) };
    }
    if (kind === 'server') {
        const data = readServers(); const sv = data.servers.find(x => x.id === target);
        if (!sv) return null; if (!Array.isArray(sv.comments)) sv.comments = [];
        return { list: sv.comments, owner: sv.owner, where: `en el servidor ${sv.name}`, save: () => writeServers(data) };
    }
    return null;
}
app.put('/api/comments/:kind/:target/:cid', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const host = commentHost(req.params.kind, req.params.target);
    if (!host) return res.json({ success: false, message: "No encontrado." });
    const c = host.list.find(x => x.id === req.params.cid);
    if (!c) return res.json({ success: false, message: "Comentario no encontrado." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (c.author !== session.nickname && !isStaff) return res.json({ success: false, message: "Solo podés editar tus comentarios." });
    const content = cleanText(req.body.content, 300);
    if (!content || content.length < 2) return res.json({ success: false, message: "Comentario muy corto." });
    const prev = c.content;
    c.content = content; c.editedAt = Date.now(); c.editedBy = session.nickname;
    host.save();
    { const db = host.db || readDB(); notifyMentions(db, content, session.nickname, host.where, prev); writeDB(db); }
    res.json({ success: true });
});
app.delete('/api/comments/:kind/:target/:cid', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const host = commentHost(req.params.kind, req.params.target);
    if (!host) return res.json({ success: false, message: "No encontrado." });
    const idx = host.list.findIndex(x => x.id === req.params.cid);
    if (idx === -1) return res.json({ success: false, message: "Comentario no encontrado." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (host.list[idx].author !== session.nickname && !isStaff && host.owner !== session.nickname) return res.json({ success: false, message: "No podés borrar este comentario." });
    host.list.splice(idx, 1);
    host.save();
    res.json({ success: true });
});
app.post('/api/servers/:id/comment', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const { content } = req.body;
    if (!content || content.trim().length < 2) return res.json({ success: false, message: "Comentario muy corto." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "Servidor no encontrado." });
    if (!Array.isArray(server.comments)) server.comments = [];
    server.comments.push({ id: crypto.randomBytes(6).toString('hex'), author: session.nickname, content: content.trim().slice(0, 300), date: Date.now() });
    writeServers(servers);
    res.json({ success: true });
});
app.delete('/api/servers/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Inicia sesión." });
    const servers = readServers();
    const idx = servers.servers.findIndex(s => s.id === req.params.id);
    if (idx === -1) return res.json({ success: false, message: "Servidor no encontrado." });
    if (servers.servers[idx].owner !== session.nickname && session.role !== 'owner' && session.role !== 'admin') return res.json({ success: false, message: "No autorizado." });
    servers.servers.splice(idx, 1);
    writeServers(servers);
    res.json({ success: true });
});
app.post('/api/servers/:id/badge', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador asigna insignias." });
    const { badgeId, action } = req.body;
    const badges = readBadges();
    const badge = badges.badges.find(b => b.id === badgeId);
    if (!badge || badge.scope !== 'server') return res.json({ success: false, message: "Insignia inválida." });
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "Servidor no encontrado." });
    if (!Array.isArray(server.badges)) server.badges = [];
    if (action === 'add') { if (!server.badges.includes(badgeId)) server.badges.push(badgeId); }
    else { server.badges = server.badges.filter(b => b !== badgeId); }
    writeServers(servers);
    res.json({ success: true, badges: getBadgesForServer(server) });
});
// ============ TOURNAMENTS ============
function generateBracket(teams, maxTeams) {
    const size = Math.pow(2, Math.ceil(Math.log2(maxTeams)));
    const seeds = [...teams];
    while (seeds.length < size) seeds.push(null);
    const rounds = [];
    let currentRound = [];
    for (let i = 0; i < seeds.length; i += 2) {
        currentRound.push({ teamA: seeds[i], teamB: seeds[i + 1], scoreA: null, scoreB: null, winner: null, played: false });
    }
    rounds.push(currentRound);
    let numMatches = currentRound.length / 2;
    while (numMatches >= 1) {
        const nextRound = [];
        for (let i = 0; i < numMatches; i++) nextRound.push({ teamA: null, teamB: null, scoreA: null, scoreB: null, winner: null, played: false });
        rounds.push(nextRound);
        numMatches = numMatches / 2;
    }
    return rounds;
}
app.get('/api/tournaments', (req, res) => {
    const t = readTournaments();
    res.json((t.tournaments || []).map(x => ({ id: x.id, name: x.name, description: x.description, format: x.format, teamSize: x.teamSize || 5, maxTeams: x.maxTeams, registeredTeams: (x.teams || []).length + (x.ghostTeams || []).length, status: x.status, createdAt: x.createdAt, startDate: x.startDate, hasBracket: (x.bracket || []).length > 0, customStatus: x.customStatus, customStatusColor: x.customStatusColor })));
});
app.get('/api/tournaments/:id', (req, res) => {
    const t = readTournaments();
    const teamData = readTeams();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament) return res.json({ success: false, message: "Torneo no encontrado." });
    const umap = eloMapFor(readDB());
    const realTeams = (tournament.teams || []).map(tid => { const team = teamData.teams.find(x => x.id === tid); if (!team) return null; const roster = rosterOf(team, umap); return { id: team.id, name: team.name, tag: team.tag, color: team.color, logo: team.logo, isGhost: false, roster, avgElo: avgElo(roster) }; }).filter(Boolean);
    const ghostTeams = (tournament.ghostTeams || []).map(g => ({ ...g, isGhost: true }));
    const teamsList = [...realTeams, ...ghostTeams];
    const { chat, ...pubT } = tournament;
    const chatOpen = !['finished', 'closed'].includes(tournament.status);
    res.json({ success: true, tournament: { ...pubT, teamsList, chatOpen, chatCount: (chat || []).length, options: { series: MATCH_SERIES, sizeMin: TEAM_SIZE_MIN, sizeMax: TEAM_SIZE_MAX } } });
});
app.post('/api/tournaments', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || (session.role !== 'admin' && session.role !== 'owner')) return res.json({ success: false });
    const name = cleanText(req.body.name, 60), description = cleanText(req.body.description, 1000);
    const { maxTeams, startDate } = req.body;
    if (!name || name.length < 3) return res.json({ success: false, message: "Nombre de al menos 3 caracteres." });
    const max = parseInt(maxTeams);
    if (!max || max < 2 || max > 64) return res.json({ success: false, message: "Máximo de equipos entre 2 y 64." });
    const t = readTournaments();
    const fmt = MATCH_SERIES.includes(req.body.format) ? req.body.format : 'BO3';
    const tournament = { id: crypto.randomBytes(8).toString('hex'), name, description, format: fmt, teamSize: clampTeamSize(req.body.teamSize, 5), maxTeams: max, teams: [], ghostTeams: [], matches: [], bracket: [], status: 'open', createdAt: Date.now(), startDate: startDate ? new Date(startDate).getTime() : null, createdBy: session.nickname, winner: null, customStatus: "", customStatusColor: "#2f81f7" };
    t.tournaments.push(tournament);
    writeTournaments(t);

    const db = readDB();
    createNotification(db, session.nickname, "Torneo Creado", `Has creado el torneo: ${name}`, "info");
    writeDB(db);

    res.json({ success: true, id: tournament.id });
});
// Cambiar formato (BO1/BO3/BO5/BO7) y modalidad (1v1 ... 10v10) del torneo.
app.post('/api/tournaments/:id/settings', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const t = readTournaments();
    const tr = t.tournaments.find(x => x.id === req.params.id);
    if (!tr) return res.json({ success: false, message: "Torneo no encontrado." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (!isStaff && tr.createdBy !== session.nickname) return res.json({ success: false, message: "Solo el staff o quien creó el torneo." });
    if (['finished', 'closed'].includes(tr.status)) return res.json({ success: false, message: "El torneo ya terminó." });
    const changes = [];
    if (req.body.format !== undefined) { if (!MATCH_SERIES.includes(req.body.format)) return res.json({ success: false, message: "Formato inválido." }); if (tr.format !== req.body.format) { tr.format = req.body.format; changes.push('formato ' + tr.format); } }
    if (req.body.teamSize !== undefined) { const n = clampTeamSize(req.body.teamSize, 0); if (!n) return res.json({ success: false, message: `Modalidad entre ${TEAM_SIZE_MIN}v${TEAM_SIZE_MIN} y ${TEAM_SIZE_MAX}v${TEAM_SIZE_MAX}.` }); if (tr.teamSize !== n) { tr.teamSize = n; changes.push(`modalidad ${n}v${n}`); } }
    writeTournaments(t);
    if (changes.length) {
        const db = readDB(); const teamsAll = readTeams().teams;
        for (const tid of tr.teams || []) notifyTeam(db, teamsAll.find(x => x.id === tid), "Torneo actualizado", `${tr.name}: cambió ${changes.join(' y ')}.`, 'info');
        writeDB(db);
    }
    res.json({ success: true, format: tr.format, teamSize: tr.teamSize });
});
// Chat del torneo: lo leen todos los usuarios logueados; escriben los inscriptos, el creador y el staff.
// Se borra cuando el torneo finaliza / se cierra o se elimina.
function tournamentChatCtx(req, res) {
    const session = getUserFromToken(req);
    if (!session) { res.json({ success: false, message: "Iniciá sesión para ver el chat." }); return null; }
    const t = readTournaments();
    const tr = t.tournaments.find(x => x.id === req.params.id);
    if (!tr) { res.json({ success: false, message: "Torneo no encontrado." }); return null; }
    const teamsAll = readTeams().teams;
    const isStaff = session.role === 'admin' || session.role === 'owner';
    const inscribed = (tr.teams || []).some(tid => isMemberOf(teamsAll.find(x => x.id === tid), session.nickname));
    return { session, t, tr, canWrite: isStaff || inscribed || tr.createdBy === session.nickname, open: !['finished', 'closed'].includes(tr.status) };
}
app.get('/api/tournaments/:id/chat', (req, res) => {
    const c = tournamentChatCtx(req, res); if (!c) return;
    if (!c.open) return res.json({ success: true, closed: true, messages: [], canWrite: false });
    res.json({ success: true, closed: false, canWrite: c.canWrite, messages: chatOut(c.tr.chat, eloMapFor(readDB()), parseInt(req.query.since) || 0) });
});
app.post('/api/tournaments/:id/chat', (req, res) => {
    const c = tournamentChatCtx(req, res); if (!c) return;
    if (!c.open) return res.json({ success: false, message: "El chat se cerró: el torneo terminó." });
    if (!c.canWrite) return res.json({ success: false, message: "Solo pueden escribir los equipos inscriptos y el staff." });
    const db = readDB(); const u = db.users.find(x => x.nickname === c.session.nickname);
    if (!u || u.status === 'banned') return res.json({ success: false, message: "No podés escribir." });
    const r = chatPush(c.tr, c.session.nickname, req.body.text);
    if (r.error) return res.json({ success: false, message: r.error });
    writeTournaments(c.t);
    res.json({ success: true, message: chatOut([r.msg], eloMapFor(db))[0] });
});
app.post('/api/tournaments/:id/register', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false });
    const { teamId } = req.body;
    const t = readTournaments();
    const teamData = readTeams();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || tournament.status !== 'open') return res.json({ success: false });
    if (((tournament.teams || []).length + (tournament.ghostTeams || []).length) >= tournament.maxTeams) return res.json({ success: false });
    const team = teamData.teams.find(x => x.id === teamId);
    if (!team || team.owner !== session.nickname) return res.json({ success: false });
    if (!Array.isArray(tournament.teams)) tournament.teams = [];
    if (tournament.teams.includes(teamId)) return res.json({ success: false });
    tournament.teams.push(teamId);
    writeTournaments(t);
    res.json({ success: true });
});
app.post('/api/tournaments/:id/ghost', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador." });
    const { name, tag, color } = req.body;
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || tournament.status !== 'open') return res.json({ success: false });
    if (((tournament.teams || []).length + (tournament.ghostTeams || []).length) >= tournament.maxTeams) return res.json({ success: false, message: "Torneo lleno." });
    if (!Array.isArray(tournament.ghostTeams)) tournament.ghostTeams = [];
    const ghost = { id: 'ghost_' + crypto.randomBytes(4).toString('hex'), name: cleanText(name, 30) || 'Equipo Fantasma', tag: cleanText(tag, 6) || 'BOT', color: isHexColor(color) ? color : '#8a95a8', logo: null };
    tournament.ghostTeams.push(ghost);
    writeTournaments(t);
    res.json({ success: true, ghost });
});
app.delete('/api/tournaments/:id/team/:teamId', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador." });
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || tournament.status !== 'open') return res.json({ success: false, message: "No se puede modificar en curso." });
    tournament.teams = (tournament.teams || []).filter(id => id !== req.params.teamId);
    tournament.ghostTeams = (tournament.ghostTeams || []).filter(gt => gt.id !== req.params.teamId);
    writeTournaments(t);
    res.json({ success: true });
});
app.post('/api/tournaments/:id/start', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || (session.role !== 'admin' && session.role !== 'owner')) return res.json({ success: false });
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament) return res.json({ success: false });
    const totalTeams = (tournament.teams || []).length + (tournament.ghostTeams || []).length;
    if (totalTeams < 2) return res.json({ success: false, message: "Mínimo 2 equipos." });
    if ((tournament.bracket || []).length > 0) return res.json({ success: false, message: "Bracket ya generado." });
    const allTeamIds = [...(tournament.teams || []), ...(tournament.ghostTeams || []).map(g => g.id)];
    tournament.bracket = generateBracket(allTeamIds, tournament.maxTeams);
    tournament.status = 'in_progress';
    tournament.startedAt = Date.now();
    writeTournaments(t);
    res.json({ success: true, bracket: tournament.bracket });
});
app.post('/api/tournaments/:id/match', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || (session.role !== 'admin' && session.role !== 'owner')) return res.json({ success: false });
    const { scoreA, scoreB, winner } = req.body;
    const roundIndex = parseInt(req.body.roundIndex), matchIndex = parseInt(req.body.matchIndex);
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || !tournament.bracket || !tournament.bracket[roundIndex]) return res.json({ success: false });
    const match = tournament.bracket[roundIndex][matchIndex];
    if (!match) return res.json({ success: false });
    if (!match.teamA || !match.teamB) return res.json({ success: false, message: "Faltan equipos en este combate." });
    if (winner !== match.teamA && winner !== match.teamB) return res.json({ success: false, message: "El ganador tiene que ser uno de los dos equipos." });
    if (match.played) return res.json({ success: false, message: "Este combate ya tiene resultado. Para corregirlo usá la reasignación del Desarrollador." });
    match.scoreA = parseInt(scoreA);
    match.scoreB = parseInt(scoreB);
    match.winner = winner;
    match.played = true;
    // Paga / devuelve las apuestas de este combate
    const db = readDB();
    const betsData = readBets();
    settleMatchBets(db, betsData, tournament, roundIndex, matchIndex, match);
    writeBets(betsData);
    if (roundIndex === tournament.bracket.length - 1) {
        tournament.winner = winner;
        tournament.status = 'finished';
        tournament.finishedAt = Date.now();

        const teamsAll = readTeams().teams;
        const winnerTeamData = teamsAll.find(t => t.id === winner);
        const winnerName = winnerTeamData ? winnerTeamData.name : 'Equipo Desconocido';
        createNotification(db, session.nickname, "Torneo Finalizado", `El torneo ${tournament.name} ha finalizado. Ganador: ${winnerName}`, "success");
        // Premios en ForjCoins para campeon y subcampeon (solo equipos reales)
        const runnerUp = winner === match.teamA ? match.teamB : match.teamA;
        const prize = (teamId, amount, label) => {
            const team = teamsAll.find(x => x.id === teamId);
            if (!team || amount <= 0) return;
            for (const nick of team.members || []) {
                const u = db.users.find(x => x.nickname === nick);
                if (!u) continue;
                addCoins(u, amount, `${label} de ${tournament.name}`);
                createNotification(db, u.nickname, "🪙 Premio de torneo", `Ganaste ${amount} ForjCoins como ${label.toLowerCase()} de ${tournament.name}.`, "success");
            }
        };
        prize(winner, ECONOMY.tournamentWin, 'Campeón');
        prize(runnerUp, ECONOMY.tournamentRunnerUp, 'Subcampeón');
        { const wt = teamsAll.find(x => x.id === winner); if (wt) pushActivity(db, 'torneo', `🏆 ${wt.name} ganó el torneo ${tournament.name}`); }
    } else {
        const nextRound = roundIndex + 1;
        const nextMatchIndex = Math.floor(matchIndex / 2);
        const nextMatch = tournament.bracket[nextRound][nextMatchIndex];
        if (nextMatch) { if (matchIndex % 2 === 0) nextMatch.teamA = winner; else nextMatch.teamB = winner; }
    }
    writeDB(db);
    writeTournaments(t);
    res.json({ success: true, bracket: tournament.bracket, winner: tournament.winner });
});
app.post('/api/tournaments/:id/manipulate', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador." });
    const { roundIndex, matchIndex, slot, teamId } = req.body;
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || !tournament.bracket[roundIndex]) return res.json({ success: false });
    const match = tournament.bracket[roundIndex][matchIndex];
    if (!match) return res.json({ success: false });
    if (slot !== 'teamA' && slot !== 'teamB') return res.json({ success: false, message: "Slot inválido." });
    // Si cambian los equipos de un combate con apuestas abiertas, se devuelven.
    if (match[slot] !== teamId) {
        const db = readDB(); const betsData = readBets();
        const key = betKey(tournament.id, roundIndex, matchIndex);
        if (refundBets(db, betsData, b => b.key === key, `Devolución: cambiaron los equipos en ${tournament.name}`)) { writeBets(betsData); writeDB(db); }
    }
    match[slot] = teamId;
    match.played = false;
    match.winner = null;
    match.scoreA = null;
    match.scoreB = null;
    writeTournaments(t);
    res.json({ success: true });
});
app.post('/api/tournaments/:id/close', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || (session.role !== 'admin' && session.role !== 'owner')) return res.json({ success: false });
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (tournament) {
        tournament.status = 'closed'; writeTournaments(t);
        const db = readDB(); const betsData = readBets();
        if (refundBets(db, betsData, b => b.tid === tournament.id, `Devolución: se cerró ${tournament.name}`)) { writeBets(betsData); writeDB(db); }
    }
    res.json({ success: true });
});
app.patch('/api/tournaments/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador edita torneos." });
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament) return res.json({ success: false });
    const { name, description, maxTeams, status, customStatus, customStatusColor } = req.body;
    if (name) tournament.name = cleanText(name, 60);
    if (description !== undefined) tournament.description = cleanText(description, 1000);
    if (maxTeams) { const m = parseInt(maxTeams); if (m >= 2 && m <= 64) tournament.maxTeams = m; }
    if (status) {
        if (!TOURNAMENT_STATUSES.includes(status)) return res.json({ success: false, message: "Estado inválido." });
        tournament.status = status;
        if (status === 'closed' || status === 'open') {
            const db = readDB(); const betsData = readBets();
            if (refundBets(db, betsData, b => b.tid === tournament.id, `Devolución: cambió el estado de ${tournament.name}`)) { writeBets(betsData); writeDB(db); }
        }
    }
    if (customStatus !== undefined) tournament.customStatus = cleanText(customStatus, 40);
    if (customStatusColor !== undefined) { if (!isHexColor(customStatusColor)) return res.json({ success: false, message: "Color inválido." }); tournament.customStatusColor = customStatusColor; }
    writeTournaments(t);
    res.json({ success: true });
});
app.delete('/api/tournaments/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || session.role !== 'owner') return res.json({ success: false, message: "Solo el Desarrollador." });
    const t = readTournaments();
    const idx = t.tournaments.findIndex(x => x.id === req.params.id);
    if (idx !== -1) {
        const name = t.tournaments[idx].name;
        t.tournaments.splice(idx, 1); writeTournaments(t);
        const db = readDB(); const betsData = readBets();
        if (refundBets(db, betsData, b => b.tid === req.params.id, `Devolución: se eliminó ${name}`)) { writeBets(betsData); writeDB(db); }
    }
    res.json({ success: true });
});

// ============================================================
//  APUESTAS EN TORNEOS (con ForjCoins)
//  Sistema de pozo: la cuota sale de lo que apostó la gente.
//  Si ganás cobrás lo tuyo + tu parte del pozo perdedor (menos 5%).
// ============================================================
const BETS_FILE = path.join(DATA_DIR, 'bets.json');
function readBets() {
    const d = makeJsonFile(BETS_FILE, { bets: [] });
    if (!Array.isArray(d.bets)) d.bets = [];
    return d;
}
function writeBets(d) { saveJson(BETS_FILE, d); }
function betKey(tid, r, m) { return `${tid}:${parseInt(r)}:${parseInt(m)}`; }
function teamNameIn(tournament, id) {
    const g = (tournament.ghostTeams || []).find(x => x.id === id);
    if (g) return g.name;
    const t = readTeams().teams.find(x => x.id === id);
    return t ? t.name : 'Equipo';
}
// Devuelve las apuestas abiertas que cumplan el filtro. Devuelve cuantas.
function refundBets(db, betsData, filter, reason) {
    let n = 0;
    for (const b of betsData.bets) {
        if (b.status !== 'open' || !filter(b)) continue;
        const u = db.users.find(x => x.nickname === b.nickname);
        if (u) {
            addCoins(u, b.amount, reason);
            createNotification(db, u.nickname, "🪙 Apuesta devuelta", `${reason}. Se te devolvieron ${b.amount} ForjCoins.`, "info");
        }
        b.status = 'refunded'; b.payout = b.amount; b.settledAt = Date.now(); n++;
    }
    return n;
}
function matchPools(betsData, key, match) {
    let A = 0, B = 0, count = 0;
    for (const b of betsData.bets) {
        if (b.key !== key || b.status !== 'open') continue;
        if (b.teamId === match.teamA) A += b.amount; else if (b.teamId === match.teamB) B += b.amount;
        count++;
    }
    return { A, B, count };
}
function oddsFor(own, other) {
    if (!(own > 0 && other > 0)) return null;
    return Math.round((1 + (other * (1 - ECONOMY.houseCut)) / own) * 100) / 100;
}
function betsClosedReason(tournament, match) {
    if (tournament.status !== 'in_progress') return 'El torneo no está en curso.';
    if (!match.teamA || !match.teamB) return 'Todavía no están los dos equipos.';
    if (match.played) return 'El combate ya terminó.';
    if (match.betsLocked) return 'El staff cerró las apuestas de este combate.';
    if (match.scheduledAt && Date.now() >= match.scheduledAt - ECONOMY.betCloseMinutes * 60000) return `Las apuestas cierran ${ECONOMY.betCloseMinutes} minutos antes del combate.`;
    return null;
}
function settleMatchBets(db, betsData, tournament, r, m, match) {
    const key = betKey(tournament.id, r, m);
    const open = betsData.bets.filter(b => b.key === key && b.status === 'open');
    if (!open.length) return;
    // Apuestas hechas cuando el combate tenia otros equipos: se devuelven.
    const stale = open.filter(b => b.teamA !== match.teamA || b.teamB !== match.teamB);
    if (stale.length) refundBets(db, betsData, b => stale.includes(b), `Devolución: cambiaron los equipos en ${tournament.name}`);
    const valid = open.filter(b => !stale.includes(b));
    const winPool = valid.filter(b => b.teamId === match.winner).reduce((s, b) => s + b.amount, 0);
    const losePool = valid.filter(b => b.teamId !== match.winner).reduce((s, b) => s + b.amount, 0);
    if (!winPool || !losePool) {
        refundBets(db, betsData, b => valid.includes(b), `Devolución: nadie apostó al otro equipo en ${tournament.name}`);
        return;
    }
    const net = losePool * (1 - ECONOMY.houseCut);
    const winnerName = teamNameIn(tournament, match.winner);
    for (const b of valid) {
        const u = db.users.find(x => x.nickname === b.nickname);
        b.settledAt = Date.now();
        if (b.teamId === match.winner) {
            const payout = Math.floor(b.amount + (b.amount * net) / winPool);
            b.status = 'won'; b.payout = payout;
            if (u) {
                addCoins(u, payout, `Apuesta ganada: ${winnerName} (${tournament.name})`);
                createNotification(db, u.nickname, "🪙 ¡Ganaste la apuesta!", `${winnerName} ganó. Cobraste ${payout} ForjCoins (x${(payout / b.amount).toFixed(2)}).`, "success");
            }
        } else {
            b.status = 'lost'; b.payout = 0;
            if (u) createNotification(db, u.nickname, "Apuesta perdida", `Ganó ${winnerName} en ${tournament.name}. Perdiste ${b.amount} ForjCoins.`, "danger");
        }
    }
}
// Cuotas y pozos de cada combate del torneo
app.get('/api/tournaments/:id/bets', (req, res) => {
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament) return res.json({ success: false, message: "Torneo no encontrado." });
    const betsData = readBets();
    const session = getUserFromToken(req);
    const matches = [];
    (tournament.bracket || []).forEach((round, r) => round.forEach((match, m) => {
        if (!match.teamA || !match.teamB) return;
        const key = betKey(tournament.id, r, m);
        const pools = matchPools(betsData, key, match);
        const total = pools.A + pools.B;
        const closed = betsClosedReason(tournament, match);
        matches.push({
            r, m, poolA: pools.A, poolB: pools.B, count: pools.count,
            oddsA: oddsFor(pools.A, pools.B), oddsB: oddsFor(pools.B, pools.A),
            probA: total ? Math.round(pools.A / total * 100) : 50,
            open: !closed, closedReason: closed,
            scheduledAt: match.scheduledAt || null,
            closesAt: match.scheduledAt ? match.scheduledAt - ECONOMY.betCloseMinutes * 60000 : null,
            locked: !!match.betsLocked
        });
    }));
    let myBets = [], coins = null;
    if (session) {
        myBets = betsData.bets.filter(b => b.tid === tournament.id && b.nickname === session.nickname)
            .map(b => ({ r: b.r, m: b.m, teamId: b.teamId, amount: b.amount, status: b.status, payout: b.payout || 0, date: b.date }));
        const db = peekJsonFile(DB_FILE, getDefaultDB());
        const me = (db.users || []).find(u => u.nickname === session.nickname);
        coins = me ? (me.coins || 0) : 0;
    }
    res.json({ success: true, rules: { min: ECONOMY.betMin, max: ECONOMY.betMax, houseCut: ECONOMY.houseCut, closeMinutes: ECONOMY.betCloseMinutes }, matches, myBets, coins });
});
app.post('/api/tournaments/:id/bet', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión para apostar." });
    const r = parseInt(req.body.roundIndex), m = parseInt(req.body.matchIndex);
    const amount = parseInt(req.body.amount);
    const teamId = String(req.body.teamId || '');
    if (!Number.isInteger(amount) || amount < ECONOMY.betMin) return res.json({ success: false, message: `La apuesta mínima es ${ECONOMY.betMin} ForjCoins.` });
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || !tournament.bracket[r] || !tournament.bracket[r][m]) return res.json({ success: false, message: "Combate no encontrado." });
    const match = tournament.bracket[r][m];
    const closed = betsClosedReason(tournament, match);
    if (closed) return res.json({ success: false, message: closed });
    if (teamId !== match.teamA && teamId !== match.teamB) return res.json({ success: false, message: "Elegí uno de los dos equipos." });
    // Los jugadores de los equipos que se enfrentan no pueden apostar en su propio combate.
    const teamsAll = readTeams().teams;
    const involved = [match.teamA, match.teamB].map(id => teamsAll.find(x => x.id === id)).filter(Boolean);
    if (involved.some(tm => tm.owner === session.nickname || (tm.members || []).includes(session.nickname))) return res.json({ success: false, message: "No podés apostar en un combate donde juega tu equipo." });
    const betsData = readBets();
    const key = betKey(tournament.id, r, m);
    const existing = betsData.bets.find(b => b.key === key && b.nickname === session.nickname && b.status === 'open');
    if (existing && existing.teamId !== teamId) return res.json({ success: false, message: "Ya apostaste al otro equipo en este combate." });
    const already = existing ? existing.amount : 0;
    if (already + amount > ECONOMY.betMax) return res.json({ success: false, message: `Máximo ${ECONOMY.betMax} ForjCoins por combate (ya tenés ${already}).` });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    const teamName = teamNameIn(tournament, teamId);
    if (!me || !addCoins(me, -amount, `Apuesta a ${teamName} (${tournament.name})`)) return res.json({ success: false, message: "No tenés suficientes ForjCoins." });
    bumpQuest(me, 'bet');
    if (existing) { existing.amount += amount; existing.date = Date.now(); }
    else betsData.bets.push({ id: crypto.randomBytes(8).toString('hex'), key, tid: tournament.id, r, m, teamA: match.teamA, teamB: match.teamB, teamId, nickname: session.nickname, amount, status: 'open', payout: 0, date: Date.now() });
    writeBets(betsData);
    writeDB(db);
    res.json({ success: true, coins: me.coins, total: already + amount });
});
// Staff: horario del combate (las apuestas cierran 5 min antes) y cierre manual
app.post('/api/tournaments/:id/match-time', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || (session.role !== 'admin' && session.role !== 'owner')) return res.json({ success: false, message: "Solo staff." });
    const r = parseInt(req.body.roundIndex), m = parseInt(req.body.matchIndex);
    const t = readTournaments();
    const tournament = t.tournaments.find(x => x.id === req.params.id);
    if (!tournament || !tournament.bracket[r] || !tournament.bracket[r][m]) return res.json({ success: false, message: "Combate no encontrado." });
    const match = tournament.bracket[r][m];
    if (req.body.time !== undefined) {
        if (req.body.time === null || req.body.time === '') match.scheduledAt = null;
        else {
            const ts = typeof req.body.time === 'number' ? req.body.time : new Date(req.body.time).getTime();
            if (!Number.isFinite(ts)) return res.json({ success: false, message: "Fecha inválida." });
            match.scheduledAt = ts;
        }
    }
    if (req.body.locked !== undefined) match.betsLocked = !!req.body.locked;
    writeTournaments(t);
    res.json({ success: true, scheduledAt: match.scheduledAt || null, locked: !!match.betsLocked });
});

// ============ FORJCOINS: BILLETERA ============
app.get('/api/economy/me', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const tours = readTournaments().tournaments;
    const bets = readBets().bets.filter(b => b.nickname === me.nickname).sort((a, b) => b.date - a.date).slice(0, 40).map(b => {
        const tour = tours.find(x => x.id === b.tid);
        return { tournamentId: b.tid, tournament: tour ? tour.name : 'Torneo eliminado', team: tour ? teamNameIn(tour, b.teamId) : '—', amount: b.amount, status: b.status, payout: b.payout || 0, date: b.date };
    });
    const day = todayKey();
    const counts = (me.earnDay && me.earnDay.day === day) ? me.earnDay.counts : {};
    res.json({
        success: true, coins: me.coins || 0, history: me.coinHistory || [], bets,
        today: {
            like: [counts.like || 0, ECONOMY.likeDailyMax], reply: [counts.reply || 0, ECONOMY.replyDailyMax], thread: [counts.thread || 0, ECONOMY.threadDailyMax]
        },
        rules: { like: ECONOMY.like, reply: ECONOMY.reply, replyMinChars: ECONOMY.replyMinChars, thread: ECONOMY.thread, threadMinChars: ECONOMY.threadMinChars, usefulThread: ECONOMY.usefulThread, tournamentWin: ECONOMY.tournamentWin, tournamentRunnerUp: ECONOMY.tournamentRunnerUp, likeReceived: ECONOMY.likeReceived }
    });
});
// Staff: dar (o el Desarrollador, quitar) ForjCoins. Ej: premio por reportar un bug.
app.post('/api/admin/coins', requireAdmin, (req, res) => {
    const session = getUserFromToken(req);
    const amount = parseInt(req.body.amount);
    const reason = cleanText(req.body.reason, 100) || 'Premio del staff';
    if (!Number.isInteger(amount) || amount === 0) return res.json({ success: false, message: "Cantidad inválida." });
    if (session.role !== 'owner' && (amount < 0 || amount > ECONOMY.staffGrantMax)) return res.json({ success: false, message: `Un admin puede dar entre 1 y ${ECONOMY.staffGrantMax} por vez.` });
    if (Math.abs(amount) > 100000) return res.json({ success: false, message: "Máximo 100000 por vez." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === String(req.body.nickname || '').toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    if (amount < 0 && target.coins + amount < 0) return res.json({ success: false, message: `Solo tiene ${target.coins}.` });
    addCoins(target, amount, `${reason} (por ${session.nickname})`);
    createNotification(db, target.nickname, amount > 0 ? "🪙 Recibiste ForjCoins" : "ForjCoins descontadas", `${amount > 0 ? '+' : ''}${amount} ForjCoins · ${reason}`, amount > 0 ? "success" : "warning");
    writeDB(db);
    res.json({ success: true, coins: target.coins });
});

// ============ FORO: LIKES Y "HILO UTIL" ============
app.post('/api/forum/thread/:id/like', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión para dar like." });
    const forum = readForum();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    if (thread.author === session.nickname) return res.json({ success: false, message: "No podés darle like a tu propio hilo." });
    if (!Array.isArray(thread.likes)) thread.likes = [];
    if (!Array.isArray(thread.rewardedLikes)) thread.rewardedLikes = [];
    const idx = thread.likes.indexOf(session.nickname);
    let liked, earned = 0;
    if (idx === -1) {
        thread.likes.push(session.nickname); liked = true;
        // Solo se premia el primer like de cada usuario a cada hilo (sacar y poner no suma).
        if (!thread.rewardedLikes.includes(session.nickname)) {
            thread.rewardedLikes.push(session.nickname);
            const db = readDB();
            const me = db.users.find(u => u.nickname === session.nickname);
            const author = db.users.find(u => u.nickname === thread.author);
            earned = earnCoins(me, 'like', ECONOMY.like, ECONOMY.likeDailyMax, 'Like a un hilo');
            bumpQuest(me, 'like');
            earnCoins(author, 'likeReceived', ECONOMY.likeReceived, ECONOMY.likeReceivedDailyMax, 'Like recibido en tu hilo');
            writeDB(db);
        }
    } else { thread.likes.splice(idx, 1); liked = false; }
    writeForum(forum);
    res.json({ success: true, liked, likes: thread.likes.length, earned });
});
app.post('/api/forum/thread/:id/useful', (req, res) => {
    const session = getUserFromToken(req);
    if (!session || (session.role !== 'admin' && session.role !== 'owner')) return res.json({ success: false, message: "Solo staff." });
    const forum = readForum();
    const thread = forum.threads.find(t => t.id === req.params.id);
    if (!thread) return res.json({ success: false, message: "Hilo no encontrado." });
    thread.useful = !thread.useful;
    if (thread.useful && !thread.usefulRewarded) {
        thread.usefulRewarded = true;
        const db = readDB();
        const author = db.users.find(u => u.nickname === thread.author);
        if (author) {
            addCoins(author, ECONOMY.usefulThread, 'Hilo marcado como útil: ' + thread.title);
            createNotification(db, author.nickname, "🪙 Hilo útil", `El staff marcó "${thread.title}" como útil. +${ECONOMY.usefulThread} ForjCoins.`, "success");
            writeDB(db);
        }
    }
    writeForum(forum);
    res.json({ success: true, useful: thread.useful });
});

// ============ TIENDA DE COSMETICOS ============
app.get('/api/shop', (req, res) => {
    const session = getUserFromToken(req);
    let me = null;
    if (session) me = readDB().users.find(u => u.nickname === session.nickname) || null;
    res.json({
        success: true, items: SHOP_ITEMS,
        coins: me ? me.coins : null, inventory: me ? me.inventory : [], equipped: me ? me.equipped : {}
    });
});
app.post('/api/shop/buy', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const item = SHOP_ITEMS.find(i => i.id === req.body.itemId);
    if (!item) return res.json({ success: false, message: "Ese objeto no existe." });
    if (item.crate) return res.json({ success: false, message: "Ese título solo sale de las Cajas FORJAREX." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    if (me.inventory.includes(item.id)) return res.json({ success: false, message: "Ya lo tenés." });
    if (!addCoins(me, -item.price, `Compra en la tienda: ${item.name}`)) return res.json({ success: false, message: `Te faltan ${item.price - me.coins} ForjCoins.` });
    me.inventory.push(item.id);
    me.equipped[item.type] = item.id; // se equipa al comprarlo
    writeDB(db);
    res.json({ success: true, coins: me.coins, inventory: me.inventory, equipped: me.equipped });
});
app.post('/api/shop/equip', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const slot = String(req.body.slot || '');
    if (!SHOP_SLOTS.includes(slot)) return res.json({ success: false, message: "Ranura inválida." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const itemId = req.body.itemId || null;
    if (itemId) {
        const item = SHOP_ITEMS.find(i => i.id === itemId && i.type === slot);
        if (!item || !me.inventory.includes(itemId)) return res.json({ success: false, message: "No tenés ese objeto." });
    }
    me.equipped[slot] = itemId;
    writeDB(db);
    res.json({ success: true, equipped: me.equipped });
});


// ============ TIENDA DE EQUIPOS ============
app.get('/api/team-shop', (req, res) => { res.json({ success: true, items: TEAM_SHOP_ITEMS, slots: TEAM_SLOTS }); });
app.post('/api/teams/:id/shop/buy', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const item = TEAM_SHOP_ITEMS.find(i => i.id === req.body.itemId);
    if (!item) return res.json({ success: false, message: "Ese objeto no existe." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (!(team.members || []).includes(session.nickname)) return res.json({ success: false, message: "Solo los miembros del equipo pueden comprar para el equipo." });
    if (team.inventory.includes(item.id)) return res.json({ success: false, message: "El equipo ya tiene ese objeto." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    if (!addCoins(me, -item.price, `Compra para el equipo ${team.name}: ${item.name}`)) return res.json({ success: false, message: `Te faltan ${item.price - (me.coins || 0)} ForjCoins.` });
    team.inventory.push(item.id);
    team.shopLog.unshift({ nick: me.nickname, itemId: item.id, name: item.name, type: item.type, price: item.price, date: Date.now() });
    team.shopLog = team.shopLog.slice(0, 200);
    if (team.owner === me.nickname) team.equipped[item.type] = item.id; // el dueño lo equipa al comprarlo
    else createNotification(db, team.owner, "🛍️ Compra para tu equipo", `${me.nickname} compró "${item.name}" para ${team.name}. Equipalo desde la página del equipo.`, "success");
    writeTeams(teams);
    writeDB(db);
    res.json({ success: true, coins: me.coins, inventory: team.inventory, equipped: team.equipped });
});
app.post('/api/teams/:id/shop/equip', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const slot = String(req.body.slot || '');
    if (!TEAM_SLOTS.includes(slot)) return res.json({ success: false, message: "Ranura inválida." });
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    if (team.owner !== session.nickname) return res.json({ success: false, message: "Solo el dueño del equipo puede equipar objetos." });
    const itemId = req.body.itemId || null;
    if (itemId) {
        const item = TEAM_SHOP_ITEMS.find(i => i.id === itemId && i.type === slot);
        if (!item || !team.inventory.includes(itemId)) return res.json({ success: false, message: "El equipo no tiene ese objeto." });
    }
    team.equipped[slot] = itemId;
    writeTeams(teams);
    res.json({ success: true, equipped: team.equipped });
});

// ============ TIENDA DE SERVIDORES (comunidades) ============
// Mismo catálogo que los equipos. Compran el dueño y los seguidores de la
// comunidad con sus ForjCoins; solo el dueño del servidor equipa. Queda historial.
app.post('/api/servers/:id/shop/buy', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const item = TEAM_SHOP_ITEMS.find(i => i.id === req.body.itemId);
    if (!item) return res.json({ success: false, message: "Ese objeto no existe." });
    const servers = readServers();
    const srv = servers.servers.find(x => x.id === req.params.id);
    if (!srv) return res.json({ success: false, message: "Servidor no encontrado." });
    if (srv.owner !== session.nickname && !(srv.followers || []).includes(session.nickname)) return res.json({ success: false, message: "Solo el dueño y los seguidores de la comunidad pueden comprar para el servidor." });
    if (srv.inventory.includes(item.id)) return res.json({ success: false, message: "El servidor ya tiene ese objeto." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    if (!addCoins(me, -item.price, `Compra para el servidor ${srv.name}: ${item.name}`)) return res.json({ success: false, message: `Te faltan ${item.price - (me.coins || 0)} ForjCoins.` });
    srv.inventory.push(item.id);
    srv.shopLog.unshift({ nick: me.nickname, itemId: item.id, name: item.name, type: item.type, price: item.price, date: Date.now() });
    srv.shopLog = srv.shopLog.slice(0, 200);
    if (srv.owner === me.nickname) srv.equipped[item.type] = item.id;
    else createNotification(db, srv.owner, "🛍️ Compra para tu servidor", `${me.nickname} compró "${item.name}" para ${srv.name}. Equipalo desde la página del servidor.`, "success");
    writeServers(servers);
    writeDB(db);
    res.json({ success: true, coins: me.coins, inventory: srv.inventory, equipped: srv.equipped });
});
app.post('/api/servers/:id/shop/equip', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const slot = String(req.body.slot || '');
    if (!TEAM_SLOTS.includes(slot)) return res.json({ success: false, message: "Ranura inválida." });
    const servers = readServers();
    const srv = servers.servers.find(x => x.id === req.params.id);
    if (!srv) return res.json({ success: false, message: "Servidor no encontrado." });
    if (srv.owner !== session.nickname) return res.json({ success: false, message: "Solo el dueño del servidor puede equipar objetos." });
    const itemId = req.body.itemId || null;
    if (itemId) {
        const item = TEAM_SHOP_ITEMS.find(i => i.id === itemId && i.type === slot);
        if (!item || !srv.inventory.includes(itemId)) return res.json({ success: false, message: "El servidor no tiene ese objeto." });
    }
    srv.equipped[slot] = itemId;
    writeServers(servers);
    res.json({ success: true, equipped: srv.equipped });
});
// ============ CAJAS FORJAREX ============
function crateView(c, inventory) {
    return { id: c.id, name: c.name, price: c.price, color: c.color, refundPct: Math.round(c.refund * 100), odds: c.odds,
        items: SHOP_ITEMS.filter(i => i.crate).map(i => ({ id: i.id, name: i.name, rarity: i.rarity, owned: !!(inventory && inventory.includes(i.id)),
            chance: Math.round(c.odds[i.rarity] / SHOP_ITEMS.filter(x => x.crate && x.rarity === i.rarity).length * 100) / 100 })) };
}
app.get('/api/crates', (req, res) => {
    const session = getUserFromToken(req);
    const me = session ? readDB().users.find(u => u.nickname === session.nickname) : null;
    res.json({ success: true, rarityName: CRATE_RARITY_NAME, coins: me ? me.coins : null, equippedTitle: me && me.equipped ? me.equipped.title || null : null,
        crates: CRATES.map(c => crateView(c, me ? me.inventory : [])) });
});
app.post('/api/crates/:id/open', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const crate = CRATES.find(c => c.id === req.params.id);
    if (!crate) return res.json({ success: false, message: "Esa caja no existe." });
    if (!rateLimitOk('crate:' + session.nickname, 20, 60000)) return res.json({ success: false, message: "Esperá un momento antes de abrir otra." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    if (!addCoins(me, -crate.price, `Abriste una ${crate.name}`)) return res.json({ success: false, message: `Te faltan ${crate.price - me.coins} ForjCoins.` });
    // sorteo: primero la rareza (segun las odds), despues un titulo de esa rareza
    let roll = crypto.randomInt(0, 100000) / 1000, rarity = 'comun';
    for (const r of CRATE_RARITIES) { if (roll < crate.odds[r]) { rarity = r; break; } roll -= crate.odds[r]; }
    const pool = SHOP_ITEMS.filter(i => i.crate && i.rarity === rarity);
    const item = pool[crypto.randomInt(0, pool.length)];
    const dup = me.inventory.includes(item.id);
    let refund = 0;
    if (dup) { refund = Math.round(crate.price * crate.refund); addCoins(me, refund, `Título repetido (${item.name}) de ${crate.name}`); }
    else me.inventory.push(item.id);
    if (!dup && (rarity === 'epico' || rarity === 'legendario'))
        pushActivity(db, 'caja', `🎁 ${me.nickname} sacó «${item.name}» (${CRATE_RARITY_NAME[rarity]}) de una ${crate.name}`, me.nickname);
    writeDB(db);
    res.json({ success: true, item: { id: item.id, name: item.name, rarity, rarityName: CRATE_RARITY_NAME[rarity] }, dup, refund, coins: me.coins });
});

// ============ PERFIL: MURO Y HIGHLIGHTS ============
const WALL_DIR = path.join(__dirname, 'uploads', 'wall');
try { fs.mkdirSync(WALL_DIR, { recursive: true }); } catch (e) {}
const WALL_MAX_POSTS = 50;
const WALL_DAILY_MAX = 10;
const WALL_IMG_MAX = 2 * 1024 * 1024;
const WALL_URL_RE = /^\/uploads\/wall\/[a-f0-9]{32}\.(png|jpg|gif|webp)$/;
// Guarda la imagen como archivo (no en la base) verificando que de verdad sea una imagen.
function saveWallImage(dataUrl) {
    if (!isValidImage(dataUrl)) return null;
    const b64 = dataUrl.slice(dataUrl.indexOf(',') + 1);
    const buf = Buffer.from(b64, 'base64');
    if (!buf.length || buf.length > WALL_IMG_MAX) return null;
    let ext = null;
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) ext = 'png';
    else if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) ext = 'jpg';
    else if (buf.slice(0, 4).toString('ascii') === 'GIF8') ext = 'gif';
    else if (buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') ext = 'webp';
    if (!ext) return null;
    const name = crypto.randomBytes(16).toString('hex') + '.' + ext;
    fs.writeFileSync(path.join(WALL_DIR, name), buf);
    return '/uploads/wall/' + name;
}
function deleteWallImage(url) {
    if (!url || !WALL_URL_RE.test(url)) return;
    try { fs.unlinkSync(path.join(WALL_DIR, path.basename(url))); } catch (e) {}
}
app.post('/api/users/me/wall', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const text = cleanText(req.body.text, 1000);
    const videoUrl = cleanText(req.body.video, 300);
    const video = videoUrl ? youtubeId(videoUrl) : null;
    if (videoUrl && !video) return res.json({ success: false, message: "Link de video inválido. Pegá un link de YouTube." });
    if (req.body.image && !isValidImage(req.body.image)) return res.json({ success: false, message: "Imagen inválida (PNG, JPG, GIF o WEBP de hasta 2MB)." });
    if (!text && !req.body.image && !video) return res.json({ success: false, message: "Escribí algo, subí una imagen o pegá un video." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const day = todayKey();
    if (!me.wallDay || me.wallDay.day !== day) me.wallDay = { day, n: 0 };
    if (me.wallDay.n >= WALL_DAILY_MAX) return res.json({ success: false, message: `Máximo ${WALL_DAILY_MAX} publicaciones por día.` });
    let image = null;
    if (req.body.image) { image = saveWallImage(req.body.image); if (!image) return res.json({ success: false, message: "La imagen no es válida o pesa más de 2MB." }); }
    me.wallDay.n++;
    bumpQuest(me, 'wall');
    me.wallPosts.push({ id: crypto.randomBytes(8).toString('hex'), text, image, video, date: Date.now() });
    if (text) notifyMentions(db, text, me.nickname, 'en su muro');
    me.wallPosts.sort((a, b) => b.date - a.date);
    while (me.wallPosts.length > WALL_MAX_POSTS) deleteWallImage(me.wallPosts.pop().image);
    writeDB(db);
    res.json({ success: true });
});
app.delete('/api/users/:nick/wall/:postId', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (target.nickname !== session.nickname && !isStaff) return res.json({ success: false, message: "No autorizado." });
    const idx = target.wallPosts.findIndex(p => p.id === req.params.postId);
    if (idx === -1) return res.json({ success: false, message: "Publicación no encontrada." });
    deleteWallImage(target.wallPosts[idx].image);
    target.wallPosts.splice(idx, 1);
    writeDB(db);
    res.json({ success: true });
});
// Editar el texto de una publicacion del muro (el dueño del muro o el staff)
app.put('/api/users/:nick/wall/:postId', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (target.nickname !== session.nickname && !isStaff) return res.json({ success: false, message: "No autorizado." });
    const post = (target.wallPosts || []).find(p => p.id === req.params.postId);
    if (!post) return res.json({ success: false, message: "Publicación no encontrada." });
    const text = cleanText(req.body.text, 1000);
    if (!text && !post.image && !post.video) return res.json({ success: false, message: "La publicación no puede quedar vacía." });
    const prev = post.text;
    post.text = text; post.editedAt = Date.now(); post.editedBy = session.nickname;
    if (text) notifyMentions(db, text, target.nickname, 'en su muro', prev);
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/users/me/highlights', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const video = youtubeId(req.body.url);
    if (!video) return res.json({ success: false, message: "Pegá un link de YouTube válido." });
    const title = cleanText(req.body.title, 60);
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    if (me.highlights.some(h => h.video === video)) return res.json({ success: false, message: "Ese video ya está anclado." });
    if (me.highlights.length >= 6) return res.json({ success: false, message: "Máximo 6 highlights. Sacá uno primero." });
    me.highlights.push({ video, title, date: Date.now() });
    writeDB(db);
    res.json({ success: true });
});
app.delete('/api/users/:nick/highlights/:video', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const target = db.users.find(u => u.nickname.toLowerCase() === req.params.nick.toLowerCase());
    if (!target) return res.json({ success: false, message: "Usuario no encontrado." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    if (target.nickname !== session.nickname && !isStaff) return res.json({ success: false, message: "No autorizado." });
    target.highlights = target.highlights.filter(h => h.video !== req.params.video);
    writeDB(db);
    res.json({ success: true });
});

// ============ VINCULACION CON STEAM (OpenID oficial de Steam) ============
// El usuario inicia sesion en la pagina de Steam; Steam nos confirma su
// SteamID. Nunca vemos ni pedimos su contraseña de Steam.
const STEAM_OPENID = 'https://steamcommunity.com/openid/login';
const steamStates = new Map(); // state -> { nickname, returnTo, expires }
setInterval(() => { const now = Date.now(); for (const [k, v] of steamStates) if (v.expires < now) steamStates.delete(k); }, 5 * 60 * 1000);
function publicOrigin(req) {
    if (PUBLIC_URL) return PUBLIC_URL.replace(/\/+$/, '');
    return `${req.protocol}://${req.get('host')}`;
}
function httpsRequest(url, { method = 'GET', body = null, headers = {} } = {}) {
    return new Promise((resolve, reject) => {
        const r = https.request(url, { method, headers, timeout: 8000 }, resp => {
            let data = '';
            resp.setEncoding('utf8');
            resp.on('data', c => { data += c; if (data.length > 200000) r.destroy(); });
            resp.on('end', () => resolve({ status: resp.statusCode, body: data }));
        });
        r.on('timeout', () => r.destroy(new Error('timeout')));
        r.on('error', reject);
        if (body) r.write(body);
        r.end();
    });
}
app.post('/api/steam/link-start', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const state = crypto.randomBytes(16).toString('hex');
    const origin = publicOrigin(req);
    const returnTo = `${origin}/api/steam/callback?state=${state}`;
    steamStates.set(state, { nickname: session.nickname, returnTo, expires: Date.now() + 10 * 60 * 1000 });
    const params = new URLSearchParams({
        'openid.ns': 'http://specs.openid.net/auth/2.0',
        'openid.mode': 'checkid_setup',
        'openid.return_to': returnTo,
        'openid.realm': origin,
        'openid.identity': 'http://specs.openid.net/auth/2.0/identifier_select',
        'openid.claimed_id': 'http://specs.openid.net/auth/2.0/identifier_select'
    });
    res.json({ success: true, url: `${STEAM_OPENID}?${params.toString()}` });
});
app.get('/api/steam/callback', async (req, res) => {
    const st = steamStates.get(String(req.query.state || ''));
    if (!st || st.expires < Date.now()) return res.redirect('/dashboard?steam=expirado');
    steamStates.delete(String(req.query.state));
    const back = (code) => res.redirect(`/perfil/${encodeURIComponent(st.nickname)}?steam=${code}`);
    try {
        if (req.query['openid.mode'] !== 'id_res') return back('cancelado');
        if (req.query['openid.return_to'] !== st.returnTo) return back('error');
        const m = String(req.query['openid.claimed_id'] || '').match(/^https?:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/);
        if (!m) return back('error');
        // Le preguntamos a Steam si la respuesta es autentica (evita que alguien la falsifique).
        const verify = new URLSearchParams();
        for (const [k, v] of Object.entries(req.query)) if (k.startsWith('openid.')) verify.set(k, String(v));
        verify.set('openid.mode', 'check_authentication');
        const body = verify.toString();
        const r = await httpsRequest(STEAM_OPENID, { method: 'POST', body, headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) } });
        if (!/is_valid\s*:\s*true/.test(r.body)) return back('error');
        const steamId = m[1];
        let steamName = null;
        try {
            const p = await httpsRequest(`https://steamcommunity.com/profiles/${steamId}/?xml=1`);
            const nm = p.body.match(/<steamID><!\[CDATA\[([\s\S]*?)\]\]><\/steamID>/);
            if (nm) steamName = nm[1].trim().slice(0, 40) || null;
        } catch (e) {}
        const db = readDB();
        const other = db.users.find(u => u.steamId === steamId && u.nickname !== st.nickname);
        if (other) return back('en_uso');
        const me = db.users.find(u => u.nickname === st.nickname);
        if (!me) return res.redirect('/');
        me.steamId = steamId; me.steamName = steamName;
        writeDB(db);
        return back('ok');
    } catch (e) {
        console.error('[steam] error de verificacion:', e.message);
        return back('error');
    }
});
app.post('/api/steam/unlink', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    me.steamId = null; me.steamName = null;
    writeDB(db);
    res.json({ success: true });
});

// ============================================================
//  REPORTES DE JUGADORES
//  Cualquiera puede reportar (sin cuenta). Solo el staff los ve.
// ============================================================
const REPORTS_FILE = path.join(DATA_DIR, 'reports.json');
const REPORT_REASONS = ['Wallhack', 'Aimbot', 'Speedhack', 'Otros trucos', 'Abuso de bugs', 'Conducta tóxica', 'Otro'];
const REPORT_STATUSES = ['pending', 'review', 'resolved', 'dismissed'];
const reportRate = new Map(); // ip -> [timestamps]
function readReports() {
    const d = makeJsonFile(REPORTS_FILE, { reports: [] });
    if (!Array.isArray(d.reports)) d.reports = [];
    return d;
}
function writeReports(d) { saveJson(REPORTS_FILE, d); }
const STEAM_URL_RE = /^https?:\/\/(www\.)?steamcommunity\.com\/(id\/[A-Za-z0-9_-]{2,64}|profiles\/\d{17})\/?$/;
const HTTP_URL_RE = /^https?:\/\/[^\s<>"']{4,300}$/;
app.post('/api/reports', (req, res) => {
    const ip = req.ip || 'unknown';
    const now = Date.now();
    const recent = (reportRate.get(ip) || []).filter(t => now - t < 60 * 60 * 1000);
    if (recent.length >= 5) return res.json({ success: false, message: "Mandaste muchos reportes. Probá en una hora." });
    const cap = captchaStore.get(ip);
    if (!cap || cap.expires < now) return res.json({ success: false, message: "El captcha expiró. Pedí uno nuevo." });
    if (parseInt(req.body.captchaAnswer) !== cap.expected) { captchaStore.delete(ip); return res.json({ success: false, message: "Captcha incorrecto." }); }
    captchaStore.delete(ip);
    const nick = cleanText(req.body.nick, 32);
    const reason = String(req.body.reason || '');
    const details = cleanText(req.body.details, 1500);
    let steam = cleanText(req.body.steam, 120);
    let evidence = cleanText(req.body.evidence, 300);
    if (nick.length < 2) return res.json({ success: false, message: "Poné el nick del jugador." });
    if (!REPORT_REASONS.includes(reason)) return res.json({ success: false, message: "Elegí un motivo." });
    if (details.length < 10) return res.json({ success: false, message: "Contá un poco más qué pasó (mínimo 10 letras)." });
    if (steam && !STEAM_URL_RE.test(steam)) return res.json({ success: false, message: "El perfil de Steam tiene que ser un link de steamcommunity.com/id/... o /profiles/..." });
    if (evidence && !HTTP_URL_RE.test(evidence)) return res.json({ success: false, message: "La prueba tiene que ser un link (YouTube, imgur, etc.)." });
    const session = getUserFromToken(req);
    const data = readReports();
    const report = {
        id: crypto.randomBytes(6).toString('hex'), nick, steam: steam || null, reason, details, evidence: evidence || null,
        reporter: session ? session.nickname : null,
        ipHash: crypto.createHash('sha256').update('FORJ_REPORT|' + ip).digest('hex').slice(0, 16),
        date: now, status: 'pending', notes: [], handledBy: null, updatedAt: now
    };
    data.reports.push(report);
    if (data.reports.length > 5000) data.reports.splice(0, data.reports.length - 5000);
    writeReports(data);
    recent.push(now); reportRate.set(ip, recent);
    res.json({ success: true, id: report.id });
});
app.get('/api/admin/reports', requireAdmin, (req, res) => {
    const db = readDB();
    const status = String(req.query.status || '');
    const all = readReports().reports;
    const counts = Object.fromEntries(REPORT_STATUSES.map(s => [s, all.filter(r => r.status === s).length]));
    const list = all.filter(r => !status || r.status === status).sort((a, b) => b.date - a.date).slice(0, 300).map(r => {
        const u = db.users.find(x => x.nickname.toLowerCase() === r.nick.toLowerCase());
        const sameNick = all.filter(x => x.nick.toLowerCase() === r.nick.toLowerCase()).length;
        const { ipHash, ...pub } = r;
        return { ...pub, totalReports: sameNick, account: u ? { nickname: u.nickname, status: u.status, role: u.role } : null };
    });
    res.json({ success: true, reports: list, counts, reasons: REPORT_REASONS });
});
app.post('/api/admin/reports/:id', requireAdmin, (req, res) => {
    const session = getUserFromToken(req);
    const data = readReports();
    const r = data.reports.find(x => x.id === req.params.id);
    if (!r) return res.json({ success: false, message: "Reporte no encontrado." });
    const status = req.body.status;
    const note = cleanText(req.body.note, 500);
    if (status !== undefined) {
        if (!REPORT_STATUSES.includes(status)) return res.json({ success: false, message: "Estado inválido." });
        r.status = status; r.handledBy = session.nickname;
    }
    if (note) r.notes.push({ by: session.nickname, text: note, date: Date.now() });
    r.updatedAt = Date.now();
    writeReports(data);
    // Si el que reporto tenia cuenta, le avisamos cuando se cierra.
    if ((status === 'resolved' || status === 'dismissed') && r.reporter) {
        const db = readDB();
        createNotification(db, r.reporter, "Tu reporte fue revisado", `El reporte contra ${r.nick} fue ${status === 'resolved' ? 'resuelto' : 'descartado'} por el staff. ¡Gracias!`, "info");
        writeDB(db);
    }
    res.json({ success: true });
});
app.get('/reportar', (req, res) => { sendPage(res, 'reportar.html', pageMeta('reportar')); });

// ============================================================
//  MISIONES DIARIAS Y SEMANALES
//  Se cuentan solas cuando el jugador hace cosas en la web; el premio
//  se reclama desde el panel (pestaña ForjCoins).
// ============================================================
const QUESTS = [
    { id: 'd_reply3', period: 'day', kind: 'reply', goal: 3, reward: 15, name: 'Respondé 3 hilos del foro' },
    { id: 'd_like5', period: 'day', kind: 'like', goal: 5, reward: 10, name: 'Dale like a 5 hilos' },
    { id: 'd_wall1', period: 'day', kind: 'wall', goal: 1, reward: 10, name: 'Publicá algo en tu muro' },
    { id: 'w_bet1', period: 'week', kind: 'bet', goal: 1, reward: 50, name: 'Apostá en un torneo' },
    { id: 'w_thread2', period: 'week', kind: 'thread', goal: 2, reward: 40, name: 'Creá 2 hilos en el foro' },
    { id: 'w_reply15', period: 'week', kind: 'reply', goal: 15, reward: 60, name: 'Respondé 15 veces en el foro' },
    { id: 'w_comment3', period: 'week', kind: 'comment', goal: 3, reward: 25, name: 'Comentá 3 perfiles' },
    { id: 'w_scrim1', period: 'week', kind: 'scrim', goal: 1, reward: 40, name: 'Jugá una scrim con tu equipo' },
    // ---- MISIONES POR JUGAR (se cuentan con el launcher activo en un servidor con FORJAREX) ----
    // play: true = misión de juego (se muestran primero). xp = XP extra al cobrarla.
    // div: el contador se guarda en segundos y se muestra en minutos.
    { id: 'd_kill50', period: 'day', kind: 'kill', goal: 50, reward: 25, xp: 150, play: true, name: 'Hacé 50 kills' },
    { id: 'd_round10', period: 'day', kind: 'roundwin', goal: 10, reward: 20, xp: 120, play: true, name: 'Ganá 10 rondas' },
    { id: 'd_hs15', period: 'day', kind: 'hs', goal: 15, reward: 20, xp: 100, play: true, name: 'Hacé 15 headshots' },
    { id: 'd_play60', period: 'day', kind: 'playsec', div: 60, goal: 60, reward: 20, xp: 100, play: true, name: 'Jugá 1 hora protegido' },
    { id: 'w_kill400', period: 'week', kind: 'kill', goal: 400, reward: 150, xp: 800, play: true, name: 'Hacé 400 kills en la semana' },
    { id: 'w_round80', period: 'week', kind: 'roundwin', goal: 80, reward: 120, xp: 600, play: true, name: 'Ganá 80 rondas en la semana' },
    { id: 'w_play420', period: 'week', kind: 'playsec', div: 60, goal: 420, reward: 120, xp: 600, play: true, name: 'Jugá 7 horas protegido en la semana' }
];
// Misión del ARMA DEL DIA: cambia cada día (misma arma para todos).
const WEAPON_OF_DAY = [['deagle', 20], ['awp', 12], ['ak47', 30], ['m4a1', 30], ['usp', 20], ['scout', 12], ['knife', 3], ['famas', 20], ['glock', 15], ['mp5', 20], ['galil', 20], ['he', 4], ['m3', 12], ['p90', 20]];
const WEAPON_LABEL = { ak47: 'AK-47', m4a1: 'M4A1', awp: 'AWP', scout: 'Scout', deagle: 'Desert Eagle', usp: 'USP', glock: 'Glock', famas: 'FAMAS', galil: 'Galil', mp5: 'MP5', p90: 'P90', m3: 'M3', knife: 'cuchillo', he: 'granada HE' };
function questList() {
    const day = todayKey();
    const idx = parseInt(crypto.createHash('md5').update('wod' + day).digest('hex').slice(0, 6), 16) % WEAPON_OF_DAY.length;
    const [w, goal] = WEAPON_OF_DAY[idx];
    const wod = { id: 'd_wod', period: 'day', kind: 'wk_' + w, weapon: w, goal, reward: 30, xp: 150, play: true,
        name: w === 'knife' ? `Arma del día: hacé ${goal} kills con cuchillo` : `Arma del día: hacé ${goal} kills con ${w === 'he' ? 'granada HE' : WEAPON_LABEL[w]}` };
    return [wod, ...QUESTS];
}
function questProgress(q, x) { return Math.floor(((x.period === 'day' ? q.d : q.w)[x.kind] || 0) / (x.div || 1)); }
function weekKey() {
    // Semana que arranca el lunes, en hora de Argentina.
    const d = new Date(Date.now() - 3 * 3600 * 1000);
    const day = (d.getUTCDay() + 6) % 7;
    d.setUTCDate(d.getUTCDate() - day);
    return d.toISOString().slice(0, 10);
}
function questState(user) {
    const day = todayKey(), week = weekKey();
    if (!user.quests || typeof user.quests !== 'object') user.quests = {};
    const q = user.quests;
    if (q.day !== day) { q.day = day; q.d = {}; q.claimedD = []; }
    if (q.week !== week) { q.week = week; q.w = {}; q.claimedW = []; }
    q.d = q.d || {}; q.w = q.w || {}; q.claimedD = q.claimedD || []; q.claimedW = q.claimedW || [];
    return q;
}
function bumpQuest(user, kind, n = 1) {
    if (!user) return;
    const q = questState(user);
    q.d[kind] = (q.d[kind] || 0) + n;
    q.w[kind] = (q.w[kind] || 0) + n;
}
app.get('/api/quests', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const q = questState(me);
    const list = questList().map(x => {
        const progress = Math.min(x.goal, questProgress(q, x));
        const claimed = (x.period === 'day' ? q.claimedD : q.claimedW).includes(x.id);
        return { ...x, progress, claimed, done: progress >= x.goal };
    });
    const now = new Date(Date.now() - 3 * 3600 * 1000);
    const dayReset = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1) + 3 * 3600 * 1000;
    const weekReset = new Date(weekKey() + 'T03:00:00Z').getTime() + 7 * 86400000;
    res.json({ success: true, quests: list, dayReset, weekReset });
});
app.post('/api/quests/:id/claim', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const quest = questList().find(x => x.id === req.params.id);
    if (!quest) return res.json({ success: false, message: "Misión no encontrada." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const q = questState(me);
    const claimedList = quest.period === 'day' ? q.claimedD : q.claimedW;
    if (claimedList.includes(quest.id)) return res.json({ success: false, message: "Ya reclamaste esta misión." });
    if (questProgress(q, quest) < quest.goal) return res.json({ success: false, message: "Todavía no la completaste." });
    claimedList.push(quest.id);
    const lvlBefore = levelInfo(me).n;
    addCoins(me, quest.reward, `Misión: ${quest.name}`);
    if (quest.xp) me.xpBonus = (Number(me.xpBonus) || 0) + quest.xp;
    const lv = levelInfo(me);
    if (lv.n > lvlBefore) createNotification(db, me.nickname, `⬆️ ¡Nivel ${lv.n}!`, `Subiste a nivel ${lv.n} (${lv.tier}).`, 'success');
    writeDB(db);
    res.json({ success: true, coins: me.coins, reward: quest.reward, xp: quest.xp || 0, level: lv });
});

// ============================================================
//  LOGROS AUTOMATICOS
//  Se revisan solos (como mucho una vez por minuto por jugador) y al
//  desbloquear uno se avisa y se paga el premio.
// ============================================================
const ACHIEVEMENTS = [
    { id: 'primer_hilo', icon: '✍️', name: 'Primer hilo', desc: 'Creaste tu primer hilo en el foro', reward: 20, test: s => s.threads >= 1 },
    { id: 'foro_10', icon: '💬', name: 'Conversador', desc: '10 respuestas en el foro', reward: 30, test: s => s.replies >= 10 },
    { id: 'foro_100', icon: '📣', name: 'Voz de la comunidad', desc: '100 respuestas en el foro', reward: 150, test: s => s.replies >= 100 },
    { id: 'likes_10', icon: '👍', name: 'Popular', desc: 'Recibiste 10 likes', reward: 40, test: s => s.likesReceived >= 10 },
    { id: 'seguidores_10', icon: '⭐', name: 'Influencer', desc: '10 seguidores', reward: 60, test: s => s.followers >= 10 },
    { id: 'equipo', icon: '🛡️', name: 'Escuadra', desc: 'Formás parte de un equipo', reward: 20, test: s => s.inTeam },
    { id: 'torneo_1', icon: '🎮', name: 'Debut competitivo', desc: 'Jugaste tu primer torneo', reward: 50, test: s => s.tournamentsPlayed >= 1 },
    { id: 'campeon', icon: '🏆', name: 'Campeón', desc: 'Ganaste un torneo', reward: 200, test: s => s.tournamentsWon >= 1 },
    { id: 'scrim_1', icon: '🤝', name: 'Sparring', desc: 'Jugaste tu primera scrim', reward: 30, test: s => s.scrims >= 1 },
    { id: 'scrim_win', icon: '🥇', name: 'Primera victoria', desc: 'Ganaste una scrim con resultado oficial', reward: 40, test: s => s.scrimWins >= 1 },
    { id: 'scrim_win10', icon: '⚔️', name: 'Rompe rivales', desc: 'Ganaste 10 scrims oficiales', reward: 150, test: s => s.scrimWins >= 10 },
    { id: 'apuesta_ganada', icon: '🎯', name: 'Ojo de halcón', desc: 'Ganaste una apuesta', reward: 30, test: s => s.betsWon >= 1 },
    { id: 'coleccionista', icon: '🛍️', name: 'Coleccionista', desc: '5 cosméticos en tu inventario', reward: 50, test: s => s.items >= 5 },
    { id: 'steam', icon: '🔗', name: 'Conectado', desc: 'Vinculaste tu cuenta de Steam', reward: 20, test: s => s.steam },
    { id: 'horas_10', icon: '⏱️', name: 'Calentando', desc: '10 horas jugadas con FORJAREX', reward: 50, test: s => s.playtime >= 36000 },
    { id: 'horas_100', icon: '🔥', name: 'Viciado', desc: '100 horas jugadas con FORJAREX', reward: 250, test: s => s.playtime >= 360000 },
    { id: 'veterano_30', icon: '📅', name: 'Veterano', desc: '30 días en FORJAREX', reward: 50, test: s => s.days >= 30 },
    { id: 'aniversario', icon: '🎂', name: '1 año en FORJAREX', desc: 'Un año en la comunidad', reward: 300, test: s => s.days >= 365 },
    // --- Combate (se otorgan con las stats del juego) ---
    { id: 'kills_100', icon: '🔫', name: 'Primera sangre', desc: '100 kills en servidores FORJAREX', reward: 40, test: s => s.kills >= 100 },
    { id: 'kills_1000', icon: '💀', name: 'Mil caídos', desc: '1000 kills', reward: 150, test: s => s.kills >= 1000 },
    { id: 'kills_5000', icon: '☠️', name: 'Leyenda', desc: '5000 kills', reward: 400, test: s => s.kills >= 5000 },
    { id: 'hs_500', icon: '🧠', name: 'Puntería', desc: '500 headshots', reward: 150, test: s => s.hsTotal >= 500 },
    { id: 'hs_master', icon: '🎯', name: 'Francotirador', desc: '50% de HS con 200+ kills', reward: 200, test: s => s.kills >= 200 && s.hsRate >= 50 },
    { id: 'kd_2', icon: '⚡', name: 'Letal', desc: 'K/D 2.0 o más con 200+ kills', reward: 200, test: s => s.kills >= 200 && s.kd >= 2 },
    { id: 'rounds_500', icon: '🏅', name: 'Clavado', desc: '500 rondas ganadas', reward: 150, test: s => s.roundsWon >= 500 },
    { id: 'weapon_500', icon: '🥇', name: 'Maestro del arma', desc: '500 kills con una misma arma', reward: 180, test: s => s.topWeapon >= 500 }
];
const achCheckAt = new Map();
function userStats(user) {
    const nick = user.nickname;
    const forum = peekJsonFile(FORUM_FILE, { threads: [] });
    let threads = 0, replies = 0, likesReceived = (user.likes || []).length;
    for (const t of forum.threads || []) {
        if (t.author === nick) { threads++; likesReceived += (t.likes || []).length; }
        for (const r of t.replies || []) if (r.author === nick) replies++;
    }
    const teamsAll = peekJsonFile(TEAMS_FILE, { teams: [] }).teams || [];
    const myTeams = teamsAll.filter(t => (t.members || []).includes(nick));
    const myTeamIds = new Set(myTeams.map(t => t.id));
    let tournamentsPlayed = 0, tournamentsWon = 0;
    for (const tr of peekJsonFile(TOURNAMENTS_FILE, { tournaments: [] }).tournaments || []) {
        if ((tr.bracket || []).length && (tr.teams || []).some(id => myTeamIds.has(id))) tournamentsPlayed++;
        if (tr.winner && myTeamIds.has(tr.winner)) tournamentsWon++;
    }
    const allScrims = peekJsonFile(SCRIMS_FILE, { scrims: [] }).scrims || [];
    const scrims = allScrims.filter(s => ['matched', 'pending', 'disputed', 'finished'].includes(s.status) && s.date < Date.now() && (myTeamIds.has(s.teamId) || myTeamIds.has(s.opponentId))).length;
    const scrimWins = allScrims.filter(s => s.status === 'finished' && s.result && s.result.official && !s.result.noRank && ((myTeamIds.has(s.teamId) && s.result.scoreA > s.result.scoreB) || (myTeamIds.has(s.opponentId) && s.result.scoreB > s.result.scoreA))).length;
    const betsWon = (peekJsonFile(BETS_FILE, { bets: [] }).bets || []).filter(b => b.nickname === nick && b.status === 'won').length;
    const cs = user.stats || {};
    return {
        threads, replies, likesReceived, followers: (user.followers || []).length, inTeam: myTeams.length > 0,
        tournamentsPlayed, tournamentsWon, scrims, scrimWins, betsWon, items: (user.inventory || []).length, steam: !!user.steamId,
        playtime: user.totalPlaytime || 0, days: Math.floor((Date.now() - (user.registeredAt || Date.now())) / 86400000),
        kills: cs.kills || 0, hsTotal: cs.hs || 0,
        kd: (cs.kills || 0) / Math.max(cs.deaths || 0, 1),
        hsRate: (cs.kills || 0) ? ((cs.hs || 0) / cs.kills) * 100 : 0,
        roundsWon: cs.roundsWon || 0,
        topWeapon: Math.max(0, ...Object.values(cs.weapons || {}))
    };
}
// Revisa logros nuevos. Devuelve true si cambio algo (hay que guardar la base).
function checkAchievements(db, user, force) {
    if (!user) return false;
    const last = achCheckAt.get(user.nickname) || 0;
    if (!force && Date.now() - last < 60000) return false;
    achCheckAt.set(user.nickname, Date.now());
    if (!Array.isArray(user.achievements)) user.achievements = [];
    const stats = userStats(user);
    let changed = false;
    const unlocked = [];
    for (const a of ACHIEVEMENTS) {
        if (user.achievements.some(x => x.id === a.id)) continue;
        if (!a.test(stats)) continue;
        user.achievements.push({ id: a.id, date: Date.now() });
        addCoins(user, a.reward, `Logro desbloqueado: ${a.name}`);
        createNotification(db, user.nickname, `🏅 Logro: ${a.name}`, `${a.desc}. +${a.reward} ForjCoins.`, "success");
        unlocked.push(a.name);
        changed = true;
    }
    // una sola linea en la franja "en vivo" aunque desbloquee varios de golpe
    if (unlocked.length) pushActivity(db, 'logro', `🏅 ${user.nickname} desbloqueó «${unlocked[unlocked.length - 1]}»${unlocked.length > 1 ? ` y ${unlocked.length - 1} logro${unlocked.length > 2 ? 's' : ''} más` : ''}`, user.nickname);
    return changed;
}
function achievementsView(user) {
    const got = new Map((user.achievements || []).map(x => [x.id, x.date]));
    return ACHIEVEMENTS.map(a => ({ id: a.id, icon: a.icon, name: a.name, desc: a.desc, reward: a.reward, unlocked: got.has(a.id), date: got.get(a.id) || null }));
}

// ============================================================
//  ACTIVIDAD EN VIVO (franja de la pagina principal)
// ============================================================
app.get('/api/activity', (req, res) => {
    const db = peekDB();
    // la cuenta mas nueva (sin baneados) va siempre fija al principio del ticker
    let newest = null;
    for (const u of db.users || []) if (u.status !== 'banned' && u.registeredAt && (!newest || u.registeredAt > newest.registeredAt)) newest = u;
    res.json({ success: true, newest: newest ? { nick: newest.nickname, date: newest.registeredAt } : null,
        items: (db.activity || []).slice(0, 30).map(a => ({ type: a.type, text: a.text, nick: a.nick, date: a.date })) });
});
// ============================================================
//  INICIO PERSONAL (tarjeta de la pagina principal con sesion iniciada)
// ============================================================
app.get('/api/home/me', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const sv = statsView(me) || { kills: 0, deaths: 0, kd: 0, hsPct: 0, weapons: [] };
    // mision destacada: primero una lista para cobrar; si no, la de juego diaria mas avanzada
    const q = questState(me);
    const qs = questList().filter(x => x.period === 'day').map(x => ({ id: x.id, name: x.name, goal: x.goal, reward: x.reward, xp: x.xp || 0, play: !!x.play, weapon: x.weapon || null,
        progress: Math.min(x.goal, questProgress(q, x)), claimed: q.claimedD.includes(x.id) })).filter(x => !x.claimed);
    const ready = qs.filter(x => x.progress >= x.goal);
    const mission = ready[0] || qs.filter(x => x.play).sort((a, b) => b.progress / b.goal - a.progress / a.goal)[0] || qs[0] || null;
    // temporada: mi puesto y a quien tengo adelante
    const sid = seasonId();
    const ranked = db.users.filter(u => u.stats && u.stats.season && u.stats.season.id === sid && seasonPoints(u.stats.season) > 0)
        .map(u => ({ nickname: u.nickname, pts: seasonPoints(u.stats.season) })).sort((a, b) => b.pts - a.pts);
    const pos = ranked.findIndex(x => x.nickname === me.nickname);
    const myPts = pos >= 0 ? ranked[pos].pts : 0;
    let seasonInfo;
    if (pos === 0) seasonInfo = { pos: 1, points: myPts, ahead: null, lead: ranked[1] ? myPts - ranked[1].pts : myPts };
    else if (pos > 0) seasonInfo = { pos: pos + 1, points: myPts, ahead: { nickname: ranked[pos - 1].nickname, pos, gap: ranked[pos - 1].pts - myPts + 1 } };
    else seasonInfo = { pos: null, points: 0, ahead: ranked.length ? { nickname: ranked[ranked.length - 1].nickname, pos: ranked.length, gap: ranked[ranked.length - 1].pts + 1 } : null };
    const ar = new Date(Date.now() - 3 * 3600 * 1000);
    seasonInfo.endsAt = Date.UTC(ar.getUTCFullYear(), ar.getUTCMonth() + 1, 1) + 3 * 3600 * 1000;
    res.json({ success: true, me: {
        nickname: me.nickname, avatar: avatarOf(me), color: getEffectiveColor(me), cx: getCx(me), role: me.role, coins: me.coins || 0,
        level: levelInfo(me), streak: streakView(me), elo: peloView(me), stats: { kills: sv.kills, deaths: sv.deaths, kd: sv.kd, hsPct: sv.hsPct, topWeapon: sv.weapons && sv.weapons[0] ? sv.weapons[0].weapon : null },
        mission, readyCount: ready.length, season: seasonInfo } });
});
// ============================================================
//  RANKINGS
// ============================================================
let rankCache = { at: 0, data: null };
app.get('/api/rankings', (req, res) => {
    if (rankCache.data && Date.now() - rankCache.at < 30000) return res.json(rankCache.data);
    const db = readDB();
    if (maybeCloseSeason(db)) writeDB(db);
    const pub = u => ({ nickname: u.nickname, avatar: avatarOf(u), color: getEffectiveColor(u), role: u.role, cx: getCx(u), banned: u.status === 'banned', lvl: lvlOf(u), elo: peloView(u) });
    const playtime = db.users.filter(u => (u.totalPlaytime || 0) > 0).sort((a, b) => (b.totalPlaytime || 0) - (a.totalPlaytime || 0)).slice(0, 25).map(u => ({ ...pub(u), value: u.totalPlaytime || 0 }));
    const coins = db.users.filter(u => (u.coins || 0) > 0).sort((a, b) => (b.coins || 0) - (a.coins || 0)).slice(0, 25).map(u => ({ ...pub(u), value: u.coins || 0 }));
    const achievements = db.users.filter(u => (u.achievements || []).length).sort((a, b) => b.achievements.length - a.achievements.length).slice(0, 25).map(u => ({ ...pub(u), value: u.achievements.length }));
    // Top de combate (requieren stats). K/D y HS% exigen STATS_MIN_KILLS kills.
    const withK = db.users.filter(u => u.stats && (u.stats.kills || 0) > 0);
    const kills = withK.slice().sort((a, b) => (b.stats.kills || 0) - (a.stats.kills || 0)).slice(0, 25).map(u => ({ ...pub(u), value: u.stats.kills || 0 }));
    const elig = withK.filter(u => (u.stats.kills || 0) >= STATS_MIN_KILLS);
    const kd = elig.map(u => ({ ...pub(u), value: Math.round((u.stats.kills / Math.max(u.stats.deaths || 0, 1)) * 100) / 100 })).sort((a, b) => b.value - a.value).slice(0, 25);
    const hs = elig.map(u => ({ ...pub(u), value: Math.round(((u.stats.hs || 0) / Math.max(u.stats.kills || 1, 1)) * 1000) / 10 })).sort((a, b) => b.value - a.value).slice(0, 25);
    // ELO: jugadores con al menos 20 kills (los que no jugaron estan en 250 y no compiten)
    const eloTop = withK.filter(u => (u.stats.kills || 0) >= 20 && u.status !== 'banned').map(u => { ensurePelo(u); return { ...pub(u), value: u.elo }; }).sort((a, b) => b.value - a.value).slice(0, 25);
    const tours = readTournaments().tournaments;
    const teams = readTeams().teams.map(t => {
        const wins = tours.filter(x => x.winner === t.id).length;
        const finals = tours.filter(x => { const b = x.bracket || []; const f = b[b.length - 1] && b[b.length - 1][0]; return f && f.played && (f.teamA === t.id || f.teamB === t.id); }).length;
        const played = tours.filter(x => (x.bracket || []).length && (x.teams || []).includes(t.id)).length;
        return { id: t.id, name: t.name, tag: t.tag, color: t.color, logo: t.logo, members: (t.members || []).length, wins, finals, played };
    }).filter(t => t.played > 0).sort((a, b) => b.wins - a.wins || b.finals - a.finals || b.played - a.played).slice(0, 25);
    const sid = seasonId();
    const season = db.users
        .filter(u => u.stats && u.stats.season && u.stats.season.id === sid && seasonPoints(u.stats.season) > 0)
        .map(u => ({ ...pub(u), value: seasonPoints(u.stats.season) }))
        .sort((a, b) => b.value - a.value).slice(0, 25);
    const champions = (db.seasonHistory && db.seasonHistory[0]) ? db.seasonHistory[0] : null;
    // ---- MEJORES DE CADA SERVIDOR (por kills en ese servidor) ----
    const srvList = readServers().servers || [];
    const nameOf = key => {
        const reg = srvList.find(x => (String(x.ip) + ':' + x.port).toLowerCase() === key);
        if (reg) return { name: reg.name, id: reg.id, color: reg.color };
        const live = activeServers.get(key);
        return { name: (live && live.hostname) || key, id: null, color: null };
    };
    const perSrv = new Map();
    for (const u of db.users) {
        const bs = u.stats && u.stats.byServer; if (!bs || u.status === 'banned') continue;
        for (const [key, v] of Object.entries(bs)) {
            if (!v || !(v.kills > 0)) continue;
            if (!perSrv.has(key)) perSrv.set(key, []);
            perSrv.get(key).push({ ...pub(u), value: v.kills, kd: Math.round((v.kills / Math.max(v.deaths || 0, 1)) * 100) / 100, hs: v.kills ? Math.round((v.hs || 0) / v.kills * 1000) / 10 : 0 });
        }
    }
    const servers = [...perSrv.entries()].map(([key, list]) => ({ key, ...nameOf(key), players: list.length, top: list.sort((a, b) => b.value - a.value).slice(0, 25) }))
        .sort((a, b) => b.players - a.players).slice(0, 30);
    // ---- EQUIPOS POR COMBATE (suma de sus miembros) ----
    const teamCombat = readTeams().teams.map(t => {
        const mem = (t.members || []).map(n => db.users.find(u => u.nickname === n)).filter(u => u && u.stats);
        const k = mem.reduce((a, u) => a + (u.stats.kills || 0), 0), d = mem.reduce((a, u) => a + (u.stats.deaths || 0), 0), h = mem.reduce((a, u) => a + (u.stats.hs || 0), 0);
        return { id: t.id, name: t.name, tag: t.tag, color: t.color, logo: t.logo, members: (t.members || []).length, value: k, kd: Math.round((k / Math.max(d, 1)) * 100) / 100, hs: k ? Math.round(h / k * 1000) / 10 : 0,
            best: mem.sort((a, b) => (b.stats.kills || 0) - (a.stats.kills || 0)).slice(0, 1).map(u => u.nickname)[0] || null };
    }).filter(t => t.value > 0).sort((a, b) => b.value - a.value).slice(0, 25);
    // fin de la temporada actual: primer dia del mes siguiente, 00:00 de Argentina
    const ar = new Date(Date.now() - 3 * 3600 * 1000);
    const seasonEndsAt = Date.UTC(ar.getUTCFullYear(), ar.getUTCMonth() + 1, 1) + 3 * 3600 * 1000;
    rankCache = { at: Date.now(), data: { success: true, playtime, coins, achievements, kills, kd, hs, elo: eloTop, eloTiers: PELO_TIERS, season, seasonId: sid, seasonEndsAt, champions, teams, servers, teamCombat, updatedAt: Date.now() } };
    res.json(rankCache.data);
});

// ============================================================
//  ESTILO DE JUEGO EN EL PERFIL (mapas y armas favoritas)
// ============================================================
const CS_MAPS = ['de_dust2', 'de_inferno', 'de_nuke', 'de_train', 'de_tuscan', 'de_cache', 'de_cpl_mill', 'de_cpl_strike', 'de_cbble', 'de_aztec', 'de_dust', 'de_prodigy', 'de_forge', 'de_russka', 'de_mirage', 'de_piranesi', 'cs_italy', 'cs_office', 'cs_assault', 'cs_militia', 'cs_estate'];
const CS_WEAPONS = ['ak47', 'm4a1', 'awp', 'scout', 'deagle', 'usp', 'glock', 'famas', 'galil', 'aug', 'sg552', 'mp5', 'p90', 'ump45', 'tmp', 'mac10', 'm3', 'xm1014', 'm249', 'fiveseven', 'p228', 'elites', 'knife', 'he', 'sg550', 'g3sg1'];
const CS_ROLES = ['Entry Fragger', 'AWPer', 'Rifler', 'Soporte', 'Lurker', 'IGL (líder)', 'Clutcher'];
app.post('/api/users/me/favorites', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const maps = Array.isArray(req.body.maps) ? [...new Set(req.body.maps.filter(m => CS_MAPS.includes(m)))].slice(0, 3) : [];
    const weapons = Array.isArray(req.body.weapons) ? [...new Set(req.body.weapons.filter(w => CS_WEAPONS.includes(w)))].slice(0, 3) : [];
    const role = CS_ROLES.includes(req.body.role) ? req.body.role : '';
    const side = ['CT', 'TT'].includes(req.body.side) ? req.body.side : '';
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    me.favorites = { maps, weapons, role, side };
    writeDB(db);
    res.json({ success: true, favorites: me.favorites });
});

// ============================================================
//  MENSAJES PRIVADOS + CHAT DE EQUIPO + CHAT DE COMUNIDAD
//  - Privado: entre dos jugadores (cualquiera puede escribirle a otro,
//    salvo que lo haya bloqueado).
//  - Equipo: solo los miembros del equipo.
//  - Comunidad (servidor): el dueño y sus seguidores.
// ============================================================
const MESSAGES_FILE = path.join(DATA_DIR, 'messages.json');
const MSG_MAX_PER_CONVO = 300;
const msgRate = new Map();
function readMessages() {
    const d = makeJsonFile(MESSAGES_FILE, { convos: {} });
    if (!d.convos || typeof d.convos !== 'object') d.convos = {};
    return d;
}
function writeMessages(d) { saveJson(MESSAGES_FILE, d); }
function dmKey(a, b) { return 'dm:' + [a, b].sort().join('|'); }
// Devuelve info de la conversacion si el usuario puede usarla, o null.
function convoAccess(key, nick) {
    const k = String(key || '');
    if (k.startsWith('dm:')) {
        const parts = k.slice(3).split('|');
        if (parts.length !== 2 || !parts.includes(nick)) return null;
        return { type: 'dm', other: parts[0] === nick ? parts[1] : parts[0] };
    }
    if (k.startsWith('team:')) {
        const team = peekJsonFile(TEAMS_FILE, { teams: [] }).teams.find(t => t.id === k.slice(5));
        if (!team || !(team.members || []).includes(nick)) return null;
        return { type: 'team', team };
    }
    if (k.startsWith('server:')) {
        const server = peekJsonFile(SERVERS_FILE, { servers: [] }).servers.find(s => s.id === k.slice(7));
        if (!server || (server.owner !== nick && !(server.followers || []).includes(nick))) return null;
        return { type: 'server', server };
    }
    return null;
}
function myRoomKeys(nick) {
    const keys = [];
    for (const t of peekJsonFile(TEAMS_FILE, { teams: [] }).teams || []) if ((t.members || []).includes(nick)) keys.push('team:' + t.id);
    for (const s of peekJsonFile(SERVERS_FILE, { servers: [] }).servers || []) if (s.owner === nick || (s.followers || []).includes(nick)) keys.push('server:' + s.id);
    return keys;
}
function unreadIn(convo, nick, readAt) {
    let n = 0;
    for (let i = convo.msgs.length - 1; i >= 0; i--) { const m = convo.msgs[i]; if (m.date <= readAt) break; if (m.from !== nick) n++; }
    return n;
}
function unreadMessagesTotal(user) {
    const data = peekJsonFile(MESSAGES_FILE, { convos: {} });
    const read = user.msgRead || {};
    let total = 0;
    const keys = new Set(myRoomKeys(user.nickname));
    for (const key of Object.keys(data.convos || {})) if (key.startsWith('dm:') && key.slice(3).split('|').includes(user.nickname)) keys.add(key);
    for (const key of keys) { const c = (data.convos || {})[key]; if (c && c.msgs) total += unreadIn(c, user.nickname, read[key] || 0); }
    return total;
}
app.get('/api/messages/inbox', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const data = readMessages();
    const read = me.msgRead || {};
    const last = c => { const m = c && c.msgs && c.msgs[c.msgs.length - 1]; return m ? { from: m.from, text: m.text.slice(0, 80), date: m.date } : null; };
    const dms = [];
    for (const [key, c] of Object.entries(data.convos)) {
        if (!key.startsWith('dm:')) continue;
        const parts = key.slice(3).split('|');
        if (!parts.includes(me.nickname) || !c.msgs.length) continue;
        const otherNick = parts[0] === me.nickname ? parts[1] : parts[0];
        const o = db.users.find(u => u.nickname === otherNick);
        dms.push({ key, type: 'dm', with: { nickname: otherNick, avatar: avatarOf(o), color: getEffectiveColor(o), cx: getCx(o) }, last: last(c), unread: unreadIn(c, me.nickname, read[key] || 0) });
    }
    const rooms = myRoomKeys(me.nickname).map(key => {
        const acc = convoAccess(key, me.nickname);
        const c = data.convos[key];
        const base = acc.type === 'team'
            ? { name: acc.team.name, tag: acc.team.tag, color: acc.team.color, logo: acc.team.logo || null }
            : { name: acc.server.name, tag: null, color: acc.server.color, logo: acc.server.logo || null };
        return { key, type: acc.type, ...base, last: last(c), unread: c ? unreadIn(c, me.nickname, read[key] || 0) : 0 };
    });
    const byDate = (a, b) => ((b.last && b.last.date) || 0) - ((a.last && a.last.date) || 0);
    dms.sort(byDate); rooms.sort(byDate);
    res.json({ success: true, dms, rooms, blocked: me.blocked || [] });
});
app.get('/api/messages/thread', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    let key = String(req.query.key || '');
    if (req.query.with) {
        const db0 = peekJsonFile(DB_FILE, getDefaultDB());
        const other = (db0.users || []).find(u => u.nickname.toLowerCase() === String(req.query.with).toLowerCase());
        if (!other) return res.json({ success: false, message: "Usuario no encontrado." });
        if (other.nickname === session.nickname) return res.json({ success: false, message: "No podés escribirte a vos mismo." });
        key = dmKey(session.nickname, other.nickname);
    }
    const acc = convoAccess(key, session.nickname);
    if (!acc) return res.json({ success: false, message: "No tenés acceso a esta conversación." });
    const data = readMessages();
    const c = data.convos[key] || { msgs: [] };
    const since = parseInt(req.query.since) || 0;
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    const authors = {};
    const msgs = c.msgs.filter(m => m.date > since).slice(-100).map(m => {
        if (!authors[m.from]) { const u = db.users.find(x => x.nickname === m.from); authors[m.from] = { avatar: avatarOf(u), color: getEffectiveColor(u), cx: getCx(u) }; }
        return { id: m.id, from: m.from, text: m.text, date: m.date, ...authors[m.from] };
    });
    // marcar como leido
    if (me) { if (!me.msgRead || typeof me.msgRead !== 'object') me.msgRead = {}; const lastDate = c.msgs.length ? c.msgs[c.msgs.length - 1].date : 0; if ((me.msgRead[key] || 0) < lastDate) { me.msgRead[key] = lastDate; writeDB(db); } }
    let meta;
    if (acc.type === 'dm') { const o = db.users.find(u => u.nickname === acc.other); meta = { type: 'dm', title: acc.other, avatar: avatarOf(o), color: getEffectiveColor(o), cx: getCx(o), link: '/perfil/' + encodeURIComponent(acc.other), blockedByMe: (me?.blocked || []).includes(acc.other) }; }
    else if (acc.type === 'team') meta = { type: 'team', title: acc.team.name, tag: acc.team.tag, color: acc.team.color, logo: acc.team.logo || null, link: '/equipo/' + acc.team.id, members: (acc.team.members || []).length };
    else meta = { type: 'server', title: acc.server.name, color: acc.server.color, logo: acc.server.logo || null, link: '/servidor/' + acc.server.id, members: 1 + (acc.server.followers || []).length };
    res.json({ success: true, key, meta, msgs });
});
app.post('/api/messages/send', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const text = cleanText(req.body.text, 800);
    if (!text) return res.json({ success: false, message: "Escribí un mensaje." });
    const now = Date.now();
    const recent = (msgRate.get(session.nickname) || []).filter(t => now - t < 30000);
    if (recent.length >= 15 || (recent.length && now - recent[recent.length - 1] < 400)) return res.json({ success: false, message: "Vas muy rápido. Esperá unos segundos." });
    const db = readDB();
    let key = String(req.body.key || '');
    if (req.body.to) {
        const other = db.users.find(u => u.nickname.toLowerCase() === String(req.body.to).toLowerCase());
        if (!other) return res.json({ success: false, message: "Usuario no encontrado." });
        if (other.nickname === session.nickname) return res.json({ success: false, message: "No podés escribirte a vos mismo." });
        key = dmKey(session.nickname, other.nickname);
    }
    const acc = convoAccess(key, session.nickname);
    if (!acc) return res.json({ success: false, message: "No tenés acceso a esta conversación." });
    if (acc.type === 'dm') {
        const other = db.users.find(u => u.nickname === acc.other);
        if (!other) return res.json({ success: false, message: "Usuario no encontrado." });
        if ((other.blocked || []).includes(session.nickname)) return res.json({ success: false, message: "Este jugador no recibe tus mensajes." });
    }
    const data = readMessages();
    if (!data.convos[key]) data.convos[key] = { msgs: [] };
    const c = data.convos[key];
    c.msgs.push({ id: crypto.randomBytes(6).toString('hex'), from: session.nickname, text, date: now });
    if (c.msgs.length > MSG_MAX_PER_CONVO) c.msgs.splice(0, c.msgs.length - MSG_MAX_PER_CONVO);
    writeMessages(data);
    const me = db.users.find(u => u.nickname === session.nickname);
    if (me) { if (!me.msgRead || typeof me.msgRead !== 'object') me.msgRead = {}; me.msgRead[key] = now; }
    if (acc.type === 'dm') {
        // Notificacion de mensaje privado. Si ya tiene una SIN LEER de la misma
        // persona, se actualiza esa (no se llena la campanita con 20 avisos).
        if (!Array.isArray(db.notifications)) db.notifications = [];
        const toL = acc.other.toLowerCase(), title = `✉️ Mensaje de ${session.nickname}`;
        const prevN = db.notifications.find(n => n.nickname === toL && !n.read && n.title === title);
        const preview = text.length > 90 ? text.slice(0, 90) + '…' : text;
        if (prevN) { prevN.count = (prevN.count || 1) + 1; prevN.message = `${preview} (${prevN.count} mensajes sin leer)`; prevN.date = now; }
        else createNotification(db, acc.other, title, preview, 'info');
    } else {
        const where = acc.type === 'team' ? `en el chat del equipo ${acc.team.name}` : `en el chat de ${acc.server ? acc.server.name : 'un servidor'}`;
        notifyMentions(db, text, session.nickname, where);
    }
    writeDB(db);
    recent.push(now); msgRate.set(session.nickname, recent);
    res.json({ success: true, key });
});
app.post('/api/messages/block', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const db = readDB();
    const me = db.users.find(u => u.nickname === session.nickname);
    const other = db.users.find(u => u.nickname.toLowerCase() === String(req.body.nickname || '').toLowerCase());
    if (!me || !other || other.nickname === me.nickname) return res.json({ success: false, message: "Usuario no encontrado." });
    if (!Array.isArray(me.blocked)) me.blocked = [];
    const i = me.blocked.indexOf(other.nickname);
    if (i === -1) me.blocked.push(other.nickname); else me.blocked.splice(i, 1);
    writeDB(db);
    res.json({ success: true, blocked: i === -1 });
});

// ============================================================
//  NOTIFICACIONES EN VIVO
//  Todas las paginas preguntan cada ~15s si hay novedades y muestran un
//  aviso flotante. Tambien devuelve los mensajes sin leer.
// ============================================================
app.get('/api/live', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false });
    const db = peekJsonFile(DB_FILE, getDefaultDB());
    const me = (db.users || []).find(u => u.nickname === session.nickname);
    if (!me) return res.json({ success: false });
    const since = parseInt(req.query.since) || 0;
    const mine = (db.notifications || []).filter(n => n.nickname === me.nickname.toLowerCase());
    const unread = mine.filter(n => !n.read).length;
    // los avisos de mensaje privado ya salen como "msgs" (abajo): no se repiten como notificacion
    const fresh = mine.filter(n => n.date > since && !n.read && !String(n.title || '').startsWith('✉️ Mensaje de')).sort((a, b) => b.date - a.date).slice(0, 4).map(n => ({ id: n.id, title: n.title, message: n.message, type: n.type, date: n.date }));
    // ultimos mensajes sin leer (para el aviso)
    const data = peekJsonFile(MESSAGES_FILE, { convos: {} });
    const read = me.msgRead || {};
    const newMsgs = [];
    const keys = new Set(myRoomKeys(me.nickname));
    for (const key of Object.keys(data.convos || {})) if (key.startsWith('dm:') && key.slice(3).split('|').includes(me.nickname)) keys.add(key);
    let msgUnread = 0;
    for (const key of keys) {
        const c = data.convos[key]; if (!c || !c.msgs) continue;
        msgUnread += unreadIn(c, me.nickname, read[key] || 0);
        const m = c.msgs[c.msgs.length - 1];
        if (m && m.from !== me.nickname && m.date > since && m.date > (read[key] || 0)) newMsgs.push({ key, from: m.from, text: m.text.slice(0, 90), date: m.date, room: !key.startsWith('dm:') });
    }
    newMsgs.sort((a, b) => b.date - a.date);
    res.json({ success: true, now: Date.now(), notifUnread: unread, msgUnread, notifs: fresh, msgs: newMsgs.slice(0, 3) });
});

// ============================================================
//  SCRIMS (partidos abiertos / buscar rival)
// ============================================================
const SCRIMS_FILE = path.join(DATA_DIR, 'scrims.json');
const SCRIM_FORMATS = ['MR15 (BO1)', 'MR12 (BO1)', 'BO3', 'BO5', 'BO7', 'Amistoso'];
const SCRIM_LEVELS = ['Casual', 'Intermedio', 'Competitivo'];
const SCRIM_SERVER = ['Tenemos servidor', 'Necesitamos servidor', 'A definir'];
function readScrims() {
    const d = makeJsonFile(SCRIMS_FILE, { scrims: [] });
    if (!Array.isArray(d.scrims)) d.scrims = [];
    // Los partidos abiertos que ya pasaron sin rival quedan vencidos.
    const now = Date.now();
    d.scrims.forEach(s => { if (s.status === 'open' && s.date < now) s.status = 'expired'; if (!Array.isArray(s.applicants)) s.applicants = []; if (SCRIM_CHAT_CLOSED.includes(s.status) && s.chat) delete s.chat; });
    return d;
}
function writeScrims(d) { saveJson(SCRIMS_FILE, d); }
// El chat de la scrim se borra cuando la scrim termina, se cancela o vence.
const SCRIM_CHAT_CLOSED = ['finished', 'cancelled', 'expired'];
function teamPub(t) { return t ? { id: t.id, name: t.name, tag: t.tag, color: t.color, logo: t.logo || null, owner: t.owner } : null; }
function notifyTeam(db, team, title, msg, type = 'info') { if (!team) return; for (const n of team.members || []) createNotification(db, n, title, msg, type); }
function scrimInput(body, prev) {
    const out = {};
    if (body.date !== undefined) {
        const ts = typeof body.date === 'number' ? body.date : new Date(body.date).getTime();
        if (!Number.isFinite(ts)) return { error: "Fecha inválida." };
        if (ts < Date.now() + 5 * 60000) return { error: "La fecha tiene que ser al menos 5 minutos en el futuro." };
        if (ts > Date.now() + 30 * 86400000) return { error: "Como máximo 30 días adelante." };
        out.date = ts;
    }
    if (body.format !== undefined) { if (!SCRIM_FORMATS.includes(body.format)) return { error: "Formato inválido." }; out.format = body.format; }
    if (body.level !== undefined) { if (!SCRIM_LEVELS.includes(body.level)) return { error: "Nivel inválido." }; out.level = body.level; }
    if (body.server !== undefined) { if (!SCRIM_SERVER.includes(body.server)) return { error: "Opción de servidor inválida." }; out.server = body.server; }
    if (body.maps !== undefined) { out.maps = Array.isArray(body.maps) ? [...new Set(body.maps.filter(m => CS_MAPS.includes(m)))].slice(0, 5) : []; }
    if (body.players !== undefined) { const p = clampTeamSize(body.players, 0); if (!p) return { error: `Jugadores: de ${TEAM_SIZE_MIN}v${TEAM_SIZE_MIN} a ${TEAM_SIZE_MAX}v${TEAM_SIZE_MAX}.` }; out.players = p; }
    if (body.notes !== undefined) out.notes = cleanText(body.notes, 300);
    return { out };
}
// Cualquier miembro de un equipo puede manejar sus scrims (no solo el dueño).
function isMemberOf(team, nick) { return !!(team && nick && (team.members || []).includes(nick)); }
function teamsOfMember(teamsAll, nick) { return nick ? teamsAll.filter(t => isMemberOf(t, nick)) : []; }
function scrimView(s, teamsAll, viewerNick, isStaff, ladder, umap) {
    const team = teamsAll.find(t => t.id === s.teamId);
    const opp = s.opponentId ? teamsAll.find(t => t.id === s.opponentId) : null;
    const isMine = isMemberOf(team, viewerNick);
    const mineIds = teamsOfMember(teamsAll, viewerNick).map(t => t.id);
    const appliedWith = s.applicants.filter(a => mineIds.includes(a.teamId)).map(a => a.teamId);
    return {
        id: s.id, date: s.date, format: s.format, level: s.level, server: s.server, maps: s.maps || [], players: s.players || 5, notes: s.notes || '',
        status: s.status, cancelReason: s.cancelReason || '', result: s.result || null, createdAt: s.createdAt,
        team: teamPub(team), opponent: teamPub(opp),
        applicantsCount: s.applicants.length,
        applicants: (isMine || isStaff) ? s.applicants.map(a => { const at = teamsAll.find(t => t.id === a.teamId); const r = umap ? rosterOf(at, umap) : []; return { ...a, team: teamPub(at), roster: r, avgElo: avgElo(r) }; }) : [],
        rosters: umap ? (() => { const a = rosterOf(team, umap), b = rosterOf(opp, umap); return { team: a, opponent: b, teamAvg: avgElo(a), opponentAvg: avgElo(b) }; })() : null,
        chatCount: (s.chat || []).length, chatOpen: !SCRIM_CHAT_CLOSED.includes(s.status),
        chatAccess: !SCRIM_CHAT_CLOSED.includes(s.status) && !!viewerNick && (s.status === 'open' || isStaff || isMine || isMemberOf(opp, viewerNick)),
        iApplied: appliedWith.length > 0, appliedWith,
        isMine, isOpponent: isMemberOf(opp, viewerNick),
        srv: scrimSrvView(s, isMine || isMemberOf(opp, viewerNick) || isStaff),
        levelInfo: (() => { const k = (s.result && s.result.level) || scrimLevelPreview(s); return k ? SCRIM_LEVELS_INFO[k] : null; })(),
        levelFinal: !!((s.result && s.result.level) || s.levelFinal),
        match: scrimMatchView(s),
        pending: s.pending ? { scoreA: s.pending.scoreA, scoreB: s.pending.scoreB, byTeam: s.pending.byTeam, by: s.pending.by, at: s.pending.at, autoAt: s.pending.at + SCRIM_CONFIRM_MS } : null,
        dispute: s.dispute && (isMine || isMemberOf(opp, viewerNick) || isStaff) ? s.dispute : (s.dispute ? { openedAt: s.dispute.openedAt } : null),
        proofs: (isMine || isMemberOf(opp, viewerNick) || isStaff) ? (s.proofs || {}) : {},
        elo: ladder ? { team: teamElo(ladder, s.teamId), opponent: s.opponentId ? teamElo(ladder, s.opponentId) : null, stakes: s.opponentId && ['matched', 'pending', 'disputed'].includes(s.status) ? eloStakes(ladder, s.teamId, s.opponentId) : null, delta: ladder.deltas[s.id] || null } : null
    };
}
app.get('/api/scrims', (req, res) => {
    const session = getUserFromToken(req);
    if (sweepPendingResults()) { /* se confirmaron resultados vencidos */ }
    const data = readScrims();
    const teamsAll = readTeams().teams;
    const isStaff = !!session && (session.role === 'admin' || session.role === 'owner');
    const nick = session ? session.nickname : null;
    const ladder = computeLadder(data.scrims);
    const umap = eloMapFor(readDB());
    const list = data.scrims.slice().sort((a, b) => a.date - b.date).map(s => scrimView(s, teamsAll, nick, isStaff, ladder, umap));
    const myTeams = teamsOfMember(teamsAll, nick).map(teamPub);
    res.json({ success: true, scrims: list, myTeams, myTeam: myTeams[0] || null, options: { formats: SCRIM_FORMATS, levels: SCRIM_LEVELS, server: SCRIM_SERVER, maps: CS_MAPS } });
});
app.post('/api/scrims', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const mineAll = teamsOfMember(readTeams().teams, session.nickname);
    if (!mineAll.length) return res.json({ success: false, message: "Tenés que estar en un equipo para publicar una scrim." });
    const team = req.body.teamId ? mineAll.find(t => t.id === req.body.teamId) : (mineAll.length === 1 ? mineAll[0] : null);
    if (!team) return res.json({ success: false, message: mineAll.length > 1 ? "Elegí con qué equipo publicás." : "No sos miembro de ese equipo." });
    const { out, error } = scrimInput({ format: 'MR15 (BO1)', level: 'Intermedio', server: 'A definir', players: 5, maps: [], notes: '', ...req.body });
    if (error) return res.json({ success: false, message: error });
    if (!out.date) return res.json({ success: false, message: "Elegí fecha y hora." });
    const data = readScrims();
    if (data.scrims.filter(s => s.teamId === team.id && s.status === 'open').length >= 3) return res.json({ success: false, message: "Tu equipo ya tiene 3 búsquedas abiertas." });
    const scrim = { id: crypto.randomBytes(6).toString('hex'), teamId: team.id, createdBy: session.nickname, status: 'open', applicants: [], opponentId: null, createdAt: Date.now(), ...out };
    {   // servidor y nivel de la partida (sala de partida)
        const r = applyScrimServer(scrim, { srvMode: 'definir', server: out.server, ...req.body }, readTeams().teams, session.nickname);
        if (r.error) return res.json({ success: false, message: r.error });
    }
    data.scrims.push(scrim);
    writeScrims(data);
    rebuildWatchIndex();
    res.json({ success: true, id: scrim.id });
});
function scrimAndRights(req, res) {
    const session = getUserFromToken(req);
    if (!session) { res.json({ success: false, message: "Iniciá sesión." }); return null; }
    const data = readScrims();
    const s = data.scrims.find(x => x.id === req.params.id);
    if (!s) { res.json({ success: false, message: "Scrim no encontrada." }); return null; }
    const teamsAll = readTeams().teams;
    const team = teamsAll.find(t => t.id === s.teamId);
    const opp = s.opponentId ? teamsAll.find(t => t.id === s.opponentId) : null;
    const isStaff = session.role === 'admin' || session.role === 'owner';
    return { session, data, s, teamsAll, team, opp, isStaff, isCreator: isMemberOf(team, session.nickname), isOpp: isMemberOf(opp, session.nickname) };
}
app.patch('/api/scrims/:id', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, isStaff, isCreator, team, opp, session } = ctx;
    if (!isCreator && !isStaff) return res.json({ success: false, message: "Solo el equipo que la publicó o el staff." });
    if (['cancelled', 'finished', 'pending', 'disputed'].includes(s.status)) return res.json({ success: false, message: "Esta scrim ya se jugó." });
    const { out, error } = scrimInput(req.body);
    if (!error && req.body && req.body.srvMode) {
        const r = applyScrimServer(s, req.body, readTeams().teams, ctx.session.nickname);
        if (r.error) return res.json({ success: false, message: r.error });
        delete s.levelFinal;
    }
    if (error) return res.json({ success: false, message: error });
    Object.assign(s, out);
    if (s.status === 'expired' && s.date > Date.now()) s.status = s.opponentId ? 'matched' : 'open';
    writeScrims(data);
    if ((out.format || out.players) && opp && !out.date) { const db = readDB(); notifyTeam(db, opp, "Scrim actualizada", `${team ? team.name : 'El rival'} cambió la scrim: ${s.players}v${s.players} · ${s.format}.`); writeDB(db); }
    if (out.date && opp) { const db = readDB(); notifyTeam(db, opp, "Scrim reprogramada", `${team ? team.name : 'El rival'} cambió la fecha de la scrim al ${new Date(s.date).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' })}.`); writeDB(db); }
    rebuildWatchIndex();
    res.json({ success: true, by: session.nickname });
});
// Chat de la scrim: mientras busca rival lo usa cualquier usuario logueado;
// una vez confirmada, solo los dos equipos y el staff. Se borra al terminar.
function scrimChatRights(ctx) {
    const { s, isStaff, isCreator, isOpp } = ctx;
    if (SCRIM_CHAT_CLOSED.includes(s.status)) return 'closed';
    if (s.status === 'open' || isStaff || isCreator || isOpp) return 'rw';
    return 'none';
}
app.get('/api/scrims/:id/chat', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const r = scrimChatRights(ctx);
    if (r === 'closed') return res.json({ success: true, closed: true, messages: [], canWrite: false });
    if (r === 'none') return res.json({ success: false, message: "El chat es privado entre los dos equipos." });
    res.json({ success: true, closed: false, canWrite: true, messages: chatOut(ctx.s.chat, eloMapFor(readDB()), parseInt(req.query.since) || 0) });
});
app.post('/api/scrims/:id/chat', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const r = scrimChatRights(ctx);
    if (r === 'closed') return res.json({ success: false, message: "El chat se cerró: la scrim terminó." });
    if (r === 'none') return res.json({ success: false, message: "El chat es privado entre los dos equipos." });
    const db = readDB(); const u = db.users.find(x => x.nickname === ctx.session.nickname);
    if (!u || u.status === 'banned') return res.json({ success: false, message: "No podés escribir." });
    const out = chatPush(ctx.s, ctx.session.nickname, req.body.text);
    if (out.error) return res.json({ success: false, message: out.error });
    writeScrims(ctx.data);
    res.json({ success: true, message: chatOut([out.msg], eloMapFor(db))[0] });
});
// Aviso para la pagina principal: equipos que estan buscando rival ahora.
app.get('/api/scrims/searching', (req, res) => {
    const data = readScrims(); const teamsAll = readTeams().teams; const now = Date.now();
    const list = data.scrims.filter(s => s.status === 'open' && s.date > now).sort((a, b) => a.date - b.date).slice(0, 8)
        .map(s => ({ id: s.id, date: s.date, format: s.format, players: s.players || 5, level: s.level, maps: (s.maps || []).slice(0, 3), applicants: s.applicants.length, team: teamPub(teamsAll.find(t => t.id === s.teamId)) }))
        .filter(x => x.team);
    res.json({ success: true, total: data.scrims.filter(s => s.status === 'open' && s.date > now).length, scrims: list });
});
app.post('/api/scrims/:id/apply', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, teamsAll, team, session } = ctx;
    const mineAll = teamsOfMember(teamsAll, session.nickname);
    if (!mineAll.length) return res.json({ success: false, message: "Tenés que estar en un equipo para postularte." });
    const mine = req.body.teamId ? mineAll.find(t => t.id === req.body.teamId) : (mineAll.filter(t => t.id !== s.teamId).length === 1 ? mineAll.find(t => t.id !== s.teamId) : null);
    if (!mine) return res.json({ success: false, message: "Elegí con qué equipo te postulás." });
    if (mine.id === s.teamId) return res.json({ success: false, message: "No podés postular al mismo equipo que publicó la scrim." });
    if (s.status !== 'open') return res.json({ success: false, message: "Esta scrim ya no busca rival." });
    if (s.applicants.some(a => a.teamId === mine.id)) return res.json({ success: false, message: "Ya te postulaste." });
    if (s.applicants.length >= 20) return res.json({ success: false, message: "Ya hay muchos postulantes." });
    s.applicants.push({ teamId: mine.id, by: session.nickname, message: cleanText(req.body.message, 200), date: Date.now() });
    writeScrims(data);
    const db = readDB();
    notifyTeam(db, team, "Nuevo rival para su scrim", `${mine.name} [${mine.tag}] se postuló (lo anotó ${session.nickname}) para la scrim del ${new Date(s.date).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' })}.`, "info");
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/scrims/:id/withdraw', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, teamsAll, session } = ctx;
    const mineIds = teamsOfMember(teamsAll, session.nickname).map(t => t.id);
    if (!mineIds.length) return res.json({ success: false, message: "No tenés equipo." });
    if (s.status !== 'open') return res.json({ success: false, message: "La scrim ya no está abierta." });
    const target = req.body.teamId && mineIds.includes(req.body.teamId) ? [req.body.teamId] : mineIds;
    s.applicants = s.applicants.filter(a => !target.includes(a.teamId));
    writeScrims(data);
    res.json({ success: true });
});
app.post('/api/scrims/:id/accept', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, teamsAll, team, isCreator, isStaff } = ctx;
    if (!isCreator && !isStaff) return res.json({ success: false, message: "Solo el equipo que publicó la scrim." });
    if (s.status !== 'open') return res.json({ success: false, message: "Esta scrim ya no está abierta." });
    const app_ = s.applicants.find(a => a.teamId === req.body.teamId);
    if (!app_) return res.json({ success: false, message: "Ese equipo no se postuló." });
    const opp = teamsAll.find(t => t.id === app_.teamId);
    if (!opp) return res.json({ success: false, message: "El equipo ya no existe." });
    s.status = 'matched'; s.opponentId = opp.id; s.matchedAt = Date.now();
    const rejected = s.applicants.filter(a => a.teamId !== opp.id);
    writeScrims(data);
    const db = readDB();
    const when = new Date(s.date).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' });
    notifyTeam(db, opp, "✅ Scrim confirmada", `Jugás contra ${team ? team.name : 'un equipo'} el ${when} (${s.format}).`, "success");
    notifyTeam(db, team, "✅ Scrim confirmada", `Rival: ${opp.name} [${opp.tag}] el ${when} (${s.format}).`, "success");
    for (const r of rejected) { const t = teamsAll.find(x => x.id === r.teamId); if (t) createNotification(db, t.owner, "Scrim cubierta", `${team ? team.name : 'El equipo'} eligió otro rival para su scrim del ${when}.`, "info"); }
    // Mision semanal "jugá una scrim" para los dos equipos
    for (const nick of [...(team?.members || []), ...(opp.members || [])]) bumpQuest(db.users.find(u => u.nickname === nick), 'scrim');
    writeDB(db);
    rebuildWatchIndex();
    res.json({ success: true });
});
app.post('/api/scrims/:id/cancel', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, team, opp, isCreator, isOpp, isStaff, session } = ctx;
    if (!isCreator && !isOpp && !isStaff) return res.json({ success: false, message: "No autorizado." });
    if (['cancelled', 'finished'].includes(s.status)) return res.json({ success: false, message: "Ya está cerrada." });
    if (['pending', 'disputed'].includes(s.status) && !isStaff) return res.json({ success: false, message: "Ya hay un resultado cargado. Si hay un problema, tocá \"No es correcto\" y lo revisa el staff." });
    const reason = cleanText(req.body.reason, 150);
    endScrimMatch(s, 'cancelada');
    // Si cancela el rival (no el creador), la scrim vuelve a quedar abierta.
    if (isOpp && !isCreator && !isStaff && s.status === 'matched') {
        s.status = s.date > Date.now() ? 'open' : 'expired';
        s.applicants = s.applicants.filter(a => a.teamId !== s.opponentId);
        s.opponentId = null;
        writeScrims(data);
        const db = readDB();
        notifyTeam(db, team, "Tu rival canceló la scrim", `${opp ? opp.name : 'El rival'} se bajó${reason ? ': ' + reason : ''}. La scrim volvió a quedar abierta.`, "warning");
        writeDB(db);
        return res.json({ success: true, reopened: true });
    }
    s.status = 'cancelled'; s.cancelReason = reason; s.cancelledBy = session.nickname;
    writeScrims(data);
    const db = readDB();
    const who = isStaff && !isCreator ? 'El staff' : (team ? team.name : 'El equipo');
    notifyTeam(db, opp, "Scrim cancelada", `${who} canceló la scrim${reason ? ': ' + reason : ''}.`, "warning");
    if (isStaff && !isCreator) notifyTeam(db, team, "Scrim cancelada por el staff", reason || 'Sin motivo.', "warning");
    writeDB(db);
    res.json({ success: true });
});
// ============================================================
//  SALA DE PARTIDA (scrims): servidor, nivel y control de anti-cheat
//  NIVELES (se explican tal cual en la web):
//   - VERIFICADA: servidor con el modulo FORJAREX habilitado para scrims
//     (por su dueno, o porque es de alguien de los dos equipos) y la partida
//     iniciada desde la sala con los jugadores protegidos. Mientras dura, el
//     modulo exige la proteccion a TODOS los del servidor: quien la pierde
//     tiene SCRIM_GRACE_S segundos para volver protegido y si no, kick.
//     Es el UNICO nivel que suma o resta ELO.
//   - CON LAUNCHER: servidor propio sin modulo. El launcher de cada jugador
//     avisa si su CS esta conectado a ese servidor con la proteccion activa.
//     El servidor no exige nada. No cuenta para el ELO.
//   - LIBRE: sin datos del servidor o sin launcher. No cuenta para el ELO.
//  Las scrims creadas ANTES de esta version (sin s.srv) siguen como antes.
// ============================================================
const SCRIM_GRACE_S = 180;                    // 3 minutos para volver protegido
const MATCH_WINDOW_BEFORE = 30 * 60000;       // se puede iniciar desde 30 min antes
const MATCH_MAX_MS = 4 * 3600000;             // y dura como mucho 4 h
const MATCH_MIN_SAMPLES = 3;                  // reportes del modulo (~30 s c/u) para contar como verificada
const SCRIM_SRV_MODES = ['forjarex', 'propio', 'definir'];
const SCRIM_LEVELS_INFO = {
    verificada: { key: 'verificada', icon: '✅', label: 'Verificada', elo: true,
        text: 'Servidor con el módulo FORJAREX. Todos los jugadores juegan con la protección activa: si alguien la pierde tiene 3 minutos para volver protegido o lo expulsa el servidor. Suma o resta ELO.' },
    con_launcher: { key: 'con_launcher', icon: '🛡️', label: 'Con launcher', elo: false,
        text: 'Servidor propio sin módulo. El launcher de cada jugador confirma que está conectado a ese servidor con la protección activa, pero el servidor no le exige nada a nadie. No cuenta para el ELO.' },
    libre: { key: 'libre', icon: '⚪', label: 'Libre', elo: false,
        text: 'Sin servidor FORJAREX ni control del launcher. Sirve para organizarse y queda en el historial, pero no cuenta para el ELO.' }
};
// "190.1.2.3:27015" / "connect 190.1.2.3:27015" / "srv.midominio.com" -> { ip, port, addr }
function parseAddr(raw) {
    const s = String(raw || '').trim().replace(/^connect\s+/i, '').replace(/;.*$/, '').trim();
    const m = s.match(/^([A-Za-z0-9.\-]{3,64})(?::(\d{1,5}))?$/);
    if (!m) return null;
    const port = m[2] ? parseInt(m[2], 10) : 27015;
    if (!(port >= 1 && port <= 65535)) return null;
    const ip = m[1].toLowerCase();
    return { ip, port, addr: ip + ':' + port };
}
function isIPv4(ip) { const p = String(ip || '').split('.'); return p.length === 4 && p.every(n => /^\d{1,3}$/.test(n) && +n <= 255); }
// Contrasena del servidor: sin espacios, comillas ni ; (va al comando del juego)
function cleanSrvPass(v) { const s = String(v || '').trim().slice(0, 32); return /^[^\s"';\\]*$/.test(s) ? s : null; }
// Servidor con el modulo reportando ahora mismo (lo que manda /api/server/report)
function liveServerAt(addr) {
    if (!addr) return null;
    const a = String(addr).toLowerCase();
    for (const [k, v] of activeServers) if (k.toLowerCase() === a && Date.now() - v.last_update < 120000) return v;
    return null;
}
function regServerAt(addr, servers) {
    const a = String(addr || '').toLowerCase();
    return (servers || readServers().servers).find(x => `${String(x.ip).toLowerCase()}:${x.port}` === a) || null;
}
// El dueno habilito el servidor para scrims, o es de alguien de los dos equipos.
function srvConsent(reg, team, opp) {
    if (!reg) return false;
    if (reg.scrimsOk === true) return true;
    return [team, opp].some(t => t && (t.members || []).includes(reg.owner));
}
// Partidas verificadas en curso: "ip:puerto" -> { id, name }. Se arma al
// iniciar/terminar y al arrancar la API. /api/server/report lo usa para
// decirle al modulo que en ESE servidor hay una partida (sin leer archivos).
const activeMatches = new Map();
function rebuildActiveMatches() {
    activeMatches.clear();
    try {
        const teamsAll = readTeams().teams;
        for (const s of readScrims().scrims) {
            if (!s.match || !s.match.active || !s.match.addr) continue;
            const a = teamsAll.find(t => t.id === s.teamId), b = teamsAll.find(t => t.id === s.opponentId);
            activeMatches.set(s.match.addr, { id: s.id, name: `${a ? a.tag : 'A'} vs ${b ? b.tag : 'B'}` });
        }
    } catch (e) { console.error('activeMatches', e.message); }
}
function endScrimMatch(s, reason) {
    if (!s.match || !s.match.active) return false;
    s.match.active = false; s.match.endedAt = Date.now(); s.match.endReason = reason || 'fin';
    activeMatches.delete(s.match.addr);
    return true;
}
// Jugadores vistos por el LAUNCHER conectados al servidor propio de la scrim
// (nivel "Con launcher"). En memoria + se guarda en la scrim la primera vez.
const launcherSeenMem = new Map();   // scrimId -> Map(nickLower -> ts)
let watchIndex = new Map();          // nickLower -> { id, addr }  (scrims "propio" de hoy)
function rebuildWatchIndex() {
    const m = new Map(); const now = Date.now();
    try {
        const teamsAll = readTeams().teams;
        for (const s of readScrims().scrims) {
            if (s.status !== 'matched' || !s.srv || s.srv.mode !== 'propio' || !s.srv.addr) continue;
            if (now < s.date - MATCH_WINDOW_BEFORE || now > s.date + MATCH_MAX_MS) continue;
            if (!isIPv4(s.srv.addr.split(':')[0])) continue;   // el launcher compara IP numerica
            for (const t of [teamsAll.find(x => x.id === s.teamId), teamsAll.find(x => x.id === s.opponentId)])
                for (const n of (t && t.members) || []) m.set(n.toLowerCase(), { id: s.id, addr: s.srv.addr });
        }
    } catch (e) { console.error('watchIndex', e.message); }
    watchIndex = m;
}
function noteLauncherSeen(scrimId, nickLower) {
    let mm = launcherSeenMem.get(scrimId);
    if (!mm) { mm = new Map(); launcherSeenMem.set(scrimId, mm); }
    const first = !mm.has(nickLower);
    mm.set(nickLower, Date.now());
    if (first) {   // se guarda en la scrim (sobrevive a un reinicio de la API)
        const data = readScrims(); const s = data.scrims.find(x => x.id === scrimId);
        if (s) { if (!s.launcherSeen || typeof s.launcherSeen !== 'object') s.launcherSeen = {}; s.launcherSeen[nickLower] = Date.now(); writeScrims(data); }
    }
}
setTimeout(() => { rebuildActiveMatches(); rebuildWatchIndex(); }, 1500);
setInterval(rebuildWatchIndex, 60000);
// Partidas que pasaron el maximo sin terminar: se cierran solas.
setInterval(() => {
    try {
        const data = readScrims(); let ch = false;
        for (const s of data.scrims) if (s.match && s.match.active && Date.now() - s.match.startedAt > MATCH_MAX_MS) ch = endScrimMatch(s, 'tiempo') || ch;
        if (ch) writeScrims(data);
    } catch (e) { console.error('match sweep', e.message); }
}, 60000);

// Nivel con el que se jugo (o se esta jugando) la scrim.
function scrimLevelNow(s) {
    if (!s.srv) return null;   // scrim vieja (antes de los niveles): sigue como antes
    const m = s.match;
    if (s.srv.mode === 'forjarex' && m && m.ack && (m.samples || 0) >= MATCH_MIN_SAMPLES) return 'verificada';
    if (s.srv.mode === 'propio') {
        const seen = new Set(Object.keys(s.launcherSeen || {}));
        for (const k of (launcherSeenMem.get(s.id) || new Map()).keys()) seen.add(k);
        const need = Math.ceil((s.players || 5) * 2 * 0.8);   // 80% de los jugadores
        if (seen.size >= need) return 'con_launcher';
    }
    return 'libre';
}
// Nivel que va a tener si se juega como esta configurada (para mostrar antes).
function scrimLevelPreview(s) {
    if (!s.srv) return null;
    if (s.levelFinal) return s.levelFinal;
    if (s.srv.mode === 'forjarex') return 'verificada';
    if (s.srv.mode === 'propio') return 'con_launcher';
    return 'libre';
}
function scrimSrvView(s, canSeePass) {
    if (!s.srv) return null;
    const v = { mode: s.srv.mode, name: s.srv.name || '', addr: s.srv.addr || '', serverId: s.srv.serverId || null,
        hasPass: !!s.srv.pass, moduleNoConsent: !!s.srv.moduleNoConsent };
    if (canSeePass && s.srv.pass) v.pass = s.srv.pass;
    const live = v.addr ? liveServerAt(v.addr) : null;
    v.live = live ? { map: live.map, players: live.players, max: live.max_players, hostname: live.hostname, status: live.anticheat_status } : null;
    return v;
}
// Aplica la eleccion de servidor (crear / editar / sala). Devuelve { error } u { ok }.
function applyScrimServer(s, body, teamsAll, byNick) {
    const mode = String(body.srvMode || '');
    if (!mode) return { ok: false };
    if (!SCRIM_SRV_MODES.includes(mode)) return { error: "Opción de servidor inválida." };
    if (s.match && s.match.active) return { error: "No se puede cambiar el servidor con la partida en curso." };
    const team = teamsAll.find(t => t.id === s.teamId), opp = s.opponentId ? teamsAll.find(t => t.id === s.opponentId) : null;
    const pass = cleanSrvPass(body.srvPass);
    if (pass === null) return { error: "La contraseña no puede tener espacios, comillas ni ;" };
    const base = { setBy: byNick, setAt: Date.now() };
    if (mode === 'definir') { s.srv = { mode, ...base }; s.server = SCRIM_SERVER.includes(body.server) ? body.server : 'A definir'; return { ok: true }; }
    const servers = readServers().servers;
    if (mode === 'forjarex') {
        const reg = servers.find(x => x.id === String(body.serverId || ''));
        if (!reg) return { error: "Elegí un servidor FORJAREX de la lista." };
        if (!srvConsent(reg, team, opp)) return { error: "El dueño de ese servidor no lo habilitó para scrims." };
        s.srv = { mode, serverId: reg.id, addr: `${String(reg.ip).toLowerCase()}:${reg.port}`, name: reg.name, pass, ...base };
        s.server = 'Tenemos servidor';
        return { ok: true };
    }
    const a = parseAddr(body.srvAddr);
    if (!a) return { error: "IP o puerto inválidos. Ejemplo: 190.12.34.56:27015" };
    const name = cleanText(body.srvName, 50);
    const reg = regServerAt(a.addr, servers);
    // Esa IP es un servidor FORJAREX habilitado: pasa sola a "verificada".
    if (reg && srvConsent(reg, team, opp)) {
        s.srv = { mode: 'forjarex', serverId: reg.id, addr: a.addr, name: name || reg.name, pass, ...base };
        s.server = 'Tenemos servidor';
        return { ok: true, auto: true };
    }
    s.srv = { mode: 'propio', addr: a.addr, name, pass, moduleNoConsent: !!(reg || liveServerAt(a.addr)), ...base };
    s.server = 'Tenemos servidor';
    return { ok: true };
}
// Estado de cada jugador de los dos equipos para la sala.
//  server = protegido y conectado al servidor de la scrim
//  ac     = protegido (launcher activo) pero no esta en ese servidor
//  off    = sin la proteccion activa
function scrimRosterStatus(s, teamsAll) {
    const team = teamsAll.find(t => t.id === s.teamId), opp = s.opponentId ? teamsAll.find(t => t.id === s.opponentId) : null;
    const addr = s.srv && s.srv.addr ? s.srv.addr.toLowerCase() : '';
    const mode = s.srv ? s.srv.mode : 'definir';
    const now = Date.now();
    const seen = launcherSeenMem.get(s.id) || new Map();
    const one = nick => {
        const nl = String(nick).toLowerCase();
        const p = activeProtections.get(nl);
        const prot = !!(p && p.verified === true && now - (p.lastSeen || 0) <= SIN_LATIDO_MS);
        let on = false;
        if (prot && addr) {
            if (mode === 'forjarex') on = String(p.gameServer || '').toLowerCase() === addr && now - (p.gameServerAt || 0) < 30000;
            else if (mode === 'propio') on = now - (seen.get(nl) || 0) < 90000;
        }
        return { nick, state: on ? 'server' : prot ? 'ac' : 'off' };
    };
    const A = (team ? team.members || [] : []).map(one), B = (opp ? opp.members || [] : []).map(one);
    const cnt = arr => arr.filter(x => x.state === 'server').length;
    return { team: A, opponent: B, onServer: { team: cnt(A), opponent: cnt(B) }, need: s.players || 5 };
}
function scrimMatchView(s) {
    if (!s.match) return null;
    return { active: !!s.match.active, startedAt: s.match.startedAt || 0, startedBy: s.match.startedBy || '', endedAt: s.match.endedAt || 0,
        endReason: s.match.endReason || '', ack: !!s.match.ack, samples: s.match.samples || 0, okSamples: s.match.okSamples || 0, grace: SCRIM_GRACE_S };
}
// El modulo reporto (cada ~30 s) un servidor con partida en curso.
function matchReportSample(scrimId, acked, list) {
    const data = readScrims(); const s = data.scrims.find(x => x.id === scrimId);
    if (!s || !s.match || !s.match.active) return;
    if (acked) {
        if (!s.match.ack) s.match.ack = Date.now();
        s.match.lastAck = Date.now();
        s.match.samples = (s.match.samples || 0) + 1;
        const humanos = (list || []).filter(p => !p.bot);
        if (humanos.length && humanos.every(p => p.state === 'ac')) s.match.okSamples = (s.match.okSamples || 0) + 1;
    }
    writeScrims(data);
}

// Servidores FORJAREX que se pueden elegir para una scrim.
app.get('/api/scrims/servers', (req, res) => {
    const session = getUserFromToken(req);
    const teamsAll = readTeams().teams;
    const mine = session ? teamsOfMember(teamsAll, session.nickname) : [];
    const myMembers = new Set(mine.flatMap(t => t.members || []));
    const busy = new Set(activeMatches.keys());
    const list = readServers().servers
        .filter(x => x.scrimsOk === true || myMembers.has(x.owner))
        .map(x => {
            const addr = `${String(x.ip).toLowerCase()}:${x.port}`;
            const live = liveServerAt(addr);
            return { id: x.id, name: x.name, addr, owner: x.owner, color: x.color, own: myMembers.has(x.owner),
                online: !!live, map: live ? live.map : '', players: live ? live.players : 0, max: live ? live.max_players : 0,
                status: live ? live.anticheat_status : '', busy: busy.has(addr) };
        })
        .sort((a, b) => (b.online - a.online) || (a.busy - b.busy) || (a.players - b.players) || a.name.localeCompare(b.name));
    res.json({ success: true, servers: list, grace: SCRIM_GRACE_S, levels: SCRIM_LEVELS_INFO });
});
// Cambiar el servidor de la scrim (cualquiera de los dos equipos o el staff).
app.post('/api/scrims/:id/server', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, teamsAll, team, opp, isCreator, isOpp, isStaff, session } = ctx;
    if (!isCreator && !isOpp && !isStaff) return res.json({ success: false, message: "No autorizado." });
    if (!['open', 'matched'].includes(s.status)) return res.json({ success: false, message: "Esta scrim ya se jugó o se cerró." });
    const r = applyScrimServer(s, req.body || {}, teamsAll, session.nickname);
    if (r.error) return res.json({ success: false, message: r.error });
    if (!r.ok) return res.json({ success: false, message: "Elegí una opción de servidor." });
    delete s.levelFinal;
    writeScrims(data);
    rebuildWatchIndex();
    const other = isCreator ? opp : team;
    if (other) {
        const db = readDB();
        const lv = SCRIM_LEVELS_INFO[scrimLevelPreview(s)];
        const donde = s.srv.mode === 'definir' ? 'servidor a definir' : `${s.srv.name ? s.srv.name + ' · ' : ''}${s.srv.addr}`;
        notifyTeam(db, other, "🖥️ Servidor de la scrim", `${session.nickname} eligió: ${donde}. Nivel: ${lv ? lv.icon + ' ' + lv.label : '-'}${lv && lv.elo ? ' (cuenta para el ELO)' : ' (no cuenta para el ELO)'}.`, "info");
        writeDB(db);
    }
    res.json({ success: true, auto: !!r.auto, mode: s.srv.mode });
});
// Estado de la sala (se consulta cada pocos segundos mientras esta abierta).
app.get('/api/scrims/:id/room', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { s, teamsAll, team, opp, isCreator, isOpp, isStaff } = ctx;
    const involved = isCreator || isOpp || isStaff;
    const now = Date.now();
    const roster = scrimRosterStatus(s, teamsAll);
    const srv = scrimSrvView(s, involved);
    const lvKey = s.match && !s.match.active && s.levelFinal ? s.levelFinal : scrimLevelPreview(s);
    // Se puede iniciar la partida verificada?
    let canStart = false, startWhy = '';
    if (!s.srv) startWhy = 'Esta scrim es de antes de la sala de partida.';
    else if (s.status !== 'matched') startWhy = 'La scrim tiene que estar confirmada.';
    else if (s.match && s.match.active) startWhy = 'La partida ya está en curso.';
    else if (s.srv.mode !== 'forjarex') startWhy = s.srv.mode === 'propio' ? 'Con un servidor propio sin módulo no hay partida verificada: juéguenla directamente.' : 'Primero elijan un servidor.';
    else if (now < s.date - MATCH_WINDOW_BEFORE) startWhy = 'Se puede iniciar desde 30 minutos antes del horario.';
    else if (now > s.date + MATCH_MAX_MS) startWhy = 'Pasó el horario de la scrim.';
    else if (!srv || !srv.live) startWhy = 'El servidor no está conectado a FORJAREX ahora mismo.';
    else if (activeMatches.has(s.srv.addr)) startWhy = 'Ese servidor ya tiene otra partida verificada en curso.';
    else if (roster.onServer.team < roster.need || roster.onServer.opponent < roster.need)
        startWhy = `Faltan jugadores protegidos en el servidor: ${team ? team.tag : 'A'} ${roster.onServer.team}/${roster.need} · ${opp ? opp.tag : 'B'} ${roster.onServer.opponent}/${roster.need}.`;
    else canStart = true;
    res.json({ success: true, involved, status: s.status, date: s.date, players: s.players || 5,
        team: teamPub(team), opponent: teamPub(opp), srv, level: lvKey ? SCRIM_LEVELS_INFO[lvKey] : null, levels: SCRIM_LEVELS_INFO,
        legacy: !s.srv, match: scrimMatchView(s), roster, canStart: canStart && involved, startWhy, grace: SCRIM_GRACE_S });
});
app.post('/api/scrims/:id/start', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, teamsAll, team, opp, isCreator, isOpp, isStaff, session } = ctx;
    if (!isCreator && !isOpp && !isStaff) return res.json({ success: false, message: "No autorizado." });
    if (!s.srv || s.srv.mode !== 'forjarex') return res.json({ success: false, message: "Solo se inicia una partida verificada en un servidor FORJAREX." });
    if (s.status !== 'matched') return res.json({ success: false, message: "La scrim tiene que estar confirmada." });
    if (s.match && s.match.active) return res.json({ success: false, message: "La partida ya está en curso." });
    const now = Date.now();
    if (now < s.date - MATCH_WINDOW_BEFORE) return res.json({ success: false, message: "Se puede iniciar desde 30 minutos antes del horario." });
    if (now > s.date + MATCH_MAX_MS) return res.json({ success: false, message: "Pasó el horario de la scrim." });
    const reg = s.srv.serverId ? readServers().servers.find(x => x.id === s.srv.serverId) : regServerAt(s.srv.addr);
    if (!srvConsent(reg, team, opp)) return res.json({ success: false, message: "El dueño de ese servidor ya no lo tiene habilitado para scrims." });
    if (!liveServerAt(s.srv.addr)) return res.json({ success: false, message: "El servidor no está conectado a FORJAREX ahora mismo." });
    if (activeMatches.has(s.srv.addr)) return res.json({ success: false, message: "Ese servidor ya tiene otra partida verificada en curso." });
    const r = scrimRosterStatus(s, teamsAll);
    if (r.onServer.team < r.need || r.onServer.opponent < r.need)
        return res.json({ success: false, message: `Faltan jugadores protegidos en el servidor (${r.onServer.team}/${r.need} y ${r.onServer.opponent}/${r.need}).` });
    s.match = { active: true, startedAt: now, startedBy: session.nickname, addr: s.srv.addr, ack: 0, samples: 0, okSamples: 0 };
    delete s.levelFinal;
    writeScrims(data);
    activeMatches.set(s.srv.addr, { id: s.id, name: `${team ? team.tag : 'A'} vs ${opp ? opp.tag : 'B'}` });
    const db = readDB();
    const msg = `${session.nickname} inició la partida verificada en ${s.srv.name || s.srv.addr}. Todos necesitan la protección activa: quien la pierda tiene 3 minutos para volver o lo expulsa el servidor.`;
    notifyTeam(db, team, "✅ Partida verificada en curso", msg, "success");
    notifyTeam(db, opp, "✅ Partida verificada en curso", msg, "success");
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/scrims/:id/end', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, isCreator, isOpp, isStaff } = ctx;
    if (!isCreator && !isOpp && !isStaff) return res.json({ success: false, message: "No autorizado." });
    if (!endScrimMatch(s, 'manual')) return res.json({ success: false, message: "No hay una partida en curso." });
    s.levelFinal = scrimLevelNow(s);
    writeScrims(data);
    res.json({ success: true, level: s.levelFinal });
});
// ============================================================
//  RESULTADOS DE SCRIMS: confirmacion entre los dos equipos
//  1) Un equipo carga el resultado -> "pending" (pendiente)
//  2) El otro equipo confirma -> oficial  |  dice "no es correcto" -> "disputed"
//  3) Si nadie responde en 24 h, se confirma solo
//  4) El staff resuelve disputas y puede corregir cualquier resultado
//  Solo los resultados oficiales cuentan para el ELO, el ranking y los premios.
// ============================================================
const SCRIM_CONFIRM_MS = 24 * 3600 * 1000;
const SCRIM_REWARD = { played: 15, win: 40, dailyPerTeam: 3 };
const ELO_START = 1000, ELO_K = 32, ELO_PROVISIONAL = 3;
const ELO_TIERS = [
    { min: 1350, name: 'Élite', color: '#ff4d8d' }, { min: 1250, name: 'Diamante', color: '#7df9ff' },
    { min: 1150, name: 'Platino', color: '#4fe3c1' }, { min: 1050, name: 'Oro', color: '#f5c542' },
    { min: 950, name: 'Plata', color: '#c0c8d6' }, { min: -Infinity, name: 'Bronce', color: '#cd8a52' }
];
function eloTier(elo) { const t = ELO_TIERS.find(x => elo >= x.min); return { name: t.name, color: t.color }; }
function scoreOk(v) { const n = parseInt(v); return Number.isInteger(n) && n >= 0 && n <= 99 ? n : null; }
function sharedMembers(a, b) { if (!a || !b) return false; const s = new Set(a.members || []); return (b.members || []).some(n => s.has(n)); }
// Recalcula el ELO de todos los equipos recorriendo los resultados oficiales en orden.
// Asi una correccion del staff se refleja sola, sin "deshacer" nada a mano.
let eloCache = { key: '', data: null };
function computeLadder(scrims) {
    const official = scrims.filter(s => s.status === 'finished' && s.result && s.result.official && !s.result.noRank && s.opponentId)
        .sort((a, b) => (a.result.at || a.date) - (b.result.at || b.date));
    const key = official.map(s => s.id + ':' + s.result.scoreA + '-' + s.result.scoreB + ':' + (s.result.at || 0)).join('|');
    if (eloCache.key === key && eloCache.data) return eloCache.data;
    const T = new Map();
    const get = id => { if (!T.has(id)) T.set(id, { elo: ELO_START, peak: ELO_START, played: 0, wins: 0, losses: 0, draws: 0, form: [], streak: 0, lastPlayed: 0, history: [] }); return T.get(id); };
    const deltas = {};
    for (const s of official) {
        const A = get(s.teamId), B = get(s.opponentId);
        const ea = 1 / (1 + Math.pow(10, (B.elo - A.elo) / 400));
        const sa = s.result.scoreA > s.result.scoreB ? 1 : s.result.scoreA < s.result.scoreB ? 0 : 0.5;
        const margin = Math.abs(s.result.scoreA - s.result.scoreB);
        const k = ELO_K * (margin >= 10 ? 1.25 : 1);
        const d = Math.round(k * (sa - ea));
        A.elo += d; B.elo -= d;
        deltas[s.id] = { a: d, b: -d };
        for (const [X, r, dd, opp] of [[A, sa, d, s.opponentId], [B, 1 - sa, -d, s.teamId]]) {
            X.played++; X.lastPlayed = Math.max(X.lastPlayed, s.date);
            const ch = r === 1 ? 'W' : r === 0 ? 'L' : 'D';
            if (ch === 'W') X.wins++; else if (ch === 'L') X.losses++; else X.draws++;
            X.form.push(ch); if (X.form.length > 5) X.form.shift();
            X.streak = ch === 'D' ? 0 : (ch === 'W' ? (X.streak > 0 ? X.streak + 1 : 1) : (X.streak < 0 ? X.streak - 1 : -1));
            X.peak = Math.max(X.peak, X.elo);
            X.history.push({ scrim: s.id, date: s.date, opp, res: ch, delta: dd, elo: X.elo });
        }
    }
    eloCache = { key, data: { teams: T, deltas } };
    return eloCache.data;
}
function teamElo(ladder, id) { const x = ladder.teams.get(id); const elo = x ? x.elo : ELO_START; return { elo, tier: eloTier(elo), provisional: !x || x.played < ELO_PROVISIONAL, played: x ? x.played : 0 }; }
function eloStakes(ladder, aId, bId) {
    const a = teamElo(ladder, aId).elo, b = teamElo(ladder, bId).elo;
    const ea = 1 / (1 + Math.pow(10, (b - a) / 400));
    return { aWin: Math.round(ELO_K * (1 - ea)), aLose: -Math.round(ELO_K * ea) };
}
function staffNicks(db) { return db.users.filter(u => u.role === 'admin' || u.role === 'owner').map(u => u.nickname); }
// Deja un resultado como OFICIAL: premios, notificaciones y ELO.
function finalizeScrimResult(data, s, scoreA, scoreB, how, byNick) {
    const teamsAll = readTeams().teams;
    const team = teamsAll.find(t => t.id === s.teamId), opp = teamsAll.find(t => t.id === s.opponentId);
    const prevWinner = s.rewardedWinner || null;
    endScrimMatch(s, 'resultado');
    const level = s.srv ? (s.levelFinal || scrimLevelNow(s)) : null;   // null = scrim de antes de los niveles
    const share = sharedMembers(team, opp);
    s.result = { scoreA, scoreB, official: true, how, by: byNick || null, at: Date.now(), level, noRank: share || (level !== null && level !== 'verificada'), shared: share };
    s.status = 'finished'; s.pending = null;
    if (s.dispute) s.dispute.closedAt = Date.now();
    writeScrims(data); // primero se guarda: los logros leen las scrims ya actualizadas
    const db = readDB();
    const winner = scoreA > scoreB ? s.teamId : scoreA < scoreB ? s.opponentId : 'draw';
    const findU = n => db.users.find(u => u.nickname === n);
    if (!s.result.noRank) {
        // premio por jugar (una sola vez por scrim y con tope diario por equipo)
        if (!s.rewardedPlayed) {
            const day = todayKey();
            for (const t of [team, opp]) {
                if (!t) continue;
                const cnt = data.scrims.filter(x => x.rewardDay === day && (x.teamId === t.id || x.opponentId === t.id) && x.rewardedPlayed).length;
                if (cnt >= SCRIM_REWARD.dailyPerTeam) continue;
                for (const n of t.members || []) addCoins(findU(n), SCRIM_REWARD.played, `Scrim jugada vs ${t.id === s.teamId ? (opp ? opp.name : '') : (team ? team.name : '')}`);
            }
            s.rewardedPlayed = true; s.rewardDay = day;
        }
        // premio al ganador (si el staff corrige y cambia el ganador, se mueve el premio)
        if (prevWinner !== winner) {
            const prevT = prevWinner && prevWinner !== 'draw' ? teamsAll.find(t => t.id === prevWinner) : null;
            if (prevT) for (const n of prevT.members || []) addCoins(findU(n), -Math.min(SCRIM_REWARD.win, (findU(n) || {}).coins || 0), 'Corrección de resultado de scrim');
            const winT = winner !== 'draw' ? teamsAll.find(t => t.id === winner) : null;
            if (winT) for (const n of winT.members || []) { const u = findU(n); addCoins(u, SCRIM_REWARD.win, `Victoria en scrim`); if (u) { checkAchievements(db, u, true); } }
            if (winT) { const loseT = teamsAll.find(t => t.id === (winner === s.teamId ? s.opponentId : s.teamId)); pushActivity(db, 'scrim', `⚔️ ${winT.name} ganó una scrim${loseT ? ' contra ' + loseT.name : ''} (${Math.max(scoreA, scoreB)}-${Math.min(scoreA, scoreB)})`); }
            s.rewardedWinner = winner;
        }
    }
    writeScrims(data);
    const ladder = computeLadder(data.scrims);
    const d = ladder.deltas[s.id];
    const fmt = n => (n > 0 ? '+' : '') + n;
    const line = `${team ? team.name : 'Equipo A'} ${scoreA} - ${scoreB} ${opp ? opp.name : 'Equipo B'}`;
    const how_ = { confirmed: 'confirmado por los dos equipos', auto: 'confirmado automáticamente (pasaron 24 h)', staff: 'definido por el staff' }[how] || '';
    const lvI = level ? SCRIM_LEVELS_INFO[level] : null;
    const elo = s.result.noRank ? (share ? ' (no cuenta para el ranking: los equipos comparten jugadores)' : ` (partida ${lvI ? lvI.icon + ' ' + lvI.label : 'no verificada'}: no cuenta para el ranking, solo las verificadas suman ELO)`)
        : (d ? ` ✅ Verificada · ELO: ${team ? team.tag : 'A'} ${fmt(d.a)}, ${opp ? opp.tag : 'B'} ${fmt(d.b)}.` : '');
    notifyTeam(db, team, "🏁 Resultado oficial", `${line}, ${how_}.${elo}`, "success");
    notifyTeam(db, opp, "🏁 Resultado oficial", `${line}, ${how_}.${elo}`, "success");
    writeDB(db);
}
// Confirma solos los resultados pendientes que pasaron las 24 h.
function sweepPendingResults() {
    const data = readScrims();
    const due = data.scrims.filter(s => s.status === 'pending' && s.pending && Date.now() - s.pending.at >= SCRIM_CONFIRM_MS);
    for (const s of due) finalizeScrimResult(data, s, s.pending.scoreA, s.pending.scoreB, 'auto', null);
    return due.length;
}
setInterval(() => { try { sweepPendingResults(); } catch (e) { console.error('scrims sweep', e.message); } }, 5 * 60 * 1000);

app.post('/api/scrims/:id/result', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, team, opp, isCreator, isOpp, isStaff, session } = ctx;
    if (!isCreator && !isOpp) return res.json({ success: false, message: isStaff ? "El staff corrige desde \"Corregir resultado\"." : "No autorizado." });
    if (s.status !== 'matched') return res.json({ success: false, message: s.status === 'pending' ? "Ya hay un resultado esperando confirmación." : "Solo se carga el resultado de una scrim confirmada." });
    if (s.date > Date.now()) return res.json({ success: false, message: "Todavía no se jugó." });
    const a = scoreOk(req.body.scoreA), b = scoreOk(req.body.scoreB);
    if (a === null || b === null) return res.json({ success: false, message: "Resultado inválido." });
    const byTeam = isCreator ? s.teamId : s.opponentId;
    let proof = null;
    if (req.body.proof) { proof = saveWallImage(req.body.proof); if (!proof) return res.json({ success: false, message: "La captura tiene que ser PNG, JPG, GIF o WEBP de hasta 2MB." }); }
    s.pending = { scoreA: a, scoreB: b, byTeam, by: session.nickname, at: Date.now() };
    if (!s.proofs || typeof s.proofs !== 'object') s.proofs = {};
    if (proof) s.proofs[byTeam] = proof;
    endScrimMatch(s, 'resultado');
    if (s.srv) s.levelFinal = scrimLevelNow(s);
    s.status = 'pending';
    writeScrims(data);
    const other = byTeam === s.teamId ? opp : team;
    const db = readDB();
    notifyTeam(db, other, "📋 Confirmá el resultado de la scrim", `${session.nickname} cargó ${team ? team.name : ''} ${a} - ${b} ${opp ? opp.name : ''}. Entrá a Scrims y tocá "Confirmar" o "No es correcto". Si no responden en 24 h se confirma solo.`, "warning");
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/scrims/:id/confirm', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, isCreator, isOpp, session } = ctx;
    if (s.status !== 'pending' || !s.pending) return res.json({ success: false, message: "No hay un resultado para confirmar." });
    const myTeam = isCreator && s.pending.byTeam !== s.teamId ? s.teamId : isOpp && s.pending.byTeam !== s.opponentId ? s.opponentId : null;
    if (!myTeam) return res.json({ success: false, message: "Lo tiene que confirmar el otro equipo." });
    finalizeScrimResult(data, s, s.pending.scoreA, s.pending.scoreB, 'confirmed', session.nickname);
    res.json({ success: true });
});
app.post('/api/scrims/:id/dispute', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, team, opp, isCreator, isOpp, session } = ctx;
    if (s.status !== 'pending' || !s.pending) return res.json({ success: false, message: "No hay un resultado para objetar." });
    const myTeam = isCreator && s.pending.byTeam !== s.teamId ? s.teamId : isOpp && s.pending.byTeam !== s.opponentId ? s.opponentId : null;
    if (!myTeam) return res.json({ success: false, message: "Lo tiene que responder el otro equipo." });
    const a = scoreOk(req.body.scoreA), b = scoreOk(req.body.scoreB);
    if (a === null || b === null) return res.json({ success: false, message: "Cargá el resultado que ustedes dicen que fue." });
    const note = cleanText(req.body.note, 400);
    if (note.length < 5) return res.json({ success: false, message: "Contale al staff qué pasó (mínimo 5 letras)." });
    let proof = null;
    if (req.body.proof) { proof = saveWallImage(req.body.proof); if (!proof) return res.json({ success: false, message: "La captura tiene que ser PNG, JPG, GIF o WEBP de hasta 2MB." }); }
    if (!s.proofs || typeof s.proofs !== 'object') s.proofs = {};
    if (proof) s.proofs[myTeam] = proof;
    s.dispute = { openedAt: Date.now(), openedBy: session.nickname, claims: {
        [s.pending.byTeam]: { scoreA: s.pending.scoreA, scoreB: s.pending.scoreB, by: s.pending.by, at: s.pending.at, note: '' },
        [myTeam]: { scoreA: a, scoreB: b, by: session.nickname, at: Date.now(), note } } };
    s.status = 'disputed';
    writeScrims(data);
    const db = readDB();
    const line = `${team ? team.name : 'A'} vs ${opp ? opp.name : 'B'}`;
    for (const n of staffNicks(db)) createNotification(db, n, "⚖️ Scrim en disputa", `${line}: los equipos no coinciden en el resultado. Resolvelo en Mi panel → Admin.`, "warning");
    notifyTeam(db, team, "⚖️ Resultado en disputa", `${line}: el staff va a revisar el resultado. Pueden subir una captura del marcador final desde Scrims.`, "warning");
    notifyTeam(db, opp, "⚖️ Resultado en disputa", `${line}: el staff va a revisar el resultado. Pueden subir una captura del marcador final desde Scrims.`, "warning");
    writeDB(db);
    res.json({ success: true });
});
// Subir (o cambiar) la captura del marcador mientras el resultado no es oficial.
app.post('/api/scrims/:id/proof', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, isCreator, isOpp } = ctx;
    if (!isCreator && !isOpp) return res.json({ success: false, message: "No autorizado." });
    if (!['pending', 'disputed'].includes(s.status)) return res.json({ success: false, message: "Solo mientras el resultado no es oficial." });
    const url = saveWallImage(req.body.proof);
    if (!url) return res.json({ success: false, message: "La captura tiene que ser PNG, JPG, GIF o WEBP de hasta 2MB." });
    const myTeam = isCreator ? s.teamId : s.opponentId;
    if (!s.proofs || typeof s.proofs !== 'object') s.proofs = {};
    if (s.proofs[myTeam]) deleteWallImage(s.proofs[myTeam]);
    s.proofs[myTeam] = url;
    writeScrims(data);
    res.json({ success: true, url });
});
// Staff: resolver una disputa o corregir cualquier resultado (o anularlo).
app.post('/api/scrims/:id/resolve', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, team, opp, isStaff, session } = ctx;
    if (!isStaff) return res.json({ success: false, message: "Solo el staff." });
    if (!s.opponentId || !['matched', 'pending', 'disputed', 'finished'].includes(s.status)) return res.json({ success: false, message: "Esta scrim no tiene un partido para resolver." });
    if (req.body.void) {
        const db = readDB();
        if (s.rewardedWinner && s.rewardedWinner !== 'draw') { const w = readTeams().teams.find(t => t.id === s.rewardedWinner); for (const n of (w && w.members) || []) { const u = db.users.find(x => x.nickname === n); if (u) addCoins(u, -Math.min(SCRIM_REWARD.win, u.coins || 0), 'Scrim anulada por el staff'); } }
        endScrimMatch(s, 'anulada');
        s.status = 'cancelled'; s.cancelReason = cleanText(req.body.reason, 150) || 'Anulada por el staff'; s.cancelledBy = session.nickname; s.pending = null; s.result = null; s.rewardedWinner = null;
        writeScrims(data);
        notifyTeam(db, team, "Scrim anulada", s.cancelReason, "warning"); notifyTeam(db, opp, "Scrim anulada", s.cancelReason, "warning");
        writeDB(db);
        return res.json({ success: true });
    }
    const a = scoreOk(req.body.scoreA), b = scoreOk(req.body.scoreB);
    if (a === null || b === null) return res.json({ success: false, message: "Resultado inválido." });
    if (s.dispute) s.dispute.resolvedBy = session.nickname;
    finalizeScrimResult(data, s, a, b, 'staff', session.nickname);
    res.json({ success: true });
});
app.get('/api/admin/scrims/disputes', requireAdmin, (req, res) => {
    const data = readScrims();
    const teamsAll = readTeams().teams;
    const list = data.scrims.filter(s => s.status === 'disputed' || s.status === 'pending').sort((a, b) => (a.status === 'disputed' ? 0 : 1) - (b.status === 'disputed' ? 0 : 1) || a.date - b.date)
        .map(s => ({ id: s.id, date: s.date, status: s.status, format: s.format, team: teamPub(teamsAll.find(t => t.id === s.teamId)), opponent: teamPub(teamsAll.find(t => t.id === s.opponentId)),
            pending: s.pending || null, dispute: s.dispute || null, proofs: s.proofs || {} }));
    res.json({ success: true, scrims: list, disputed: list.filter(s => s.status === 'disputed').length });
});
// Ranking de equipos por scrims (ELO)
app.get('/api/scrims/ladder', (req, res) => {
    const data = readScrims();
    const ladder = computeLadder(data.scrims);
    const teamsAll = readTeams().teams;
    const rows = [];
    for (const [id, x] of ladder.teams) {
        const t = teamsAll.find(z => z.id === id); if (!t) continue;
        rows.push({ ...teamPub(t), members: (t.members || []).length, elo: x.elo, peak: x.peak, tier: eloTier(x.elo), provisional: x.played < ELO_PROVISIONAL, played: x.played, wins: x.wins, losses: x.losses, draws: x.draws,
            winrate: x.played ? Math.round(x.wins * 100 / x.played) : 0, streak: x.streak, form: x.form, lastPlayed: x.lastPlayed });
    }
    rows.sort((a, b) => (a.provisional - b.provisional) || b.elo - a.elo || b.wins - a.wins);
    res.json({ success: true, teams: rows, tiers: ELO_TIERS.map(t => ({ name: t.name, color: t.color, min: Number.isFinite(t.min) ? t.min : 0 })), start: ELO_START });
});
app.get('/api/teams/:id/competitive', (req, res) => {
    const data = readScrims();
    const ladder = computeLadder(data.scrims);
    const teamsAll = readTeams().teams;
    const x = ladder.teams.get(req.params.id);
    const base = teamElo(ladder, req.params.id);
    const rows = [...ladder.teams.entries()].filter(([, v]) => v.played >= ELO_PROVISIONAL).sort((a, b) => b[1].elo - a[1].elo);
    const pos = rows.findIndex(([id]) => id === req.params.id);
    const last = x ? x.history.slice(-5).reverse().map(h => ({ ...h, opp: teamPub(teamsAll.find(t => t.id === h.opp)) })) : [];
    res.json({ success: true, elo: base.elo, tier: base.tier, provisional: base.provisional, rank: pos >= 0 ? pos + 1 : null,
        played: x ? x.played : 0, wins: x ? x.wins : 0, losses: x ? x.losses : 0, draws: x ? x.draws : 0, streak: x ? x.streak : 0, form: x ? x.form : [], peak: x ? x.peak : ELO_START, last });
});
app.delete('/api/scrims/:id', (req, res) => {
    const ctx = scrimAndRights(req, res); if (!ctx) return;
    const { data, s, isCreator, isStaff } = ctx;
    if (!isStaff && !(isCreator && s.status !== 'matched')) return res.json({ success: false, message: "Solo el staff (o el creador si todavía no tiene rival)." });
    data.scrims = data.scrims.filter(x => x.id !== s.id);
    writeScrims(data);
    res.json({ success: true });
});
app.get('/scrims', (req, res) => { sendPage(res, 'scrims.html', pageMeta('scrims')); });
app.get('/rankings', (req, res) => { sendPage(res, 'rankings.html', pageMeta('rankings')); });
app.get('/jugadores', (req, res) => { sendPage(res, 'jugadores.html', pageMeta('jugadores')); });
app.get('/mensajes', (req, res) => { res.sendFile(path.join(PUBLIC_DIR, 'mensajes.html')); });

// ============ CHAT ============
const chatMessages = [];
const MAX_CHAT_MESSAGES = 100;
const chatRateLimit = new Map();
const chatIdentities = new Map();
app.get('/api/chat/messages', (req, res) => {
    const since = parseInt(req.query.since) || 0;
    const msgs = chatMessages.filter(m => m.date > since).slice(-50);
    res.json(msgs);
});
app.post('/api/chat/identify', (req, res) => {
    // La identidad sale del token de sesion, NO de un nickname mandado en el
    // body (antes cualquiera podia escribir en el chat como otro usuario).
    const ip = req.ip || 'unknown';
    const session = getUserFromToken(req);
    if (session) {
        const db = readDB();
        const user = db.users.find(u => u.nickname === session.nickname);
        if (user) { chatIdentities.set(ip, { nickname: user.nickname, avatar: avatarOf(user), nickColor: getEffectiveColor(user), role: user.role }); return res.json({ success: true }); }
    }
    chatIdentities.set(ip, { nickname: null, avatar: null, nickColor: '#8a95a8', role: 'guest' });
    res.json({ success: true });
});
app.post('/api/chat/send', (req, res) => {
    const { text } = req.body;
    if (!text || typeof text !== 'string') return res.json({ success: false });
    const clean = text.trim().slice(0, 300);
    if (!clean) return res.json({ success: false });
    const ip = req.ip || 'unknown';
    const now = Date.now();
    const entry = chatRateLimit.get(ip) || { count: 0, first: now };
    if (now - entry.first > 10000) { entry.count = 0; entry.first = now; }
    entry.count++;
    chatRateLimit.set(ip, entry);
    if (entry.count > 5) return res.json({ success: false, message: "Demasiado rápido." });
    const identity = chatIdentities.get(ip) || { nickname: null, avatar: null, nickColor: '#8a95a8', role: 'guest' };
    const isGuest = !identity.nickname;
    const message = { id: crypto.randomBytes(6).toString('hex'), text: clean, nickname: isGuest ? 'JUGADOR NO REGISTRADO' : identity.nickname, avatar: isGuest ? null : identity.avatar, nickColor: isGuest ? '#8a95a8' : identity.nickColor, role: isGuest ? 'guest' : identity.role, isGuest, date: now };
    chatMessages.push(message);
    if (chatMessages.length > MAX_CHAT_MESSAGES) chatMessages.shift();
    res.json({ success: true });
});
// Registro publico: TODAS las cuentas baneadas hoy (automaticas y manuales),
// con su motivo. No se expone si el ban fue manual o automatico.
app.get('/api/public/bans', (req, res) => {
    const db = readDB();
    const autoNicks = new Set((db.bans || []).map(b => b.nickname));
    const bans = db.users.filter(u => u.status === 'banned').map(u => {
        const auto = (db.bans || []).filter(b => b.nickname === u.nickname).sort((a, b) => b.date - a.date)[0];
        const type = u.banType || (autoNicks.has(u.nickname) ? 'auto' : 'manual');
        return {
            nickname: u.nickname,
            // Publico: motivo conciso. NUNCA archivo, ubicacion ni hash.
            reason: publicBanReason(u, type === 'auto'),
            // Publico: NO se expone el HWID. El SteamID si (perfil publico de Steam).
            steamId: steamDeUsuario(u) || null,
            date: u.banDate || (auto && auto.date) || u.registeredAt || 0
        };
    }).sort((a, b) => b.date - a.date).slice(0, 200);
    res.json(bans);
});

// ============ ADMIN ============
// Todos los endpoints de administracion exigen sesion web con rol admin/owner.
// ANTES varios /api/admin/* no tenian ninguna autenticacion: cualquiera podia
// banear, cambiar la configuracion o descargar la base de usuarios con tokens.
function requireAdmin(req, res, next) {
    const session = getUserFromToken(req);
    if (!session) return res.status(401).json({ success: false, message: "No autorizado." });
    if (session.role !== 'admin' && session.role !== 'owner') return res.status(403).json({ success: false, message: "Requiere admin." });
    req.session = session;
    next();
}
function requireOwner(req, res, next) {
    const session = getUserFromToken(req);
    if (!session) return res.status(401).json({ success: false, message: "No autorizado." });
    if (session.role !== 'owner') return res.status(403).json({ success: false, message: "Solo el Desarrollador." });
    req.session = session;
    next();
}
// Un admin no puede sancionar a otro admin ni al owner; el owner puede todo.
function canModerate(actorRole, target) {
    if (!target) return false;
    if (actorRole === 'owner') return true;
    return target.role === 'player';
}
app.get('/api/web/admin/players', requireAdmin, (req, res) => {
    const db = readDB();
    const bl = db.blacklist || [];
    res.json(db.users.map(u => {
        const v = sanitizeUserForAdmin(u);
        // que bans de "hardware" tiene (para los botones del panel)
        v.steamBlacklisted = steamsDeUsuario(u).some(sid => bl.some(b => b.steamId === sid));
        v.hwidBlacklisted = !!(u.hwid && bl.some(b => b.hwid === u.hwid));
        return v;
    }).sort((a, b) => (b.lastHeartbeat || 0) - (a.lastHeartbeat || 0)));
});
// Los SteamID de una cuenta (el verificado por la web y el que vio el launcher)
function steamsDeUsuario(u) {
    return [u && u.steamId, u && u.steamIdLauncher].filter(steamValido).map(String).filter((x, i, a) => a.indexOf(x) === i);
}
// Quitar SOLO el ban de Steam de un jugador (solo el Desarrollador, igual que el HWID)
app.post('/api/admin/player/:nick/unban-steam', requireOwner, (req, res) => {
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(req.params.nick).toLowerCase());
    if (!user) return res.json({ success: false, message: 'Usuario no encontrado.' });
    const sids = steamsDeUsuario(user);
    if (!sids.length) return res.json({ success: false, message: 'Este jugador no tiene un SteamID registrado.' });
    const antes = db.blacklist.length;
    db.blacklist = db.blacklist.filter(b => !(b.steamId && sids.includes(String(b.steamId))));
    const quitados = antes - db.blacklist.length;
    writeDB(db);
    let msg = quitados ? `Se quitó el ban de Steam (${sids.join(', ')}).` : 'Su Steam no estaba en la lista de bans.';
    // Una cuenta BANEADA sigue bloqueando su Steam (cualquier cuenta con ese Steam no entra)
    if (user.status === 'banned') msg += ' OJO: la cuenta sigue BANEADA, y mientras lo esté su Steam sigue bloqueado. Usá "Quitar todos los bans" o "Desbanear".';
    console.log(`🔓 ${req.session.nickname} quito el ban de Steam de ${user.nickname} (${quitados})`);
    res.json({ success: true, message: msg });
});
// Quitar TODOS los bans de un jugador: cuenta + HWID + MAC + Steam (solo el Desarrollador)
app.post('/api/admin/player/:nick/unban-all', requireOwner, (req, res) => {
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(req.params.nick).toLowerCase());
    if (!user) return res.json({ success: false, message: 'Usuario no encontrado.' });
    const sids = steamsDeUsuario(user);
    const hw = user.hwid && !String(user.hwid).startsWith('PENDIENTE_') ? user.hwid : '';
    const hechos = [];
    const estabaBaneada = user.status === 'banned';
    if (estabaBaneada) { user.status = 'active'; user.banReason = ''; user.banDetails = ''; user.banDate = null; user.banType = null; hechos.push('cuenta'); }
    const antes = db.blacklist.length;
    let hwN = 0, macN = 0, stN = 0;
    db.blacklist = db.blacklist.filter(b => {
        if (hw && b.hwid === hw) { hwN++; return false; }
        if (user.mac && b.mac && b.mac === user.mac && !b.hwid) { macN++; return false; }
        if (b.steamId && sids.includes(String(b.steamId))) { stN++; return false; }
        return true;
    });
    if (hwN) hechos.push('HWID');
    if (macN) hechos.push('MAC');
    if (stN) hechos.push('Steam');
    if (!hechos.length) return res.json({ success: true, message: 'Este jugador no tenía ningún ban.' });
    createNotification(db, user.nickname, 'Has sido DESBANEADO', 'Se quitaron todos tus baneos. Ya podés volver a jugar.', 'success');
    writeDB(db);
    console.log(`🔓 ${req.session.nickname} quito TODOS los bans de ${user.nickname}: ${hechos.join(', ')} (${antes - db.blacklist.length} de la blacklist)`);
    res.json({ success: true, message: `Bans quitados: ${hechos.join(', ')}.` });
});
app.post('/api/web/admin/ban', requireAdmin, (req, res) => {
    const { nickname } = req.body;
    const reason = cleanText(req.body.reason, 200) || "Baneado";
    const db = readDB();
    const user = db.users.find(u => u.nickname === nickname);
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    if (!canModerate(req.session.role, user)) return res.json({ success: false, message: "No podés sancionar a ese usuario." });
    user.status = 'banned'; user.banReason = reason; user.banDetails = ""; user.banDate = Date.now(); user.banType = 'manual';
    createNotification(db, user.nickname, "Has sido BANEADO", `${reason}. No podés entrar a los servidores. Podés pedir el desbaneo en /desban`, "danger");
    deleteProtection(user.nickname.toLowerCase());
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/web/admin/unban', requireAdmin, (req, res) => {
    const { nickname } = req.body;
    const db = readDB();
    const user = db.users.find(u => u.nickname === nickname);
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    if (!canModerate(req.session.role, user)) return res.json({ success: false, message: "No podés modificar a ese usuario." });
    user.status = 'active'; user.banReason = ""; user.banDate = null;
    createNotification(db, user.nickname, "Has sido DESBANEADO", "Cuenta restaurada.", "success");
    writeDB(db);
    res.json({ success: true });
});
app.post('/api/web/admin/set-role', requireOwner, (req, res) => {
    const { nickname, role } = req.body;
    if (!['player', 'admin', 'owner'].includes(role)) return res.json({ success: false });
    const db = readDB();
    const user = db.users.find(u => u.nickname === nickname);
    if (user) { user.role = role; if (role === 'admin') user.nickColor = ADMIN_COLOR; else if (role === 'player' && !PLAYER_COLORS.includes(user.nickColor)) user.nickColor = PLAYER_COLORS[0]; createNotification(db, nickname, "Rango actualizado", `Nuevo rango: ${role === 'owner' ? 'Desarrollador' : role}`, "info"); writeDB(db); }
    res.json({ success: true });
});
// Cambiar la contraseña de un usuario (solo owner). Cierra sus sesiones.
app.post('/api/web/admin/set-password', requireOwner, (req, res) => {
    const { nickname, newPassword } = req.body;
    if (!nickname || !newPassword) return res.json({ success: false, message: "Datos incompletos." });
    if (!/^\d{4,20}$/.test(newPassword)) return res.json({ success: false, message: "La contraseña debe ser solo números (4-20 dígitos)." });
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(nickname).toLowerCase());
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    user.passwordHash = hashPassword(newPassword, user.salt);
    deleteProtection(user.nickname.toLowerCase());
    createNotification(db, user.nickname, "Contraseña cambiada", "Un administrador cambió tu contraseña.", "warning");
    writeDB(db);
    killWebSessions(user.nickname);
    res.json({ success: true });
});
app.delete('/api/admin/player/:nick', requireOwner, (req, res) => {
    const db = readDB();
    db.users = db.users.filter(u => u.nickname !== req.params.nick);
    deleteProtection(req.params.nick.toLowerCase());
    writeDB(db);
    killWebSessions(req.params.nick);
    res.json({ success: true });
});
app.patch('/api/admin/teams/:id', requireOwner, (req, res) => {
    const teams = readTeams();
    const team = teams.teams.find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "No encontrado." });
    const { name, tag, color, logo } = req.body;
    if (name) team.name = cleanText(name, 30);
    if (tag) {
        const t = cleanText(tag, 20);
        if (!TEAM_TAG_RE.test(t)) return res.json({ success: false, message: TEAM_TAG_MSG });
        team.tag = t;
    }
    if (isHexColor(color)) team.color = color;
    if (logo !== undefined) { if (logo && !isValidImage(logo)) return res.json({ success: false, message: "Logo inválido." }); team.logo = logo || null; }
    writeTeams(teams);
    res.json({ success: true });
});
app.patch('/api/admin/servers/:id', requireOwner, (req, res) => {
    const servers = readServers();
    const server = servers.servers.find(s => s.id === req.params.id);
    if (!server) return res.json({ success: false, message: "No encontrado." });
    const { name, ip, port, description, color, logo } = req.body;
    if (name) server.name = cleanText(name, 50);
    if (ip) { if (!/^[A-Za-z0-9.\-]{7,64}$/.test(ip)) return res.json({ success: false, message: "IP inválida." }); server.ip = ip; }
    if (port) { const p = parseInt(port, 10); if (p >= 1 && p <= 65535) server.port = p; }
    if (description !== undefined) server.description = cleanText(description, 1000);
    if (isHexColor(color)) server.color = color;
    if (logo !== undefined) { if (logo && !isValidImage(logo)) return res.json({ success: false, message: "Logo inválido." }); server.logo = logo || null; }
    // El dueno decide si su servidor se puede elegir para scrims verificadas
    if (req.body.scrimsOk !== undefined) server.scrimsOk = req.body.scrimsOk === true;
    writeServers(servers);
    res.json({ success: true });
});
app.get('/api/admin/players', requireAdmin, (req, res) => {
    const db = readDB();
    res.json(db.users.map(sanitizeUserForAdmin).sort((a, b) => (b.lastHeartbeat || 0) - (a.lastHeartbeat || 0)));
});
app.get('/api/admin/bans', requireAdmin, (req, res) => { const db = readDB(); res.json((db.bans || []).sort((a, b) => b.date - a.date)); });
// Historial de archivos detectados de UN jugador (solo staff): incluye hash y
// ubicacion de cada archivo, etapa y si derivo en ban.
app.get('/api/admin/player/:nick/detections', requireAdmin, (req, res) => {
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(req.params.nick).toLowerCase());
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    const list = (user.detections || []).slice().sort((a, b) => b.date - a.date);
    // Si una deteccion llego sin ruta completa o sin hash (p.ej. solo el nombre
    // "AlterNative.dll"), se busca el mismo archivo en otras detecciones (de este
    // jugador primero, despues de todos) que si tengan ruta y hash, y se adjunta
    // como referencia para el staff. No modifica lo guardado.
    const tieneRuta = x => /[\\/]/.test(String(x.filePath || ''));
    const nombreDe = x => String(x.fileName || '').trim().toLowerCase();
    const fuentes = [...(user.detections || []), ...(db.detections || [])];
    const out = list.map(x => {
        const n = nombreDe(x);
        if (!n || (tieneRuta(x) && x.fileHash)) return x;
        const ref = fuentes.find(y => y !== x && nombreDe(y) === n && tieneRuta(y) && y.fileHash);
        return ref ? { ...x, refPath: ref.filePath, refHash: ref.fileHash, refDate: ref.date, refNick: ref.nickname } : x;
    });
    res.json({ success: true, nickname: user.nickname, detections: out });
});
// BORRAR el historial de detecciones de UN jugador (staff).
// Sin ?id= borra TODO su historial; con ?id=<id> borra solo esa deteccion.
// Se borra del jugador y tambien del feed global. No toca bans ni capturas.
app.delete('/api/admin/player/:nick/detections', requireAdmin, (req, res) => {
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(req.params.nick).toLowerCase());
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    const one = req.query.id ? String(req.query.id) : '';
    const nickL = user.nickname.toLowerCase();
    const before = (user.detections || []).length;
    if (one) {
        user.detections = (user.detections || []).filter(d => d.id !== one);
        db.detections = (db.detections || []).filter(d => d.id !== one);
    } else {
        user.detections = [];
        db.detections = (db.detections || []).filter(d => String(d.nickname || '').toLowerCase() !== nickL);
    }
    const removed = before - user.detections.length;
    writeDB(db);
    console.log(`[staff] ${req.session.nickname} borro ${one ? 'una deteccion' : 'el historial de detecciones'} de ${user.nickname} (${removed})`);
    res.json({ success: true, removed });
});
// Feed global de detecciones (solo staff).
// Lista de capturas de un jugador (solo staff): nombres y fechas, mas nuevas
// primero. La imagen se baja aparte por /api/admin/screenshot/...
app.get('/api/admin/player/:nick/screenshots', requireAdmin, (req, res) => {
    const db = readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(req.params.nick).toLowerCase());
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    const dir = carpetaJugador(user.nickname);
    limpiarCapturasViejas(dir);
    let files = [];
    try { files = fs.readdirSync(dir).filter(f => SHOT_FILE_RE.test(f)); } catch (e) {}
    const shots = files.map(f => ({ file: f, date: parseInt(f.slice(0, 13)) || 0, mode: f.slice(-5, -4) })).sort((a, b) => b.date - a.date);
    res.json({ success: true, nickname: user.nickname, shots });
});
// Sirve UNA imagen de captura. Como va en un <img>, acepta el token tambien
// por query (?t=). Valida nick y nombre de archivo contra path traversal.
app.get('/api/admin/screenshot/:nick/:file', (req, res) => {
    const token = (req.headers['authorization'] || '').replace('Bearer ', '') || req.query.t;
    const session = token ? webSessions.get(token) : null;
    if (!session || session.expires < Date.now()) return res.status(401).send('No autorizado');
    const u = peekJsonFile(DB_FILE, getDefaultDB()).users.find(x => x.nickname === session.nickname);
    if (!u || (u.role !== 'admin' && u.role !== 'owner')) return res.status(403).send('Prohibido');
    if (!SHOT_FILE_RE.test(String(req.params.file))) return res.status(400).send('Nombre invalido');
    const db = readDB();
    const target = db.users.find(x => x.nickname.toLowerCase() === String(req.params.nick).toLowerCase());
    if (!target) return res.status(404).send('No encontrado');
    const file = path.join(carpetaJugador(target.nickname), req.params.file);
    if (!file.startsWith(SHOTS_DIR) || !fs.existsSync(file)) return res.status(404).send('No encontrado');
    res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'private, max-age=86400' });
    fs.createReadStream(file).pipe(res);
});
app.get('/api/admin/detections', requireAdmin, (req, res) => {
    const db = readDB();
    res.json((db.detections || []).slice().sort((a, b) => b.date - a.date).slice(0, 500));
});
app.post('/api/admin/toggle-ban', requireAdmin, (req, res) => {
    const { nickname, status } = req.body;
    const reason = cleanText(req.body.reason, 200) || "Manual Ban";
    const db = readDB();
    const user = db.users.find(u => u.nickname === nickname);
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    if (!canModerate(req.session.role, user)) return res.json({ success: false, message: "No podés sancionar a ese usuario." });
    user.status = status ? 'banned' : 'active'; user.banReason = status ? reason : ""; user.banDate = status ? Date.now() : null; user.banType = status ? 'manual' : null;
    if (status) createNotification(db, user.nickname, "Has sido BANEADO", reason, "danger"); else createNotification(db, user.nickname, "Has sido DESBANEADO", "Cuenta restaurada.", "success");
    writeDB(db);
    if (status) deleteProtection(user.nickname.toLowerCase());
    res.json({ success: true });
});
app.post('/api/admin/ban-hwid', requireOwner, (req, res) => {
    const { hwid } = req.body;
    if (!hwid || String(hwid).startsWith('PENDIENTE_')) return res.json({ success: false, message: "HWID inválido." });
    const reason = cleanText(req.body.reason, 200) || "Manual Ban";
    const db = readDB();
    if (!db.blacklist.find(b => b.hwid === hwid)) db.blacklist.push({ hwid, reason, details: cleanText(req.body.details, 300), date: Date.now() });
    db.users.forEach(user => { if (user.hwid === hwid) { user.status = 'banned'; user.banReason = reason; user.banDate = Date.now(); user.banType = 'manual'; createNotification(db, user.nickname, "HWID BANEADO", reason, "danger"); deleteProtection(user.nickname.toLowerCase()); } });
    writeDB(db);
    res.json({ success: true });
});
// Activa/desactiva el MODO PRUEBA del anti-cheat para una cuenta (solo owner).
app.post('/api/admin/test-mode', requireOwner, (req, res) => {
    const { nickname, enabled } = req.body;
    const db = readDB();
    const u = db.users.find(x => x.nickname === nickname);
    if (!u) return res.json({ success: false, message: "Usuario no encontrado." });
    u.acTestMode = !!enabled;
    writeDB(db);
    res.json({ success: true, acTestMode: u.acTestMode });
});
app.post('/api/admin/unban-hwid', requireOwner, (req, res) => {
    const { hwid } = req.body;
    const db = readDB();
    db.blacklist = db.blacklist.filter(b => b.hwid !== hwid);
    db.users.forEach(user => { if (user.hwid === hwid) { user.status = 'active'; user.banReason = ""; user.banDate = null; createNotification(db, user.nickname, "HWID DESBANEADO", "PC desbloqueada.", "success"); } });
    writeDB(db);
    res.json({ success: true });
});
app.get('/api/admin/blacklist', requireAdmin, (req, res) => { const db = readDB(); res.json((db.blacklist || []).sort((a, b) => b.date - a.date)); });
app.get('/api/admin/config', requireAdmin, (req, res) => { const db = readDB(); res.json({ module_version: db.config.module_version, launcher_version: db.config.launcher_version, maintenance: db.config.maintenance, message: db.config.message, autoScreenshots: db.config.autoScreenshots !== false, heatmap: db.config.heatmap === true, pendingModule: db.config.pendingModule || null }); });
// Toggle de capturas automaticas (cualquier staff, no solo el owner).
app.post('/api/admin/screenshots-auto', requireAdmin, (req, res) => {
    const db = readDB();
    db.config.autoScreenshots = req.body.enabled === true;
    writeDB(db);
    res.json({ success: true, autoScreenshots: db.config.autoScreenshots });
});
// Captura MANUAL: marca un pedido para ese jugador. Lo entrega el proximo
// heartbeat (en segundos). mode 'f' = escritorio completo (cheats externos),
// 'w' = solo la ventana del juego.
app.post('/api/admin/request-screenshot', requireAdmin, (req, res) => {
    const { nickname, mode } = req.body;
    if (!nickname) return res.json({ success: false, message: "Falta el jugador." });
    const nickLower = String(nickname).toLowerCase();
    const prot = activeProtections.get(nickLower);
    if (!prot || (Date.now() - (prot.lastSeen || 0) > 25000))
        return res.json({ success: false, message: "El jugador no está en línea con la protección activa." });
    setProtection(nickLower, { ...prot, manualShot: ['w', 'f', 's'].includes(mode) ? mode : 'f' });
    res.json({ success: true, message: "Captura solicitada. Aparecerá en unos segundos." });
});
app.post('/api/admin/config', requireOwner, (req, res) => {
    const { maintenance, message, module_version, launcher_version } = req.body;
    // Una version mal escrita ("v3.9", "3.9.5 beta") dejaria a todos los
    // servidores DESACTUALIZADOS: solo numeros separados por puntos.
    if (module_version && !VER_RE.test(String(module_version).trim())) return res.json({ success: false, message: 'Versión de módulo inválida. Usá solo números y puntos, ej: 3.9.5' });
    if (launcher_version && !VER_RE.test(String(launcher_version).trim())) return res.json({ success: false, message: 'Versión de launcher inválida. Usá solo números y puntos, ej: 1.0.0' });
    const db = readDB();
    const antes = { ...db.config };
    // SUBIR la version minima del modulo con servidores que quedarian viejos:
    // no se aplica ya. Se programa para dentro de MODULE_UPDATE_MIN minutos y en
    // ese tiempo los servidores desactualizados reciben 3 avisos en el chat
    // (uno por minuto). Con applyNow:true se aplica en el momento.
    let programado = null;
    const nuevoMod = module_version ? String(module_version).trim() : '';
    if (nuevoMod && nuevoMod !== db.config.module_version) {
        const sube = verCmp(nuevoMod, db.config.module_version) > 0;
        const viejos = servidoresQueQuedanViejos(nuevoMod);
        if (sube && viejos.length && req.body.applyNow !== true) {
            programado = { version: nuevoMod, from: db.config.module_version, startedAt: Date.now(), applyAt: Date.now() + MODULE_UPDATE_MIN * 60000 };
            db.config.pendingModule = programado;
            moduleWarned.clear();
            req.body.module_version = '';   // se mantiene la actual hasta applyAt
        } else delete db.config.pendingModule;
    }
    // Se CONSERVA todo lo demas de la configuracion (mapa de calor, launchers
    // aprobados, exigir launcher original, donaciones, pagos...). Antes se armaba
    // de cero y cada vez que se guardaba (ej. mantenimiento) se perdia todo eso.
    db.config = {
        ...db.config,
        module_version: req.body.module_version ? String(req.body.module_version).trim() : db.config.module_version,
        launcher_version: launcher_version ? String(launcher_version).trim() : db.config.launcher_version,
        maintenance: maintenance !== undefined ? maintenance === true : db.config.maintenance,
        message: message ? cleanText(message, 300) : db.config.message,
        autoScreenshots: req.body.autoScreenshots !== undefined ? req.body.autoScreenshots === true : (db.config.autoScreenshots !== false)
    };
    if (antes.pendingModule && !programado && !(module_version && String(module_version).trim() !== antes.module_version)) db.config.pendingModule = antes.pendingModule;
    if (programado) db.config.pendingModule = programado;
    const cambios = [];
    if (programado) cambios.push(`módulo mínimo ${programado.from} → ${programado.version} PROGRAMADO: se aplica en ${MODULE_UPDATE_MIN} min (los servidores desactualizados reciben 3 avisos)`);
    if (antes.maintenance !== db.config.maintenance) cambios.push(db.config.maintenance ? 'mantenimiento ACTIVADO' : 'mantenimiento desactivado');
    if (antes.module_version !== db.config.module_version) cambios.push(`módulo mínimo ${antes.module_version} → ${db.config.module_version}`);
    if (antes.launcher_version !== db.config.launcher_version) cambios.push(`launcher mínimo ${antes.launcher_version} → ${db.config.launcher_version}`);
    if (cambios.length) console.log(`⚙️  Config cambiada por ${req.session ? req.session.nickname : 'owner'}: ${cambios.join(', ')}`);
    writeDB(db);
    res.json({ success: true, cambios });
});
// Que pasaria con una version minima nueva, ANTES de guardarla: que servidores
// quedarian DESACTUALIZADOS y cuantos jugadores en linea tienen un launcher viejo.
// Los modulos anteriores a 3.9.5 no mandan su version y comparan EXACTO contra
// la del panel (su valor fijo era "1.0.0"): con cualquier otro valor se desactualizan.
function moduloQuedaViejo(srvModule, minVer) {
    if (!srvModule) return String(minVer) !== '1.0.0';
    return verCmp(srvModule, minVer) < 0;
}
const MODULE_UPDATE_MIN = parseFloat(process.env.FX_UPD_MIN) || 3;              // minutos entre "guardar" y aplicar la version nueva
const moduleWarned = new Map();            // servidor -> avisos ya mandados (0..3)
function servidoresQueQuedanViejos(minVer) {
    const now = Date.now();
    return [...activeServers.values()].filter(s => now - s.last_update < 120000 && moduloQuedaViejo(s.module, minVer));
}
// Servidor que pregunta (ip:puerto de serverKeyOf) -> su reporte en activeServers
function srvPorClave(key) {
    if (activeServers.has(key)) return activeServers.get(key);
    const [ip, port] = String(key).split(':');
    const mismoPuerto = [...activeServers.values()].filter(s => String(s.port) === port);
    return mismoPuerto.find(s => s.ip === ip) || (mismoPuerto.length === 1 ? mismoPuerto[0] : null);
}
// Aplica la version programada cuando se cumple el plazo
function aplicarModuloProgramado() {
    const db0 = peekDB();
    const pm = db0.config && db0.config.pendingModule;
    if (!pm || Date.now() < pm.applyAt) return;
    const db = readDB();
    if (!db.config.pendingModule) return;
    console.log(`⚙️  Version minima del modulo aplicada: ${db.config.module_version} → ${db.config.pendingModule.version}`);
    db.config.module_version = db.config.pendingModule.version;
    delete db.config.pendingModule;
    moduleWarned.clear();
    writeDB(db);
}
// Si la API se reinicia (o estuvo caida) con una actualizacion programada, la
// cuenta regresiva arranca de nuevo: asi los servidores reciben los 3 avisos
// completos y nunca se aplica "de golpe" al volver la API.
(function reprogramarAlArrancar() {
    try {
        const db = readDB();
        const pm = db.config && db.config.pendingModule;
        if (!pm) return;
        pm.startedAt = Date.now(); pm.applyAt = Date.now() + MODULE_UPDATE_MIN * 60000;
        writeDB(db);
        console.log(`⏳ Actualizacion del modulo a ${pm.version} reprogramada: ${MODULE_UPDATE_MIN} min con 3 avisos (la API se reinicio)`);
    } catch (e) {}
})();
setInterval(aplicarModuloProgramado, 5000);
// Aviso para un servidor desactualizado mientras corre la cuenta regresiva
// (3 avisos: al guardar, al minuto 1 y al minuto 2). null si no le toca.
function avisoModuloPara(key) {
    const pm = (peekDB().config || {}).pendingModule;
    if (!pm) return null;
    const srv = srvPorClave(key);
    if (srv && !moduloQuedaViejo(srv.module, pm.version)) return null;   // ya esta al dia
    if (!srv) return null;
    const now = Date.now();
    const n = moduleWarned.get(key) || 0;
    const tramo = Math.floor((now - pm.startedAt) / 60000);   // 0, 1, 2...
    if (n >= 3 || n > tramo) return null;
    moduleWarned.set(key, n + 1);
    const min = Math.max(1, Math.ceil((pm.applyAt - now) / 60000));
    return renderAutoMsg(`{verde}ATENCION (${n + 1}/3):{blanco} en ${min} min se actualiza el modulo FORJAREX a v${pm.version}. Por favor actualice este servidor a la version correspondiente del modulo para evitar problemas.`, key).text;
}
app.post('/api/admin/config/module-update', requireOwner, (req, res) => {
    const db = readDB();
    const pm = db.config.pendingModule;
    if (!pm) return res.json({ success: false, message: 'No hay ninguna actualización programada.' });
    if (req.body.action === 'cancel') {
        delete db.config.pendingModule; moduleWarned.clear(); writeDB(db);
        console.log(`⚙️  Actualizacion del modulo a ${pm.version} CANCELADA`);
        return res.json({ success: true, message: 'Actualización cancelada. Sigue la versión ' + db.config.module_version + '.' });
    }
    if (req.body.action === 'now') {
        db.config.module_version = pm.version; delete db.config.pendingModule; moduleWarned.clear(); writeDB(db);
        console.log(`⚙️  Version minima del modulo aplicada YA: ${pm.from} → ${pm.version}`);
        return res.json({ success: true, message: 'Versión ' + pm.version + ' aplicada.' });
    }
    res.json({ success: false, message: 'Acción inválida.' });
});
// ---- Launchers originales (panel del Desarrollador) ----
function launcherHashesView(db) {
    const ok = new Set((db.config.launcherHashes || []).map(x => x.hash));
    const now = Date.now();
    const enLinea = {};
    for (const [, d] of activeProtections) if (d && now - (d.lastSeen || 0) < 30000) { const h = d.exeHash || '(sin hash)'; enLinea[h] = (enLinea[h] || 0) + 1; }
    return {
        success: true, require: !!db.config.requireOriginal,
        allowed: (db.config.launcherHashes || []).map(x => ({ ...x, online: enLinea[x.hash] || 0 })),
        seen: [...seenLauncherHashes.entries()].sort((a, b) => b[1].lastSeen - a[1].lastSeen).slice(0, 30)
            .map(([hash, e]) => ({ hash, count: e.count, nicks: [...e.nicks], lastSeen: e.lastSeen, version: e.version, allowed: ok.has(hash), online: enLinea[hash] || 0 })),
        onlineSinAprobar: Object.entries(enLinea).filter(([h]) => !ok.has(h)).reduce((a, [, n]) => a + n, 0)
    };
}
app.get('/api/admin/launcher-hashes', requireOwner, (req, res) => res.json(launcherHashesView(peekDB())));
app.post('/api/admin/launcher-hashes', requireOwner, (req, res) => {
    const db = readDB();
    if (!Array.isArray(db.config.launcherHashes)) db.config.launcherHashes = [];
    const action = req.body.action;
    if (action === 'add') {
        const h = cleanExeHash(req.body.hash);
        if (!h) return res.json({ success: false, message: 'Hash inválido: tienen que ser 64 caracteres hexadecimales (SHA-256).' });
        if (db.config.launcherHashes.some(x => x.hash === h)) return res.json({ success: false, message: 'Ese hash ya está aprobado.' });
        db.config.launcherHashes.push({ hash: h, label: cleanText(req.body.label, 40) || '', addedAt: Date.now() });
        if (db.config.launcherHashes.length > 50) db.config.launcherHashes.shift();
        console.log(`🛡️  Launcher original aprobado: ${h.slice(0, 12)}… (${req.session.nickname})`);
    } else if (action === 'remove') {
        const h = cleanExeHash(req.body.hash);
        db.config.launcherHashes = db.config.launcherHashes.filter(x => x.hash !== h);
        if (!db.config.launcherHashes.length && db.config.requireOriginal) { db.config.requireOriginal = false; }
        console.log(`🛡️  Launcher quitado de los originales: ${h.slice(0, 12)}… (${req.session.nickname})`);
    } else if (action === 'require') {
        const on = req.body.enabled === true;
        if (on && !db.config.launcherHashes.length) return res.json({ success: false, message: 'Primero aprobá al menos un launcher original (si no, nadie podría jugar).' });
        db.config.requireOriginal = on;
        console.log(`🛡️  Exigir launcher original: ${on ? 'ACTIVADO' : 'desactivado'} (${req.session.nickname})`);
    } else return res.json({ success: false, message: 'Acción inválida.' });
    writeDB(db);
    res.json(launcherHashesView(db));
});
app.get('/api/admin/config/impact', requireOwner, (req, res) => {
    const db = peekDB();
    let mod = VER_RE.test(String(req.query.module || '')) ? String(req.query.module) : db.config.module_version;
    // con una actualizacion programada, la tabla muestra contra la version que VIENE
    if (db.config.pendingModule && mod === db.config.module_version) mod = db.config.pendingModule.version;
    const lau = VER_RE.test(String(req.query.launcher || '')) ? String(req.query.launcher) : db.config.launcher_version;
    const now = Date.now();
    const servers = [...activeServers.values()].filter(s => now - s.last_update < 120000).map(s => ({
        name: s.hostname || `${s.ip}:${s.port}`, addr: `${s.ip}:${s.port}`, module: s.module || '', status: s.anticheat_status,
        players: s.players, viejo: moduloQuedaViejo(s.module, mod)
    }));
    const vivos = [...activeProtections.entries()].filter(([, d]) => d && now - (d.lastSeen || 0) < 30000);
    const lanzadores = {};
    for (const [, d] of vivos) { const v = d.lver || '?'; lanzadores[v] = (lanzadores[v] || 0) + 1; }
    const jugViejos = vivos.filter(([, d]) => d.lver && verCmp(d.lver, lau) < 0).length;
    res.json({ success: true, module: mod, launcher: lau, servers, serversViejos: servers.filter(s => s.viejo).length,
        online: vivos.length, launchers: lanzadores, jugadoresViejos: jugViejos, maintenance: !!db.config.maintenance,
        pendingModule: db.config.pendingModule || null, updateMin: MODULE_UPDATE_MIN });
});

// ============ GAME SERVERS / STATS ============
// Estos endpoints los llama el PLUGIN del servidor de juego: exigen serverKey
// + timestamp (igual que set-challenge / verify-session). Antes cualquiera
// podia inventar servidores o sumarle horas de juego a cualquier cuenta.
app.post('/api/server/report', (req, res) => {
    if (!checkServerAuth(req)) return res.json({ success: false, message: "auth" });
    const { port, map, players, max_players, anticheat_status } = req.body;
    // Sin IP en el reporte se usa la IP publica de la que llega el pedido
    const ip = req.body.ip || normIP(req.ip);
    if (!ip || !port) return res.json({ success: false });
    const sip = cleanText(ip, 64), sport = parseInt(port, 10) || 0;
    // Lista de jugadores (modulo v3.9+): nombre, frags, estado del anti-cheat, tiempo
    const list = Array.isArray(req.body.list) ? req.body.list.slice(0, 64).map(p => ({
        name: cleanText(p && p.name, 32) || 'Player',
        frags: Math.max(-9999, Math.min(99999, parseInt(p && p.frags) || 0)),
        state: ['ac', 'off', 'pend'].includes(p && p.state) ? p.state : 'pend',
        bot: !!(p && p.bot),
        time: Math.max(0, Math.min(86400 * 7, parseInt(p && p.time) || 0))
    })) : null;
    const prevSrv = activeServers.get(`${sip}:${sport}`);
    activeServers.set(`${sip}:${sport}`, {
        ip: sip, port: sport, map: cleanText(map, 64) || "unknown", players: parseInt(players) || 0, max_players: parseInt(max_players) || 32,
        anticheat_status: cleanText(anticheat_status, 40) || "DESCONOCIDO", last_update: Date.now(),
        hostname: cleanText(req.body.hostname, 64) || (prevSrv && prevSrv.hostname) || '',
        module: cleanText(req.body.module, 20) || '',   // v3.9.5+ (los anteriores no la mandan)
        list: list || (prevSrv && prevSrv.list) || null,
        mapSince: (prevSrv && prevSrv.map === (cleanText(map, 64) || "unknown")) ? prevSrv.mapSince : Date.now()
    });
    const now = Date.now();
    for (const [k, s] of activeServers.entries()) if (now - s.last_update > 120000) activeServers.delete(k);
    // Partida verificada (scrim) en ESTE servidor: el modulo exige la proteccion
    // a todos y confirma que la recibio mandando "match" en el proximo reporte.
    const am = activeMatches.get(`${sip}:${sport}`.toLowerCase());
    if (am) {
        try { matchReportSample(am.id, String(req.body.match || '') === am.id, list); } catch (e) { console.error('match sample', e.message); }
        return res.json({ success: true, matchId: am.id, matchName: am.name, matchGrace: String(SCRIM_GRACE_S) });
    }
    res.json({ success: true, matchId: '' });
});
app.get('/api/game-servers', (req, res) => { res.json(Array.from(activeServers.values()).sort((a, b) => b.last_update - a.last_update)); });
app.post('/api/player/stats', (req, res) => {
    if (!checkServerAuth(req)) return res.json({ success: false, message: "auth" });
    const { nickname, hwid } = req.body;
    const playtime = parseInt(req.body.playtime) || 0;
    if (!nickname || !hwid || playtime < 0 || playtime > 86400) return res.json({ success: false });
    const existing = playerStats.get(hwid) || { nickname, playtime: 0 };
    existing.nickname = cleanText(nickname, 32); existing.playtime = playtime || existing.playtime;
    playerStats.set(hwid, existing);
    const db = readDB();
    const user = db.users.find(u => u.hwid === hwid);
    // Las horas se cuentan con el launcher (addPlaytime); esto ya no las suma.
    void user;
    res.json({ success: true });
});
app.get('/api/top-players', (req, res) => { res.json(Array.from(playerStats.values()).sort((a, b) => b.playtime - a.playtime).slice(0, 50)); });


// ============================================================
//  MAPAS DE CALOR + MAPAS JUGADOS
//  - Mapas jugados (kills, muertes y rondas por mapa): siempre, es muy liviano.
//  - Mapa de calor: el modulo manda la posicion (x, y del juego) de cada kill
//    (donde estaba el que mato) y de cada muerte. Solo si el staff lo activo
//    (db.config.heatmap): asi se puede medir cuanto consume.
//  Se guarda agregado en celdas de HEAT_CELL unidades (no cada punto), en un
//  archivo aparte (data/heatmaps.json) que se escribe como mucho cada 30 s.
// ============================================================
const HEAT_FILE = path.join(DATA_DIR, 'heatmaps.json');
const HEAT_CELL = 32;            // 32 unidades del juego por celda (lo que mide un jugador)
const HEAT_MAX_PTS = 64;         // puntos por jugador y tipo en cada lote
const HEAT_MAX_CELLS = 6000;     // celdas por jugador, mapa y tipo
const HEAT_MAX_MAPS = 30;        // mapas guardados por jugador
const MAP_RE = /^[a-z0-9_\-]{2,32}$/;
let heatData = null, heatDirty = false;
const heatStats = { batches: [], msTotal: 0, calls: 0, since: Date.now() };   // para el panel del staff
function heatLoad() {
    if (heatData) return heatData;
    try { heatData = JSON.parse(fs.readFileSync(HEAT_FILE, 'utf8')); } catch (e) { heatData = null; }
    if (!heatData || typeof heatData !== 'object' || typeof heatData.users !== 'object') heatData = { users: {} };
    return heatData;
}
function heatSaveNow() { if (!heatDirty || !heatData) return; heatDirty = false; try { atomicWrite(HEAT_FILE, JSON.stringify(heatData)); } catch (e) { console.error('heatmaps', e.message); } }
setInterval(heatSaveNow, 30000);
// pts = [[x, y], ...] (coordenadas del juego). Devuelve cuantos se guardaron.
function heatAdd(nickLower, map, kind, pts) {
    if (!Array.isArray(pts) || !pts.length) return 0;
    const H = heatLoad();
    const U = H.users[nickLower] || (H.users[nickLower] = {});
    let M = U[map];
    if (!M) {
        const ks = Object.keys(U);
        if (ks.length >= HEAT_MAX_MAPS) delete U[ks.sort((a, b) => (U[a].at || 0) - (U[b].at || 0))[0]];
        M = U[map] = { k: {}, d: {}, nk: 0, nd: 0, at: 0 };
    }
    const T = M[kind]; let n = 0;
    for (const p of pts.slice(0, HEAT_MAX_PTS)) {
        if (!Array.isArray(p) || p.length < 2) continue;
        const x = Number(p[0]), y = Number(p[1]);
        if (!Number.isFinite(x) || !Number.isFinite(y) || Math.abs(x) > 16384 || Math.abs(y) > 16384) continue;
        const key = Math.floor(x / HEAT_CELL) + ',' + Math.floor(y / HEAT_CELL);
        if (T[key] === undefined && Object.keys(T).length >= HEAT_MAX_CELLS) continue;
        T[key] = (T[key] || 0) + 1; n++;
    }
    if (n) { M[kind === 'k' ? 'nk' : 'nd'] += n; M.at = Date.now(); heatDirty = true; }
    return n;
}
function heatStatsView(db) {
    const hourAgo = Date.now() - 3600000;
    heatStats.batches = heatStats.batches.filter(b => b.t > hourAgo);
    const pts = heatStats.batches.reduce((a, b) => a + b.n, 0);
    const H = heatLoad();
    let fileKB = 0; try { fileKB = Math.round(fs.statSync(HEAT_FILE).size / 1024); } catch (e) {}
    let maps = 0; for (const u of Object.values(H.users)) maps += Object.keys(u).length;
    return { enabled: db.config.heatmap === true, pointsLastHour: pts, batchesLastHour: heatStats.batches.length,
        avgMs: heatStats.calls ? Math.round(heatStats.msTotal / heatStats.calls * 100) / 100 : 0,
        fileKB, players: Object.keys(H.users).length, maps, memKB: Math.round(JSON.stringify(H).length / 1024) };
}
// Mapas jugados (para el perfil): el mas jugado primero
function mapsPlayedView(st) {
    return Object.entries((st && st.maps) || {}).map(([map, m]) => ({ map, kills: m.kills || 0, deaths: m.deaths || 0, rounds: m.rounds || 0, at: m.at || 0 }))
        .filter(m => m.kills || m.deaths || m.rounds).sort((a, b) => (b.rounds - a.rounds) || (b.kills - a.kills));
}
app.get('/api/users/:nick/heatmap', (req, res) => {
    const db = peekDB();
    const nl = String(req.params.nick || '').toLowerCase();
    const user = (db.users || []).find(u => u.nickname.toLowerCase() === nl);
    if (!user) return res.json({ success: false, message: "Usuario no encontrado." });
    const maps = mapsPlayedView(user.stats);
    const H = heatLoad(); const U = H.users[nl] || {};
    for (const m of maps) m.heat = !!(U[m.map] && (U[m.map].nk || U[m.map].nd));
    for (const k of Object.keys(U)) if (!maps.find(m => m.map === k)) maps.push({ map: k, kills: 0, deaths: 0, rounds: 0, at: U[k].at || 0, heat: true });
    let map = String(req.query.map || '').toLowerCase();
    if (!U[map]) map = (maps.find(m => m.heat) || {}).map || '';
    const cells = T => Object.entries(T || {}).map(([k, n]) => { const [x, y] = k.split(',').map(Number); return [x, y, n]; });
    const M = map ? U[map] : null;
    res.json({ success: true, enabled: db.config.heatmap === true, cell: HEAT_CELL, maps, map, radar: map ? radarFor(map) : null,
        kills: M ? cells(M.k) : [], deaths: M ? cells(M.d) : [], totals: M ? { kills: M.nk || 0, deaths: M.nd || 0 } : { kills: 0, deaths: 0 } });
});

// Mapa de calor + mapas mas jugados de un EQUIPO: suma de todos sus miembros.
app.get('/api/teams/:id/heatmap', (req, res) => {
    const db = peekDB();
    const team = (readTeams().teams || []).find(t => t.id === req.params.id);
    if (!team) return res.json({ success: false, message: "Equipo no encontrado." });
    const H = heatLoad();
    const nicks = (team.members || []).map(n => String(n).toLowerCase());
    const byMap = {};
    for (const nl of nicks) {
        const u = (db.users || []).find(x => x.nickname.toLowerCase() === nl);
        for (const m of mapsPlayedView(u && u.stats)) {
            const t = byMap[m.map] || (byMap[m.map] = { map: m.map, kills: 0, deaths: 0, rounds: 0, at: 0, heat: false });
            t.kills += m.kills; t.deaths += m.deaths; t.rounds += m.rounds; t.at = Math.max(t.at, m.at);
        }
        for (const [k, M] of Object.entries(H.users[nl] || {})) {
            if (!(M.nk || M.nd)) continue;
            const t = byMap[k] || (byMap[k] = { map: k, kills: 0, deaths: 0, rounds: 0, at: M.at || 0, heat: false });
            t.heat = true;
        }
    }
    const maps = Object.values(byMap).sort((a, b) => (b.rounds - a.rounds) || (b.kills - a.kills));
    let map = String(req.query.map || '').toLowerCase();
    if (!(byMap[map] && byMap[map].heat)) map = (maps.find(m => m.heat) || {}).map || '';
    const sumK = {}, sumD = {}; let nk = 0, nd = 0;
    if (map) for (const nl of nicks) {
        const M = (H.users[nl] || {})[map]; if (!M) continue;
        for (const [c, n] of Object.entries(M.k || {})) sumK[c] = (sumK[c] || 0) + n;
        for (const [c, n] of Object.entries(M.d || {})) sumD[c] = (sumD[c] || 0) + n;
        nk += M.nk || 0; nd += M.nd || 0;
    }
    const cells = T => Object.entries(T).map(([k, n]) => { const [x, y] = k.split(',').map(Number); return [x, y, n]; });
    res.json({ success: true, enabled: db.config.heatmap === true, cell: HEAT_CELL, maps, map, radar: map ? radarFor(map) : null,
        kills: cells(sumK), deaths: cells(sumD), totals: { kills: nk, deaths: nd } });
});

// ============================================================
//  RADARES DE MAPAS (para dibujar el mapa de calor sobre el mapa real)
//  El staff sube, por mapa, la imagen del overview del juego
//  (cstrike/overviews/<mapa>.bmp, convertida a PNG en el navegador) y su
//  calibracion (<mapa>.txt: ZOOM, ORIGIN, ROTATED). La web ubica cada kill
//  en la imagen con la MISMA cuenta que usa el juego para dibujar el overview
//  (HLSDK cl_dll/hud_spectator.cpp, DrawOverviewLayer).
// ============================================================
const RADARS_FILE = path.join(DATA_DIR, 'radars.json');
const RADAR_DIR = path.join(UPLOADS_DIR, 'radars');
try { fs.mkdirSync(RADAR_DIR, { recursive: true }); } catch (e) {}
const RADAR_IMG_MAX = 4 * 1024 * 1024;
const RADAR_URL_RE = /^\/uploads\/radars\/[a-f0-9]{32}\.(png|jpg|webp)$/;
function readRadars() { const d = makeJsonFile(RADARS_FILE, { maps: {} }); if (!d.maps || typeof d.maps !== 'object') d.maps = {}; return d; }
function saveRadarImage(dataUrl) {
    if (!isValidImage(dataUrl)) return null;
    const buf = Buffer.from(dataUrl.slice(dataUrl.indexOf(',') + 1), 'base64');
    if (!buf.length || buf.length > RADAR_IMG_MAX) return null;
    let ext = null;
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) ext = 'png';
    else if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) ext = 'jpg';
    else if (buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') ext = 'webp';
    if (!ext) return null;
    const name = crypto.randomBytes(16).toString('hex') + '.' + ext;
    fs.writeFileSync(path.join(RADAR_DIR, name), buf);
    return '/uploads/radars/' + name;
}
function deleteRadarImage(url) { if (RADAR_URL_RE.test(String(url || ''))) { try { fs.unlinkSync(path.join(RADAR_DIR, path.basename(url))); } catch (e) {} } }
// Lee el .txt del overview igual que el juego: palabras separadas por espacios,
// comentarios con //, bloque global { ZOOM n  ORIGIN x y z  ROTATED 0|1 }
function parseOverviewTxt(txt) {
    const toks = String(txt || '').replace(/\/\/[^\n]*/g, ' ').replace(/[{}]/g, m => ' ' + m + ' ').split(/\s+/).filter(Boolean);
    const out = {};
    for (let i = 0; i < toks.length; i++) {
        const t = toks[i].toLowerCase();
        if (t === 'zoom') out.zoom = parseFloat(toks[i + 1]);
        else if (t === 'origin') { out.ox = parseFloat(toks[i + 1]); out.oy = parseFloat(toks[i + 2]); out.oz = parseFloat(toks[i + 3]); }
        else if (t === 'rotated') out.rotated = parseInt(toks[i + 1], 10) ? 1 : 0;
    }
    return out;
}
function radarView(map, r) {
    if (!r || !RADAR_URL_RE.test(String(r.img || ''))) return null;
    return { map, img: r.img, zoom: r.zoom, ox: r.ox, oy: r.oy, rotated: r.rotated ? 1 : 0, w: r.w || 0, h: r.h || 0, at: r.at || 0, by: r.by || '' };
}
function radarFor(map) { return radarView(map, readRadars().maps[map]); }
app.get('/api/radars', (req, res) => {
    const d = readRadars();
    res.json({ success: true, radars: Object.entries(d.maps).map(([m, r]) => radarView(m, r)).filter(Boolean).sort((a, b) => a.map.localeCompare(b.map)), maps: CS_MAPS });
});
// Subir / cambiar el radar de un mapa. Campos: map, image (dataURL PNG/JPG/WEBP,
// opcional si ya tiene), txt (contenido del .txt, opcional), zoom/ox/oy/rotated (a mano).
app.post('/api/admin/radars', requireAdmin, (req, res) => {
    const map = String(req.body.map || '').toLowerCase().trim();
    if (!MAP_RE.test(map)) return res.json({ success: false, message: "Nombre de mapa inválido (ej: de_dust2)." });
    const d = readRadars();
    const prev = d.maps[map] || {};
    const fromTxt = req.body.txt ? parseOverviewTxt(req.body.txt) : {};
    const num = (v, fb) => { const n = parseFloat(v); return Number.isFinite(n) ? n : fb; };
    const zoom = num(req.body.zoom, num(fromTxt.zoom, prev.zoom));
    const ox = num(req.body.ox, num(fromTxt.ox, prev.ox));
    const oy = num(req.body.oy, num(fromTxt.oy, prev.oy));
    const rotRaw = req.body.rotated !== undefined && req.body.rotated !== '' ? req.body.rotated : (fromTxt.rotated !== undefined ? fromTxt.rotated : prev.rotated);
    const rotated = (rotRaw === true || String(rotRaw) === '1') ? 1 : 0;
    if (!(zoom > 0.05 && zoom < 100)) return res.json({ success: false, message: "Falta el ZOOM (subí el .txt del overview o escribilo a mano)." });
    if (!Number.isFinite(ox) || !Number.isFinite(oy) || Math.abs(ox) > 32768 || Math.abs(oy) > 32768) return res.json({ success: false, message: "Falta el ORIGIN x y (subí el .txt del overview o escribilo a mano)." });
    let img = prev.img || null;
    if (req.body.image) {
        const url = saveRadarImage(req.body.image);
        if (!url) return res.json({ success: false, message: "La imagen tiene que ser PNG, JPG o WEBP de hasta 2 MB (el .bmp se convierte solo al elegirlo)." });
        if (prev.img && prev.img !== url) deleteRadarImage(prev.img);
        img = url;
    }
    if (!img) return res.json({ success: false, message: "Falta la imagen del radar." });
    const w = Math.max(0, Math.min(8192, parseInt(req.body.w, 10) || prev.w || 0)), h = Math.max(0, Math.min(8192, parseInt(req.body.h, 10) || prev.h || 0));
    d.maps[map] = { img, zoom, ox, oy, oz: num(fromTxt.oz, prev.oz || 0), rotated, w, h, at: Date.now(), by: req.session.nickname };
    saveJson(RADARS_FILE, d);
    res.json({ success: true, radar: radarView(map, d.maps[map]) });
});
app.delete('/api/admin/radars/:map', requireAdmin, (req, res) => {
    const map = String(req.params.map || '').toLowerCase();
    const d = readRadars();
    if (!d.maps[map]) return res.json({ success: false, message: "Ese mapa no tiene radar." });
    deleteRadarImage(d.maps[map].img);
    delete d.maps[map];
    saveJson(RADARS_FILE, d);
    res.json({ success: true });
});
// Staff: mapa de calor de TODOS los jugadores en un mapa (para comprobar que
// el radar quedo bien alineado: las kills tienen que caer en los pasillos).
app.get('/api/admin/heatmap/map/:map', requireAdmin, (req, res) => {
    const map = String(req.params.map || '').toLowerCase();
    const H = heatLoad(); const k = {}, dd = {};
    for (const U of Object.values(H.users)) {
        const M = U[map]; if (!M) continue;
        for (const [c, n] of Object.entries(M.k || {})) k[c] = (k[c] || 0) + n;
        for (const [c, n] of Object.entries(M.d || {})) dd[c] = (dd[c] || 0) + n;
    }
    const cells = T => Object.entries(T).map(([c, n]) => { const [x, y] = c.split(',').map(Number); return [x, y, n]; });
    res.json({ success: true, map, cell: HEAT_CELL, kills: cells(k), deaths: cells(dd), radar: radarFor(map) });
});
// Staff: prender / apagar el mapa de calor y ver cuanto consume
app.post('/api/admin/heatmap', requireAdmin, (req, res) => {
    const db = readDB();
    db.config.heatmap = req.body.enabled === true;
    writeDB(db);
    res.json({ success: true, ...heatStatsView(db) });
});
app.get('/api/admin/heatmap/stats', requireAdmin, (req, res) => { res.json({ success: true, ...heatStatsView(readDB()) }); });
app.post('/api/admin/heatmap/clear', requireOwner, (req, res) => {
    heatData = { users: {} }; heatDirty = true; heatSaveNow();
    res.json({ success: true, ...heatStatsView(readDB()) });
});
// STATS DE COMBATE (las manda el modulo del servidor de juego).
// Exige serverKey + ts (igual que verify-session). Cada jugador se identifica
// por su TOKEN de sesion, NO por el nombre: asi nadie infla stats con un nick
// ajeno. Solo se aceptan jugadores verificados (anti-cheat activo).
// Body: { serverKey, ts, players: [ { token, kills, deaths, hs, damage,
//         roundsWon, roundsPlayed, weapons: { ak47: 3, awp: 1, ... } } ] }
app.post('/api/stats/report', (req, res) => {
    if (!checkServerAuth(req)) return res.json({ success: false, message: "auth" });
    const list = Array.isArray(req.body.players) ? req.body.players : [];
    if (!list.length) return res.json({ success: false, message: "sin jugadores" });
    const db = readDB();
    const seasonClosed = maybeCloseSeason(db);
    let applied = 0;
    const skipped = [];
    // De que servidor vienen (modulo v3.9.3+ manda "ip:puerto"; si no, la IP del pedido)
    const srvRaw = cleanText(req.body.server, 64);
    const srvKey = /^[0-9a-z.\-]{3,60}:\d{2,5}$/i.test(srvRaw) ? srvRaw.toLowerCase() : normIP(req.ip);
    // Mapa del lote (modulo v1.1+) y mapa de calor (si el staff lo activo)
    const mapName = MAP_RE.test(String(req.body.map || '').toLowerCase()) ? String(req.body.map).toLowerCase() : '';
    const heatOn = db.config.heatmap === true && !!mapName;
    const heatT0 = heatOn ? process.hrtime.bigint() : 0n; let heatPts = 0;
    for (const p of list) {
        const token = String(p && p.token || '');
        if (!token) { skipped.push('sin_token'); continue; }
        // Vale el token de la proteccion activa (ya verificado) o uno que estuvo
        // verificado hace poco (launcher recien cerrado / token renovado).
        let nickLower = null;
        const cur = tokenIndex.get(token);
        const prot = cur ? activeProtections.get(cur) : null;
        if (prot && prot.token === token && prot.verified === true) nickLower = cur;
        else {
            const rt = recentTokens.get(token);
            if (rt && rt.until > Date.now()) nickLower = rt.nick;
        }
        if (!nickLower) { skipped.push(token.slice(-4) + ':no_verificado'); continue; }
        const user = db.users.find(u => u.nickname.toLowerCase() === nickLower);
        if (!user) { skipped.push(token.slice(-4) + ':sin_cuenta'); continue; }
        if (user.status === 'banned') { skipped.push(token.slice(-4) + ':baneado'); continue; }
        const st = ensureStats(user);
        const lvlBefore = levelInfo(user).n, killsBefore = st.kills || 0;
        applyPelo(db, user, intClamp(p.kills), intClamp(p.deaths), Math.min(intClamp(p.hs), intClamp(p.kills)));
        st.kills += intClamp(p.kills);
        st.deaths += intClamp(p.deaths);
        st.hs += Math.min(intClamp(p.hs), st.kills);           // HS no puede superar kills
        st.damage += intClamp(p.damage);
        st.roundsWon += intClamp(p.roundsWon);
        st.roundsPlayed += intClamp(p.roundsPlayed);
        if (p.weapons && typeof p.weapons === 'object') {
            for (const [w, n] of Object.entries(p.weapons)) {
                if (!CS_WEAPONS.includes(w)) continue;
                const kn = intClamp(n);
                if (kn) st.weapons[w] = (st.weapons[w] || 0) + kn;
            }
        }
        st.updatedAt = Date.now();
        // acumular tambien en la temporada actual
        const se = ensureSeason(st);
        se.kills += intClamp(p.kills);
        se.deaths += intClamp(p.deaths);
        se.hs += Math.min(intClamp(p.hs), se.kills);
        se.roundsWon += intClamp(p.roundsWon);
        se.roundsPlayed += intClamp(p.roundsPlayed);
        // stats por SERVIDOR (ranking "mejor del server"); se guardan hasta 20 servidores por jugador
        if (!st.byServer || typeof st.byServer !== 'object') st.byServer = {};
        const bs = st.byServer[srvKey] || (st.byServer[srvKey] = { kills: 0, deaths: 0, hs: 0, roundsWon: 0 });
        bs.kills += intClamp(p.kills); bs.deaths += intClamp(p.deaths); bs.hs += Math.min(intClamp(p.hs), bs.kills); bs.roundsWon += intClamp(p.roundsWon);
        bs.at = Date.now();
        const keys = Object.keys(st.byServer);
        if (keys.length > 20) delete st.byServer[keys.sort((a, b) => (st.byServer[a].at || 0) - (st.byServer[b].at || 0))[0]];
        // mapas jugados (siempre) y mapa de calor (si esta activado)
        if (mapName) {
            if (!st.maps || typeof st.maps !== 'object') st.maps = {};
            const mp = st.maps[mapName] || (st.maps[mapName] = { kills: 0, deaths: 0, rounds: 0 });
            mp.kills += intClamp(p.kills); mp.deaths += intClamp(p.deaths); mp.rounds += intClamp(p.roundsPlayed); mp.at = Date.now();
            const mk = Object.keys(st.maps);
            if (mk.length > HEAT_MAX_MAPS) delete st.maps[mk.sort((a, b) => (st.maps[a].at || 0) - (st.maps[b].at || 0))[0]];
            if (heatOn) heatPts += heatAdd(nickLower, mapName, 'k', p.kp) + heatAdd(nickLower, mapName, 'd', p.dp);
        }
        // misiones por jugar
        bumpQuest(user, 'kill', intClamp(p.kills));
        bumpQuest(user, 'hs', intClamp(p.hs));
        bumpQuest(user, 'roundwin', intClamp(p.roundsWon));
        if (p.weapons && typeof p.weapons === 'object')
            for (const [w, n] of Object.entries(p.weapons)) if (CS_WEAPONS.includes(w)) bumpQuest(user, 'wk_' + w, intClamp(n));
        // racha: jugo hoy
        if (intClamp(p.kills) || intClamp(p.deaths) || intClamp(p.roundsPlayed)) markPlayedDay(db, user);
        // logros automaticos (incluye los de combate)
        checkAchievements(db, user, true);
        // hitos para la franja "en vivo" y avisos de nivel
        const km = KILL_MILESTONES.filter(m => killsBefore < m && st.kills >= m).pop();
        if (km) pushActivity(db, 'kills', `💀 ${user.nickname} llegó a ${km.toLocaleString('es-AR')} kills`, user.nickname);
        const lv = levelInfo(user);
        if (lv.n > lvlBefore) {
            createNotification(db, user.nickname, `⬆️ ¡Nivel ${lv.n}!`, `Subiste a nivel ${lv.n} (${lv.tier}). Seguí jugando para el próximo.`, 'success');
            if (lv.n % 5 === 0 || LEVEL_TIERS.some(t => t.from === lv.n)) pushActivity(db, 'nivel', `⬆️ ${user.nickname} subió a nivel ${lv.n} · ${lv.tier}`, user.nickname);
        }
        applied++;
    }
    if (applied || seasonClosed) { writeDB(db); rankCache.at = 0; }
    if (heatOn) {
        heatStats.calls++; heatStats.msTotal += Number(process.hrtime.bigint() - heatT0) / 1e6;
        if (heatPts) heatStats.batches.push({ t: Date.now(), n: heatPts });
        if (heatStats.batches.length > 5000) heatStats.batches.splice(0, 1000);
    }
    if (skipped.length) console.log(`[stats] aplicados ${applied}, descartados: ${skipped.join(', ')}`);
    res.json({ success: true, applied, skipped });
});
// ============================================================
//  SPONSORS (cartelera de patrocinadores, maximo 8, la carga el owner)
// ============================================================
// Cada sponsor: nombre, link y logo. El link pasa por /s/<id> (cuenta clics
// y solo redirige a http/https). Los logos se guardan como archivo, verificando
// que de verdad sean imagenes (igual que las fotos del muro).
const SPONSOR_MAX = 8;
const SPONSOR_DIR = path.join(__dirname, 'uploads', 'sponsors');
try { fs.mkdirSync(SPONSOR_DIR, { recursive: true }); } catch (e) {}
const SPONSOR_IMG_MAX = 1024 * 1024;
const SPONSOR_URL_RE = /^\/uploads\/sponsors\/[a-f0-9]{32}\.(png|jpg|gif|webp)$/;
function saveSponsorImage(dataUrl) {
    if (!isValidImage(dataUrl)) return null;
    const buf = Buffer.from(dataUrl.slice(dataUrl.indexOf(',') + 1), 'base64');
    if (!buf.length || buf.length > SPONSOR_IMG_MAX) return null;
    let ext = null;
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) ext = 'png';
    else if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) ext = 'jpg';
    else if (buf.slice(0, 4).toString('ascii') === 'GIF8') ext = 'gif';
    else if (buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') ext = 'webp';
    if (!ext) return null;
    const name = crypto.randomBytes(16).toString('hex') + '.' + ext;
    fs.writeFileSync(path.join(SPONSOR_DIR, name), buf);
    return '/uploads/sponsors/' + name;
}
function deleteSponsorImage(url) {
    if (!url || !SPONSOR_URL_RE.test(url)) return;
    try { fs.unlinkSync(path.join(SPONSOR_DIR, path.basename(url))); } catch (e) {}
}
function sponsorsDe(db) { if (!Array.isArray(db.sponsors)) db.sponsors = []; return db.sponsors; }
function urlSponsor(u) {
    try { const x = new URL(String(u || '').trim()); return (x.protocol === 'https:' || x.protocol === 'http:') ? x.toString() : null; }
    catch (e) { return null; }
}
// Publico: sin el link real (se entra por /s/<id>)
app.get('/api/sponsors', (req, res) => {
    const db = peekDB();
    res.json({ success: true, max: SPONSOR_MAX, sponsors: (db.sponsors || []).map(x => ({ id: x.id, nombre: x.nombre, imagen: x.imagen })) });
});
app.get('/s/:id', (req, res) => {
    const db = readDB();
    const sp = sponsorsDe(db).find(x => x.id === String(req.params.id));
    if (!sp || !urlSponsor(sp.url)) return res.redirect(302, '/');
    sp.clics = (sp.clics || 0) + 1;
    writeDB(db);
    res.set('Referrer-Policy', 'no-referrer');
    res.redirect(302, sp.url);
});
app.get('/api/admin/sponsors', requireOwner, (req, res) => {
    res.json({ success: true, max: SPONSOR_MAX, sponsors: sponsorsDe(readDB()) });
});
app.post('/api/admin/sponsors', requireOwner, (req, res) => {
    const accion = String(req.body.accion || '');
    const db = readDB();
    const lista = sponsorsDe(db);
    const id = String(req.body.id || '');
    if (accion === 'agregar' || accion === 'editar') {
        const nombre = cleanText(req.body.nombre, 40);
        const url = urlSponsor(req.body.url);
        if (!nombre) return res.json({ success: false, message: "Poné el nombre del sponsor." });
        if (!url) return res.json({ success: false, message: "Link inválido: tiene que empezar con https:// (o http://)." });
        let imagen = null;
        if (req.body.imagen) {
            imagen = saveSponsorImage(String(req.body.imagen));
            if (!imagen) return res.json({ success: false, message: "Imagen inválida: PNG, JPG, GIF o WEBP de hasta 1 MB." });
        }
        if (accion === 'agregar') {
            if (lista.length >= SPONSOR_MAX) { if (imagen) deleteSponsorImage(imagen); return res.json({ success: false, message: `Máximo ${SPONSOR_MAX} sponsors.` }); }
            if (!imagen) return res.json({ success: false, message: "Subí el logo del sponsor." });
            lista.push({ id: crypto.randomBytes(6).toString('hex'), nombre, url, imagen, clics: 0, at: Date.now() });
        } else {
            const sp = lista.find(x => x.id === id);
            if (!sp) { if (imagen) deleteSponsorImage(imagen); return res.json({ success: false, message: "No existe." }); }
            sp.nombre = nombre; sp.url = url;
            if (imagen) { deleteSponsorImage(sp.imagen); sp.imagen = imagen; }
        }
    } else if (accion === 'quitar') {
        const i = lista.findIndex(x => x.id === id);
        if (i < 0) return res.json({ success: false, message: "No existe." });
        deleteSponsorImage(lista[i].imagen);
        lista.splice(i, 1);
    } else if (accion === 'subir' || accion === 'bajar') {
        const i = lista.findIndex(x => x.id === id);
        const j = accion === 'subir' ? i - 1 : i + 1;
        if (i < 0 || j < 0 || j >= lista.length) return res.json({ success: false, message: "No se puede mover." });
        [lista[i], lista[j]] = [lista[j], lista[i]];
    } else return res.json({ success: false, message: "Acción inválida." });
    writeDB(db);
    res.json({ success: true, max: SPONSOR_MAX, sponsors: lista });
});

// ============================================================
//  DONACIONES (Mercado Pago, version simple: links de pago + alias)
// ============================================================
// Sin API de Mercado Pago: el owner carga desde el panel los links de pago,
// el alias, el objetivo del mes y lo recaudado (a mano). Al cambiar el mes,
// lo recaudado vuelve a 0 y el mes anterior queda en el historial.
// La insignia "Donador" se asigna a mano desde Gestion de insignias.
const MP_HOSTS = ['mercadopago.com.ar', 'mpago.la', 'mpago.li'];
function mesAR() {   // mes actual en hora de Argentina (UTC-3)
    const d = new Date(Date.now() - 3 * 3600 * 1000);
    return d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0');
}
function donacionesCfg(db) {
    if (!db.config.donaciones || typeof db.config.donaciones !== 'object')
        db.config.donaciones = { activo: false, objetivo: 0, recaudado: 0, mes: mesAR(), alias: '', titular: '', mensaje: '', links: [], historial: [] };
    const d = db.config.donaciones;
    if (!Array.isArray(d.links)) d.links = [];
    if (!Array.isArray(d.historial)) d.historial = [];
    let cambio = false;
    if (d.mes !== mesAR()) {   // mes nuevo: se archiva el anterior y se empieza de 0
        d.historial.push({ mes: d.mes, objetivo: d.objetivo || 0, recaudado: d.recaudado || 0 });
        if (d.historial.length > 24) d.historial = d.historial.slice(-24);
        d.recaudado = 0; d.mes = mesAR(); cambio = true;
    }
    return { d, cambio };
}
function asegurarInsigniaDonador() {
    try {
        const b = readBadges();
        if (!b.badges.some(x => x.id === 'donador')) {
            b.badges.push({ id: 'donador', name: 'Donador', icon: '💖', color: '#ff5fa2', desc: 'Apoyó a FORJAREX con una donación', scope: 'user' });
            writeBadges(b);
        }
    } catch (e) { }
}
function donacionesPublico(db, d) {
    const colaboradores = db.users.filter(u => Array.isArray(u.badges) && u.badges.includes('donador') && u.status !== 'banned').map(u => u.nickname).slice(0, 200);
    return {
        success: true, activo: !!d.activo, objetivo: d.objetivo || 0, recaudado: d.recaudado || 0, mes: d.mes,
        ...(() => { const p = pagosInfo(db); return { alias: p.alias, cvu: p.cvu, titular: p.titular, banco: p.banco }; })(),
        mensaje: d.mensaje || '', links: d.links, colaboradores
    };
}
app.get('/api/donaciones', (req, res) => {
    asegurarInsigniaDonador();
    const db = readDB();
    const { d, cambio } = donacionesCfg(db);
    if (cambio) writeDB(db);
    res.json(donacionesPublico(db, d));
});
app.post('/api/admin/donaciones', requireOwner, (req, res) => {
    asegurarInsigniaDonador();
    const db = readDB();
    const { d } = donacionesCfg(db);
    const entero = (v, max) => { const n = parseInt(v, 10); return Number.isFinite(n) && n >= 0 ? Math.min(n, max) : 0; };
    if (req.body.accion === 'sumar') {
        // Llego una donacion: se suma a lo recaudado del mes
        const m = entero(req.body.monto, 100000000);
        if (!m) return res.json({ success: false, message: "Monto inválido." });
        d.recaudado = Math.min((d.recaudado || 0) + m, 1000000000);
    } else {
        // El CVU, el alias y el titular se editan en "Datos de pago" (los comparte con Descargas y Desban).
        const links = [];
        for (const l of (Array.isArray(req.body.links) ? req.body.links : []).slice(0, 6)) {
            const url = String(l && l.url || '').trim();
            if (!url) continue;
            let u; try { u = new URL(url); } catch (e) { return res.json({ success: false, message: "Link inválido: " + url }); }
            const host = u.hostname.toLowerCase();
            if (u.protocol !== 'https:' || !MP_HOSTS.some(h => host === h || host.endsWith('.' + h)))
                return res.json({ success: false, message: "Solo se aceptan links de pago de Mercado Pago (https://mpago.la/... o https://link.mercadopago.com.ar/...)." });
            links.push({ label: cleanText(l.label, 40) || 'Donar', monto: entero(l.monto, 100000000), url: u.toString() });
        }
        d.activo = !!req.body.activo;
        d.objetivo = entero(req.body.objetivo, 1000000000);
        d.recaudado = entero(req.body.recaudado, 1000000000);
        d.mensaje = cleanText(req.body.mensaje, 400);
        d.links = links;
    }
    writeDB(db);
    res.json({ ...donacionesPublico(db, d), historial: d.historial.slice(-12).reverse() });
});
app.get('/api/admin/donaciones', requireOwner, (req, res) => {
    asegurarInsigniaDonador();
    const db = readDB();
    const { d, cambio } = donacionesCfg(db);
    if (cambio) writeDB(db);
    res.json({ ...donacionesPublico(db, d), historial: d.historial.slice(-12).reverse() });
});

// ============================================================
//  LISTAS EXTRA DEL ANTICHEAT (las carga el owner desde el panel)
// ============================================================
// Se SUMAN a las listas que trae el launcher compilado (que no se tocan):
//  - permitidos: hashes de archivos aprobados (ademas de ListaHashes)
//  - prohibidos: hashes de cheats conocidos -> ban CHEAT_HASH al instante
//  - palabras:   palabras prohibidas extra (ademas de las del launcher)
// Desde aca solo se AGREGA o se quita lo agregado aca: las listas del
// launcher nunca se pueden aflojar desde la web.
// El launcher las descarga al iniciar sesion y al activar (pocos KB): no
// cambia en nada el rendimiento del juego.
const ACL_MAX_HASHES = 3000, ACL_MAX_PALABRAS = 300;
const ACL_PALABRA_RE = /^[a-z0-9_.\-]{6,40}$/;   // minimo 6 letras: una palabra comun banearia a todos
function acListas(db) {
    if (!db.acListas || typeof db.acListas !== 'object') db.acListas = {};
    const L = db.acListas;
    for (const k of ['permitidos', 'prohibidos', 'palabras', 'log']) if (!Array.isArray(L[k])) L[k] = [];
    return L;
}
// Para el launcher: solo con sesion iniciada (la lista de palabras no se le
// da a cualquiera, asi los cheaters no la pueden leer facil).
// ---- FIRMA DE LAS LISTAS (ECDSA P-256 + SHA-256) ----
// El servidor firma lo que le manda al launcher con una clave privada que SOLO
// esta en este servidor (archivo ac_firma_listas.key, nunca se sirve por web).
// El launcher trae compilada la clave publica: si alguien cambia un solo hash
// en el camino (proxy, certificado falso), la firma no coincide y el launcher
// descarta la respuesta. El "nonce" lo inventa el launcher en cada pedido, asi
// no se puede reusar una respuesta vieja.
const AC_FIRMA_FILE = path.join(SECRETS_DIR, 'ac_firma_listas.key');
let acFirmaKey = null;
try {
    if (fs.existsSync(AC_FIRMA_FILE)) acFirmaKey = crypto.createPrivateKey(fs.readFileSync(AC_FIRMA_FILE));
    else {
        const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        fs.writeFileSync(AC_FIRMA_FILE, kp.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
        acFirmaKey = kp.privateKey;
        console.log('⚠️  Se creó una clave NUEVA de firma de listas. Hay que poner su clave pública en LauncherAC.cpp (AC_FIRMA_PUB) y recompilar.');
    }
    const jwk = crypto.createPublicKey(acFirmaKey).export({ format: 'jwk' });
    console.log('🔏 Firma de listas activa. Clave pública: ' + Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]).toString('hex'));
} catch (e) { console.error('No se pudo cargar la clave de firma de listas:', e.message); }
function acFirmar(texto) {
    if (!acFirmaKey) return '';
    return crypto.sign('sha256', Buffer.from(texto, 'utf8'), { key: acFirmaKey, dsaEncoding: 'ieee-p1363' }).toString('hex');
}
const AC_NONCE_RE = /^[a-f0-9]{32}$/;
function launcherAuth(req) {
    const { nickname, hwid, sessionToken } = req.body || {};
    if (!nickname || !hwid || !sessionToken) return null;
    const db = peekDB ? peekDB() : readDB();
    const user = db.users.find(u => u.nickname.toLowerCase() === String(nickname).toLowerCase() && u.hwid === hwid);
    if (!user || !user.sessionToken || user.sessionToken !== String(sessionToken)) return null;
    return { db, user };
}
// Para el launcher: solo con sesion iniciada (la lista de palabras no se le
// da a cualquiera, asi los cheaters no la pueden leer facil).
app.post('/api/launcher/listas', (req, res) => {
    const a = launcherAuth(req); if (!a) return res.json({ success: false });
    const L = a.db.acListas || {};
    const permitidos = (L.permitidos || []).map(x => x.v).filter(v => /^[a-f0-9]{64}$/.test(v));
    const prohibidos = (L.prohibidos || []).map(x => x.v).filter(v => /^[a-f0-9]{64}$/.test(v));
    const palabras = (L.palabras || []).map(x => x.v).filter(v => ACL_PALABRA_RE.test(v));
    const out = { success: true, permitidos, prohibidos, palabras };
    const nonce = String(req.body.nonce || '').toLowerCase();
    if (AC_NONCE_RE.test(nonce)) {
        out.nonce = nonce;
        out.firma = acFirmar(['FORJAREX-LISTAS-V1', nonce, permitidos.join(','), prohibidos.join(','), palabras.join(',')].join('\n'));
    }
    res.json(out);
});
// ---- VERIFICACION EN EL SERVIDOR ----
// En cada escaneo de carpeta el launcher manda los archivos que aprobo SOLO por
// la lista de la web. El que decide es el servidor, con la lista ACTUAL:
//  - si alguien inyecto un hash en la memoria del launcher, aca no esta -> rechazado
//  - si sacaste un hash del panel, el proximo rescan (en plena partida) lo rechaza
// La respuesta tambien va firmada.
const acAlertasRecientes = new Map();
app.post('/api/launcher/verificar-archivos', (req, res) => {
    const a = launcherAuth(req); if (!a) return res.json({ success: false });
    const nonce = String(req.body.nonce || '').toLowerCase();
    if (!AC_NONCE_RE.test(nonce)) return res.json({ success: false });
    const lista = Array.isArray(req.body.archivos) ? req.body.archivos.slice(0, 200) : [];
    const L = a.db.acListas || {};
    const perm = new Set((L.permitidos || []).map(x => x.v)), proh = new Set((L.prohibidos || []).map(x => x.v));
    const rechazados = [], prohibidos = [];
    for (const f of lista) {
        const h = String((f && f.h) || '').toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(h)) continue;
        if (proh.has(h)) { if (!prohibidos.includes(h)) prohibidos.push(h); }
        else if (!perm.has(h) && !rechazados.includes(h)) rechazados.push(h);
    }
    if (rechazados.length || prohibidos.length) {
        // Aviso al owner: o el hash se quito del panel, o alguien manipulo el launcher.
        const k = a.user.nickname + '|' + rechazados.concat(prohibidos).join(',');
        if (Date.now() - (acAlertasRecientes.get(k) || 0) > 3600e3) {
            acAlertasRecientes.set(k, Date.now());
            if (acAlertasRecientes.size > 2000) acAlertasRecientes.clear();
            const db = readDB(); const Lw = acListas(db);
            if (!Array.isArray(Lw.alertas)) Lw.alertas = [];
            const nombres = lista.filter(f => f && [...rechazados, ...prohibidos].includes(String(f.h).toLowerCase())).map(f => cleanText(f.n, 80)).slice(0, 10);
            Lw.alertas.push({ at: Date.now(), nick: a.user.nickname, rechazados, prohibidos, nombres });
            if (Lw.alertas.length > 300) Lw.alertas = Lw.alertas.slice(-300);
            for (const o of db.users.filter(u => u.role === 'owner')) createNotification(db, o.nickname, "🔏 Archivo rechazado por el servidor", `${a.user.nickname} tenía ${nombres.join(', ') || 'archivos'} aprobados en su launcher pero no están en tu lista actual de permitidos${prohibidos.length ? ' (¡y alguno está en PROHIBIDOS!)' : ''}. Se le cerró el juego. Si no sacaste esos hashes del panel, es posible manipulación del launcher.`, 'warning');
            writeDB(db);
        }
    }
    res.json({ success: true, nonce, rechazados, prohibidos, firma: acFirmar(['FORJAREX-VERIF-V1', nonce, rechazados.join(','), prohibidos.join(',')].join('\n')) });
});
app.get('/api/admin/ac-listas', requireOwner, (req, res) => {
    const L = acListas(readDB());
    res.json({ success: true, permitidos: L.permitidos, prohibidos: L.prohibidos, palabras: L.palabras, log: L.log.slice(-60).reverse(), alertas: (L.alertas || []).slice(-40).reverse(), firmaActiva: !!acFirmaKey });
});
app.post('/api/admin/ac-listas', requireOwner, (req, res) => {
    const accion = String(req.body.accion || ''), tipo = String(req.body.tipo || '');
    const lista = { permitido: 'permitidos', prohibido: 'prohibidos', palabra: 'palabras' }[tipo];
    if (!lista || !['agregar', 'quitar'].includes(accion)) return res.json({ success: false, message: "Datos inválidos." });
    let v = String(req.body.valor || '').trim().toLowerCase();
    if (tipo === 'palabra') {
        if (!ACL_PALABRA_RE.test(v)) return res.json({ success: false, message: "Palabra inválida: de 6 a 40 caracteres, solo letras, números, _ . -" });
    } else if (!/^[a-f0-9]{64}$/.test(v)) return res.json({ success: false, message: "Hash inválido: tienen que ser 64 caracteres hexadecimales (SHA-256)." });
    const db = readDB();
    const L = acListas(db);
    const nombre = cleanText(req.body.nombre, 80);
    if (accion === 'agregar') {
        if (L[lista].some(x => x.v === v)) return res.json({ success: false, message: "Ya está en la lista." });
        if (tipo === 'permitido' && L.prohibidos.some(x => x.v === v)) return res.json({ success: false, message: "Ese hash está en PROHIBIDOS. Sacalo de ahí primero." });
        if (tipo === 'prohibido' && L.permitidos.some(x => x.v === v)) return res.json({ success: false, message: "Ese hash está en PERMITIDOS. Sacalo de ahí primero." });
        if (L[lista].length >= (tipo === 'palabra' ? ACL_MAX_PALABRAS : ACL_MAX_HASHES)) return res.json({ success: false, message: "La lista está llena." });
        L[lista].push({ v, nombre, by: req.session.nickname, at: Date.now() });
    } else {
        const antes = L[lista].length;
        L[lista] = L[lista].filter(x => x.v !== v);
        if (L[lista].length === antes) return res.json({ success: false, message: "No estaba en la lista." });
    }
    // Registro de quien cambio que (las listas pueden banear)
    L.log.push({ at: Date.now(), by: req.session.nickname, accion, tipo, v, nombre });
    if (L.log.length > 500) L.log = L.log.slice(-500);
    writeDB(db);
    res.json({ success: true, permitidos: L.permitidos, prohibidos: L.prohibidos, palabras: L.palabras, log: L.log.slice(-60).reverse() });
});

// ============================================================
//  MENSAJES AL CHAT DE LOS SERVIDORES (a traves del modulo)
//  - Broadcast manual: le llega UNA vez a cada servidor conectado (antes el
//    primer servidor que preguntaba se lo "comia" y los demas no lo veian).
//  - Mensajes automaticos: se mandan cada X minutos a cada servidor. Pueden
//    llevar variables ({top_kills}, {top_kd}, ...) y colores ({verde}...).
//  El modulo pregunta cada 10 s a /api/admin/broadcast/pending.
// ============================================================
const AUTOMSG_FILE = path.join(DATA_DIR, 'automsgs.json');
const AUTOMSG_MAX = 30;
const AUTOMSG_MAX_LEN = 170;
function readAutoMsgs() { const d = makeJsonFile(AUTOMSG_FILE, { messages: [] }); if (!Array.isArray(d.messages)) d.messages = []; return d; }
function writeAutoMsgs(d) { saveJson(AUTOMSG_FILE, d); }
const AUTOMSG_VARS = [
    { key: 'top_kills', label: 'Top 1 en kills (nombre)' }, { key: 'top_kills_n', label: 'Top 1 en kills (cantidad)' },
    { key: 'top_kd', label: 'Top 1 en K/D (nombre)' }, { key: 'top_kd_n', label: 'Top 1 en K/D (valor)' },
    { key: 'top_hs', label: 'Top 1 en % de HS (nombre)' }, { key: 'top_hs_n', label: 'Top 1 en % de HS (valor)' },
    { key: 'top_temporada', label: 'Top 1 de la temporada (nombre)' }, { key: 'top_temporada_n', label: 'Top 1 de la temporada (puntos)' },
    { key: 'top_horas', label: 'Top 1 en horas jugadas (nombre)' }, { key: 'top_horas_n', label: 'Top 1 en horas jugadas (horas)' },
    { key: 'top_coins', label: 'Top 1 en ForjCoins (nombre)' }, { key: 'top_coins_n', label: 'Top 1 en ForjCoins (cantidad)' },
    { key: 'top_logros', label: 'Top 1 en logros (nombre)' }, { key: 'top_logros_n', label: 'Top 1 en logros (cantidad)' },
    { key: 'top_elo', label: 'Top 1 en ELO (nombre)' }, { key: 'top_elo_n', label: 'Top 1 en ELO (valor)' }, { key: 'top_elo_rango', label: 'Top 1 en ELO (rango: Oro, Diamante…)' },
    { key: 'top_nivel', label: 'Top 1 en nivel (nombre)' }, { key: 'top_nivel_n', label: 'Top 1 en nivel (nivel)' },
    { key: 'top_racha', label: 'Top 1 en racha (nombre)' }, { key: 'top_racha_n', label: 'Top 1 en racha (días seguidos)' },
    { key: 'top_equipo', label: 'Equipo con más kills (nombre)' }, { key: 'top_equipo_n', label: 'Equipo con más kills (kills)' }, { key: 'top_equipo_tag', label: 'Equipo con más kills (tag)' },
    { key: 'top_scrims', label: 'Equipo #1 en ELO de scrims (nombre)' }, { key: 'top_scrims_n', label: 'Equipo #1 en ELO de scrims (ELO)' },
    { key: 'top_server', label: 'Mejor jugador de ESTE servidor (nombre)' }, { key: 'top_server_n', label: 'Mejor jugador de ESTE servidor (kills ahí)' },
    { key: 'protegidos', label: 'Jugadores con el launcher ahora' },
    { key: 'servidores', label: 'Servidores FORJAREX online' },
    { key: 'web', label: 'Dirección de la web' },
    { key: 'verde', label: 'Color: verde' }, { key: 'blanco', label: 'Color: normal' }, { key: 'equipo', label: 'Color: del equipo (rojo/azul)' }
];
const COLOR_CODES = { verde: '\x04', blanco: '\x01', equipo: '\x03' };
let autoVarsCache = { at: 0, vars: null };
function autoMsgVars() {
    if (autoVarsCache.vars && Date.now() - autoVarsCache.at < 30000) return autoVarsCache.vars;
    const db = peekJsonFile(DB_FILE, getDefaultDB());
    const users = (db.users || []).filter(u => u.status !== 'banned');
    const v = {};
    const top = (arr, val) => { let best = null, bv = -Infinity; for (const u of arr) { const x = val(u); if (x > bv) { bv = x; best = u; } } return best && bv > 0 ? { u: best, v: bv } : null; };
    const put = (k, r, fmt) => { v[k] = r ? r.u.nickname : ''; v[k + '_n'] = r ? fmt(r.v) : ''; };
    put('top_kills', top(users, u => (u.stats && u.stats.kills) || 0), x => String(x));
    const elig = users.filter(u => u.stats && (u.stats.kills || 0) >= STATS_MIN_KILLS);
    put('top_kd', top(elig, u => u.stats.kills / Math.max(u.stats.deaths || 0, 1)), x => x.toFixed(2));
    put('top_hs', top(elig, u => ((u.stats.hs || 0) / Math.max(u.stats.kills, 1)) * 100), x => x.toFixed(1));
    const sid = seasonId();
    put('top_temporada', top(users, u => (u.stats && u.stats.season && u.stats.season.id === sid) ? seasonPoints(u.stats.season) : 0), x => String(x));
    put('top_horas', top(users, u => u.totalPlaytime || 0), x => Math.floor(x / 3600) + ' h');
    put('top_coins', top(users, u => u.coins || 0), x => String(x));
    put('top_logros', top(users, u => (u.achievements || []).length), x => String(x));
    // ELO (sin tocar la base: se calcula sobre una copia)
    const eloOf = u => Number.isFinite(u.elo) ? u.elo : ensurePelo({ stats: u.stats });
    const eTop = top(users.filter(u => u.stats && (u.stats.kills || 0) >= 20), eloOf);
    put('top_elo', eTop, x => String(x)); v.top_elo_rango = eTop ? peloTier(eTop.v).name : '';
    const nTop = top(users, u => xpOf(u));
    v.top_nivel = nTop ? nTop.u.nickname : ''; v.top_nivel_n = nTop ? String(levelInfo(nTop.u).n) : '';
    put('top_racha', top(users, u => streakView(u).count), x => String(x));
    // equipos: el de mas kills (suma de miembros) y el #1 en ELO de scrims
    const teamsAll = peekJsonFile(TEAMS_FILE, { teams: [] }).teams || [];
    let tBest = null, tK = 0;
    for (const t of teamsAll) { const k = (t.members || []).reduce((a, n) => { const u = users.find(x => x.nickname === n); return a + ((u && u.stats && u.stats.kills) || 0); }, 0); if (k > tK) { tK = k; tBest = t; } }
    v.top_equipo = tBest ? tBest.name : ''; v.top_equipo_n = tBest ? String(tK) : ''; v.top_equipo_tag = tBest ? tBest.tag : '';
    v.top_scrims = ''; v.top_scrims_n = '';
    try {
        const lad = computeLadder(readScrims().scrims);
        let best = null;
        for (const [id, x] of lad.teams) if (x.played >= ELO_PROVISIONAL && (!best || x.elo > best.elo)) best = { id, elo: x.elo };
        const bt = best ? teamsAll.find(t => t.id === best.id) : null;
        if (bt) { v.top_scrims = bt.name; v.top_scrims_n = String(best.elo); }
    } catch (e) {}
    let prot = 0; for (const d of activeProtections.values()) if (Date.now() - (d.lastSeen || 0) <= 25000) prot++;
    v.protegidos = String(prot);
    v.servidores = String([...activeServers.values()].filter(x => Date.now() - x.last_update < 120000).length);
    v.web = 'www.forjarex.com';
    autoVarsCache = { at: Date.now(), vars: v };
    return v;
}
// Mejor jugador de UN servidor (por kills hechas ahi). srvKey = "ip:puerto" del que pregunta.
const srvVarsCache = new Map();
function serverVars(srvKey) {
    const hit = srvVarsCache.get(srvKey);
    if (hit && Date.now() - hit.at < 30000) return hit.v;
    const [ip, port] = String(srvKey).split(':');
    const match = k => k === srvKey || k === ip || (!!port && k.endsWith(':' + port) && k.split(':')[0] === ip);
    let best = null, bk = 0;
    for (const u of peekJsonFile(DB_FILE, getDefaultDB()).users || []) {
        if (u.status === 'banned' || !u.stats || !u.stats.byServer) continue;
        let k = 0; for (const [key, x] of Object.entries(u.stats.byServer)) if (match(key)) k += (x && x.kills) || 0;
        if (k > bk) { bk = k; best = u; }
    }
    const v = { top_server: best ? best.nickname : '', top_server_n: best ? String(bk) : '' };
    srvVarsCache.set(srvKey, { at: Date.now(), v });
    if (srvVarsCache.size > 200) srvVarsCache.delete(srvVarsCache.keys().next().value);
    return v;
}
// Reemplaza variables y colores. ok=false si alguna variable no tiene datos
// (ej. todavia nadie tiene kills): ese mensaje no se manda en esta vuelta.
// srvKey: servidor que lo va a mostrar (para {top_server}). Sin srvKey (vista
// previa del panel) esas variables se muestran como ejemplo.
function renderAutoMsg(text, srvKey) {
    const vars = Object.assign({}, autoMsgVars(), srvKey ? serverVars(srvKey) : { top_server: '[mejor del server]', top_server_n: '[kills]' });
    const missing = [], unknown = [];
    let out = String(text || '').replace(/\{([a-z_]+)\}/g, (all, k) => {
        if (COLOR_CODES[k]) return COLOR_CODES[k];
        if (!(k in vars)) { unknown.push(k); return all; }
        if (!vars[k]) { missing.push(k); return '—'; }
        return vars[k];
    });
    out = out.replace(/%/g, ' por ciento').replace(/[\x00\x02\x05-\x1f]/g, ' ').slice(0, 190);
    return { ok: !missing.length, text: out, missing, unknown };
}
function cleanMsgText(t) { return String(t || '').replace(/[\r\n\t]+/g, ' ').replace(/[\x00-\x1f]/g, '').trim().slice(0, AUTOMSG_MAX_LEN); }
// Clave de cada servidor que pregunta: IP publica + puerto (el modulo v3.9 manda el puerto)
function serverKeyOf(req) {
    const port = parseInt(req.headers['x-forj-port'] || (req.query && req.query.port) || '0', 10) || 0;
    return `${normIP(req.ip)}:${port || ''}`;
}
function serverMatches(key, target) {
    if (!target) return true;
    if (key === target) return true;
    if (key.endsWith(':')) return target.startsWith(key);          // modulo viejo sin puerto
    return false;
}
let pendingBroadcast = null;   // { id, message, type, timestamp, delivered:Set }
const autoMsgSent = new Map(); // serverKey -> Map(msgId -> ultimo envio)

app.post('/api/admin/broadcast', requireAdmin, (req, res) => {
    const raw = cleanMsgText(req.body.message), type = req.body.type || 'info';
    if (!raw || !['info', 'warning', 'danger', 'success'].includes(type)) return res.json({ success: false, message: "Escribí un mensaje." });
    const r = renderAutoMsg(raw);
    if (!r.ok) return res.json({ success: false, message: "No hay datos todavía para: " + r.missing.join(', ') });
    pendingBroadcast = { id: crypto.randomBytes(6).toString('hex'), raw, message: r.text, type, timestamp: Date.now(), delivered: new Set() };
    res.json({ success: true, message: "Mensaje enviado. Llega a cada servidor en menos de 10 segundos." });
});
// Lo consume el modulo (serverKey). Devuelve como mucho UN mensaje por pedido.
app.get('/api/admin/broadcast/pending', (req, res) => {
    if (!checkServerAuth(req)) return res.json({ pending: false });
    const key = serverKeyOf(req);
    const now = Date.now();
    // 0) actualizacion del modulo programada: avisos a los servidores viejos
    const aviso = avisoModuloPara(key);
    if (aviso) return res.json({ pending: true, message: aviso, type: 'warning', timestamp: now });
    // 1) broadcast manual (vale 2 minutos, una vez por servidor)
    if (pendingBroadcast && now - pendingBroadcast.timestamp < 120000 && !pendingBroadcast.delivered.has(key)) {
        pendingBroadcast.delivered.add(key);
        // se arma para ESTE servidor ({top_server} cambia segun el servidor)
        const msg = pendingBroadcast.raw ? renderAutoMsg(pendingBroadcast.raw, key).text : pendingBroadcast.message;
        return res.json({ pending: true, message: msg, type: pendingBroadcast.type, timestamp: pendingBroadcast.timestamp });
    }
    // 2) mensajes automaticos vencidos para este servidor
    let sent = autoMsgSent.get(key);
    if (!sent) { sent = new Map(); autoMsgSent.set(key, sent); }
    let elegido = null, atraso = -1;
    for (const m of readAutoMsgs().messages) {
        if (!m.enabled || !serverMatches(key, m.server)) continue;
        if (!sent.has(m.id)) { sent.set(m.id, now); continue; }   // primera vez: espera un intervalo completo
        const due = now - sent.get(m.id) - m.intervalMin * 60000;
        if (due >= 0 && due > atraso) { atraso = due; elegido = m; }
    }
    if (elegido) {
        sent.set(elegido.id, now);
        const r = renderAutoMsg(elegido.text, key);
        if (r.ok) return res.json({ pending: true, message: r.text, type: 'info', timestamp: now });
    }
    res.json({ pending: false });
});
// --- Panel de mensajes automaticos (staff) ---
function autoMsgView(m) {
    const r = renderAutoMsg(m.text);
    return { ...m, preview: r.text, previewOk: r.ok, missing: r.missing, unknown: r.unknown };
}
function onlineServersList() {
    return [...activeServers.values()].filter(x => Date.now() - x.last_update < 120000)
        .map(x => ({ addr: `${x.ip}:${x.port}`, hostname: x.hostname || '', map: x.map, players: x.players, maxPlayers: x.max_players }));
}
app.get('/api/admin/automsgs', requireAdmin, (req, res) => {
    res.json({ success: true, messages: readAutoMsgs().messages.map(autoMsgView), vars: AUTOMSG_VARS, servers: onlineServersList(), maxLen: AUTOMSG_MAX_LEN });
});
function parseAutoMsgBody(body, prev) {
    const out = {};
    if (body.text !== undefined || !prev) {
        const t = cleanMsgText(body.text);
        if (t.length < 3) return { error: "El mensaje es muy corto." };
        const r = renderAutoMsg(t);
        if (r.unknown.length) return { error: "Variable desconocida: {" + r.unknown.join('}, {') + "}" };
        out.text = t;
    }
    if (body.intervalMin !== undefined || !prev) {
        const n = parseInt(body.intervalMin, 10);
        if (!(n >= 1 && n <= 1440)) return { error: "El intervalo tiene que ser entre 1 y 1440 minutos." };
        out.intervalMin = n;
    }
    if (body.enabled !== undefined) out.enabled = body.enabled === true;
    else if (!prev) out.enabled = true;
    if (body.server !== undefined || !prev) {
        const sv = cleanText(body.server, 64);
        if (sv && !/^[A-Za-z0-9.\-]+:\d{1,5}$/.test(sv)) return { error: "Servidor inválido." };
        out.server = sv;
    }
    return { out };
}
app.post('/api/admin/automsgs', requireAdmin, (req, res) => {
    const data = readAutoMsgs();
    if (data.messages.length >= AUTOMSG_MAX) return res.json({ success: false, message: `Máximo ${AUTOMSG_MAX} mensajes automáticos.` });
    const { out, error } = parseAutoMsgBody(req.body, null);
    if (error) return res.json({ success: false, message: error });
    const m = { id: crypto.randomBytes(6).toString('hex'), ...out, createdBy: req.session.nickname, createdAt: Date.now(), updatedAt: Date.now() };
    data.messages.push(m);
    writeAutoMsgs(data);
    res.json({ success: true, message: autoMsgView(m) });
});
app.patch('/api/admin/automsgs/:id', requireAdmin, (req, res) => {
    const data = readAutoMsgs();
    const m = data.messages.find(x => x.id === req.params.id);
    if (!m) return res.json({ success: false, message: "Mensaje no encontrado." });
    const { out, error } = parseAutoMsgBody(req.body, m);
    if (error) return res.json({ success: false, message: error });
    Object.assign(m, out, { updatedAt: Date.now(), updatedBy: req.session.nickname });
    writeAutoMsgs(data);
    res.json({ success: true, message: autoMsgView(m) });
});
app.delete('/api/admin/automsgs/:id', requireAdmin, (req, res) => {
    const data = readAutoMsgs();
    const n = data.messages.length;
    data.messages = data.messages.filter(x => x.id !== req.params.id);
    if (data.messages.length === n) return res.json({ success: false, message: "Mensaje no encontrado." });
    writeAutoMsgs(data);
    for (const sent of autoMsgSent.values()) sent.delete(req.params.id);
    res.json({ success: true });
});
app.post('/api/admin/automsgs/preview', requireAdmin, (req, res) => {
    const r = renderAutoMsg(cleanMsgText(req.body.text));
    res.json({ success: true, ...r });
});
// Mandar YA un mensaje automatico (como broadcast) a todos los servidores
app.post('/api/admin/automsgs/:id/send', requireAdmin, (req, res) => {
    const m = readAutoMsgs().messages.find(x => x.id === req.params.id);
    if (!m) return res.json({ success: false, message: "Mensaje no encontrado." });
    const r = renderAutoMsg(m.text);
    if (!r.ok) return res.json({ success: false, message: "No hay datos todavía para: " + r.missing.join(', ') });
    pendingBroadcast = { id: crypto.randomBytes(6).toString('hex'), message: r.text, type: 'info', timestamp: Date.now(), delivered: new Set() };
    res.json({ success: true, message: "Enviado. Llega a cada servidor en menos de 10 segundos." });
});

// ============================================================
//  SERVIDORES EN VIVO (pagina publica /en-vivo)
// ============================================================
app.get('/api/public/live-servers', (req, res) => {
    const now = Date.now();
    const servers = [...activeServers.values()].filter(x => now - x.last_update < 120000).map(x => {
        const list = Array.isArray(x.list) ? x.list.slice().sort((a, b) => (a.bot - b.bot) || (b.frags - a.frags)) : null;
        const humanos = list ? list.filter(p => !p.bot) : null;
        return {
            id: `${x.ip}:${x.port}`, ip: x.ip, port: x.port,
            hostname: x.hostname || '', map: x.map, players: x.players, maxPlayers: x.max_players,
            bots: list ? list.filter(p => p.bot).length : null,
            protectedPlayers: humanos ? humanos.filter(p => p.state === 'ac').length : null,
            unprotectedPlayers: humanos ? humanos.filter(p => p.state === 'off').length : null,
            anticheat: x.anticheat_status, secondsSinceReport: Math.round((now - x.last_update) / 1000),
            mapMinutes: x.mapSince ? Math.floor((now - x.mapSince) / 60000) : null,
            list, registered: registeredServerFor(x.ip, x.port),
            connect: `steam://connect/${x.ip}:${x.port}`
        };
    }).sort((a, b) => b.players - a.players || a.id.localeCompare(b.id));
    let prot = 0; for (const d of activeProtections.values()) if (now - (d.lastSeen || 0) <= 25000) prot++;
    res.json({ success: true, servers, totals: { servers: servers.length, players: servers.reduce((n, x) => n + (x.players || 0), 0), protectedNow: prot }, updatedAt: now });
});
// Datos de pago publicos para /desban y el boton Donar de /productos.
// Datos de pago en uso: los del panel (db.config.pagos) o, si no hay, PAYMENT_INFO.
const PAGOS_CAMPOS = ['titular', 'cvu', 'alias', 'banco', 'cuit', 'desbanPrecio', 'contactEmail'];
function pagosInfo(db) {
    const p = (db && db.config && db.config.pagos && typeof db.config.pagos === 'object') ? db.config.pagos : {};
    const out = {};
    for (const k of PAGOS_CAMPOS) out[k] = typeof p[k] === 'string' ? p[k] : (PAYMENT_INFO[k] || '');
    return out;
}
app.get('/api/public/payment-info', (req, res) => {
    res.json({ success: true, ...pagosInfo(peekDB()) });
});
app.get('/api/admin/pagos', requireOwner, (req, res) => {
    res.json({ success: true, ...pagosInfo(readDB()) });
});
app.post('/api/admin/pagos', requireOwner, (req, res) => {
    const b = req.body || {};
    const t = (v, max) => cleanText(v, max);
    const cvu = String(b.cvu || '').replace(/\s+/g, '');
    const alias = t(b.alias, 20);
    const cuit = String(b.cuit || '').replace(/[\s-]/g, '');
    const email = t(b.contactEmail, 120);
    if (cvu && !/^\d{22}$/.test(cvu)) return res.json({ success: false, message: "CVU/CBU inválido: tienen que ser 22 números." });
    if (alias && !/^[A-Za-z0-9.\-]{6,20}$/.test(alias)) return res.json({ success: false, message: "Alias inválido (6 a 20 letras, números, punto o guion)." });
    if (cuit && !/^\d{11}$/.test(cuit)) return res.json({ success: false, message: "CUIT/CUIL inválido: tienen que ser 11 números." });
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json({ success: false, message: "Email inválido." });
    const db = readDB();
    db.config.pagos = {
        titular: t(b.titular, 80), cvu, alias, banco: t(b.banco, 60),
        cuit: cuit ? cuit.slice(0, 2) + '-' + cuit.slice(2, 10) + '-' + cuit.slice(10) : '',
        desbanPrecio: t(b.desbanPrecio, 40), contactEmail: email
    };
    writeDB(db);
    res.json({ success: true, ...pagosInfo(db) });
});
// Links de redes para el apartado "Comunidad" del index.
app.get('/api/public/links', (req, res) => {
    const out = {};
    for (const [k, v] of Object.entries(SOCIAL_LINKS)) if (typeof v === 'string' && /^https:\/\//i.test(v)) out[k] = v;
    res.json({ success: true, links: out });
});

// ============================================================
//  TICKETS DE DESBANEO (sistema propio, independiente del foro)
//  - Un jugador baneado NO puede iniciar sesion en la web, asi que abre el
//    ticket con su email + contraseña. El servidor le devuelve un ID y una
//    CLAVE secreta del ticket; con eso entra a /ticket y chatea con el staff.
//  - Solo se guarda el hash de la clave. Si la pierde, vuelve a "abrir" con
//    email + contraseña y recibe una clave nueva para el mismo ticket.
//  - El staff (admin/owner) los ve y responde desde el panel del dashboard.
//  - Se guarda en tickets.json (el guardia de estaticos bloquea los .json).
// ============================================================
const TICKETS_FILE = path.join(DATA_DIR, 'tickets.json');
const TICKET_MAX_IMAGES = 10;
const TICKET_MAX_MESSAGES = 300;
function readTickets() {
    const data = makeJsonFile(TICKETS_FILE, { tickets: [] });
    if (!Array.isArray(data.tickets)) data.tickets = [];
    data.tickets.forEach(t => {
        if (!Array.isArray(t.messages)) t.messages = [];
        t.messages.forEach(m => { if (m.image && !isValidImage(m.image)) m.image = null; });
    });
    return data;
}
function writeTickets(data) { saveJson(TICKETS_FILE, data); }
function hashTicketKey(key) { return crypto.createHash('sha256').update('FORJ_TICKET|' + String(key || '')).digest('hex'); }
function ticketKeyOk(ticket, key) {
    if (!ticket || !key || !ticket.keyHash) return false;
    const a = Buffer.from(hashTicketKey(key), 'hex'), b = Buffer.from(ticket.keyHash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}
// Vista publica de un ticket (para el jugador o el staff). Nunca incluye keyHash.
function ticketView(t, withMessages) {
    const v = {
        id: t.id, nickname: t.nickname, status: t.status, resolution: t.resolution || null, kind: t.kind || 'error',
        // Tickets viejos guardaban el codigo tecnico (MANUAL_MAP, CHEAT_STRING...): se oculta.
        banReason: /^[A-Z0-9_]+$/.test(String(t.banReason || '')) ? PUBLIC_CHEAT_REASON : (t.banReason || ''), createdAt: t.createdAt, updatedAt: t.updatedAt,
        lastUserAt: t.lastUserAt || 0, lastStaffAt: t.lastStaffAt || 0,
        staffUnread: (t.lastUserAt || 0) > (t.staffSeenAt || 0),
        messageCount: t.messages.length, closedBy: t.closedBy || null
    };
    if (withMessages) v.messages = t.messages.map(m => ({ id: m.id, from: m.from, author: m.author, text: m.from === 'system' ? String(m.text || '').replace(/Motivo de la sanción: [A-Z0-9_]+\./, `Motivo de la sanción: ${PUBLIC_CHEAT_REASON}.`) : m.text, image: m.image || null, date: m.date }));
    else { const last = t.messages[t.messages.length - 1]; v.lastMessage = last ? { from: last.from, text: (last.text || (last.image ? '[imagen]' : '')).slice(0, 120), date: last.date } : null; }
    return v;
}
// Valida un mensaje (texto y/o imagen de comprobante).
function buildTicketMessage(ticket, from, author, body) {
    const text = cleanText(body.text, 2000);
    const image = body.image || null;
    if (!text && !image) return { error: "Escribí un mensaje o adjuntá una imagen." };
    if (image) {
        if (!isValidImage(image)) return { error: "Imagen inválida (PNG, JPG, GIF o WEBP de hasta 2MB)." };
        if (ticket.messages.filter(m => m.image).length >= TICKET_MAX_IMAGES) return { error: `Máximo ${TICKET_MAX_IMAGES} imágenes por ticket.` };
    }
    if (ticket.messages.length >= TICKET_MAX_MESSAGES) return { error: "El ticket alcanzó el máximo de mensajes." };
    return { msg: { id: crypto.randomBytes(6).toString('hex'), from, author, text, image, date: Date.now() } };
}
// Limite simple de mensajes por ticket/IP para que nadie lo inunde.
const ticketMsgRate = new Map();
function ticketRateOk(key) {
    const now = Date.now(); const e = ticketMsgRate.get(key) || { n: 0, first: now };
    if (now - e.first > 60000) { e.n = 0; e.first = now; }
    e.n++; ticketMsgRate.set(key, e);
    return e.n <= 10; // 10 mensajes por minuto
}

// ============================================================
//  TICKETS DE SOPORTE (ayuda general, distintos de los de desbaneo)
//  - Los abre un jugador con sesion iniciada desde /soporte, con categoria.
//  - Chat jugador <-> staff. Estados: open (espera al staff), answered
//    (el staff respondio, espera al jugador), closed.
//  - Avisos: al staff cuando hay ticket nuevo; al jugador cuando le responden.
//  - Se guarda en support.json (el guardia de estaticos bloquea los .json).
// ============================================================
const SUPPORT_FILE = path.join(DATA_DIR, 'support.json');
const SUPPORT_CATEGORIES = { launcher: '🛡️ Launcher / anti-cheat', cuenta: '👤 Cuenta y acceso', servidor: '🖥️ Servidor / módulo', stats: '📊 Stats, ELO o rankings', coins: '🪙 ForjCoins, cajas o tienda', web: '🐛 Error en la web', otro: '💬 Otro' };
const SUPPORT_MAX_OPEN = 3;
function readSupport() { const d = makeJsonFile(SUPPORT_FILE, { tickets: [] }); if (!Array.isArray(d.tickets)) d.tickets = []; return d; }
function writeSupport(d) { saveJson(SUPPORT_FILE, d); }
function isStaffNick(db, nick) { const u = db.users.find(x => x.nickname === nick); return !!u && (u.role === 'admin' || u.role === 'owner'); }
function supportView(t, viewer, withMessages) {
    const last = t.messages[t.messages.length - 1];
    const v = { id: t.id, nickname: t.nickname, category: t.category, categoryName: SUPPORT_CATEGORIES[t.category] || t.category, subject: t.subject, status: t.status,
        createdAt: t.createdAt, updatedAt: t.updatedAt, closedBy: t.closedBy || null, messageCount: t.messages.length,
        unread: viewer === 'staff' ? (t.lastUserAt || 0) > (t.staffSeenAt || 0) : (t.lastStaffAt || 0) > (t.userSeenAt || 0),
        lastMessage: last ? { from: last.from, author: last.author, text: (last.text || (last.image ? '[imagen]' : '')).slice(0, 120), date: last.date } : null };
    if (withMessages) v.messages = t.messages.map(m => ({ id: m.id, from: m.from, author: m.author, text: m.text, image: m.image || null, date: m.date }));
    return v;
}
// Acceso: el dueño del ticket o el staff
function supportAccess(req, t) {
    const session = getUserFromToken(req); if (!session || !t) return null;
    if (t.nickname === session.nickname) return { session, as: 'user' };
    if (session.role === 'admin' || session.role === 'owner') return { session, as: 'staff' };
    return null;
}
app.get('/api/support/categories', (req, res) => res.json({ success: true, categories: SUPPORT_CATEGORIES }));
app.post('/api/support', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión para abrir un ticket." });
    const category = SUPPORT_CATEGORIES[req.body.category] ? req.body.category : null;
    const subject = cleanText(req.body.subject, 90);
    const text = cleanText(req.body.text, 2000);
    if (!category) return res.json({ success: false, message: "Elegí una categoría." });
    if (!subject || subject.length < 4) return res.json({ success: false, message: "Poné un título (mínimo 4 caracteres)." });
    if (!text || text.length < 10) return res.json({ success: false, message: "Contanos el problema (mínimo 10 caracteres)." });
    if (req.body.image && !isValidImage(req.body.image)) return res.json({ success: false, message: "Imagen inválida (PNG, JPG, GIF o WEBP de hasta 2MB)." });
    if (!rateLimitOk('support:' + session.nickname, 5, 3600000)) return res.json({ success: false, message: "Abriste muchos tickets. Esperá un rato." });
    const data = readSupport();
    if (data.tickets.filter(t => t.nickname === session.nickname && t.status !== 'closed').length >= SUPPORT_MAX_OPEN)
        return res.json({ success: false, message: `Ya tenés ${SUPPORT_MAX_OPEN} tickets abiertos. Seguí en esos o cerrá alguno.` });
    const now = Date.now();
    const t = { id: crypto.randomBytes(6).toString('hex'), nickname: session.nickname, category, subject, status: 'open', createdAt: now, updatedAt: now,
        lastUserAt: now, lastStaffAt: 0, staffSeenAt: 0, userSeenAt: now,
        messages: [
            { id: crypto.randomBytes(6).toString('hex'), from: 'system', author: 'FORJAREX', text: `Ticket abierto · ${SUPPORT_CATEGORIES[category]}. El staff te va a responder por acá y te llega una notificación.`, date: now },
            { id: crypto.randomBytes(6).toString('hex'), from: 'user', author: session.nickname, text, image: req.body.image || null, date: now }
        ] };
    data.tickets.push(t);
    if (data.tickets.length > 3000) data.tickets = data.tickets.filter(x => x.status !== 'closed' || now - x.updatedAt < 180 * 86400000);
    writeSupport(data);
    const db = readDB();
    for (const n of staffNicks(db)) if (n !== session.nickname) createNotification(db, n, '🛟 Nuevo ticket de soporte', `${session.nickname}: ${subject} (${SUPPORT_CATEGORIES[category]})`, 'info');
    writeDB(db);
    res.json({ success: true, id: t.id });
});
app.get('/api/support/mine', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const list = readSupport().tickets.filter(t => t.nickname === session.nickname).sort((a, b) => b.updatedAt - a.updatedAt).slice(0, 50).map(t => supportView(t, 'user', false));
    res.json({ success: true, tickets: list, categories: SUPPORT_CATEGORIES });
});
app.get('/api/support/:id', (req, res) => {
    const data = readSupport();
    const t = data.tickets.find(x => x.id === req.params.id);
    const acc = supportAccess(req, t);
    if (!acc) return res.json({ success: false, message: "Ticket no encontrado." });
    if (acc.as === 'staff') t.staffSeenAt = Date.now(); else t.userSeenAt = Date.now();
    writeSupport(data);
    res.json({ success: true, ticket: supportView(t, acc.as, true), as: acc.as });
});
app.post('/api/support/:id/message', (req, res) => {
    const data = readSupport();
    const t = data.tickets.find(x => x.id === req.params.id);
    const acc = supportAccess(req, t);
    if (!acc) return res.json({ success: false, message: "Ticket no encontrado." });
    if (t.status === 'closed') return res.json({ success: false, message: "El ticket está cerrado. Si seguís con el problema, abrí uno nuevo." });
    const text = cleanText(req.body.text, 2000);
    const image = req.body.image || null;
    if (!text && !image) return res.json({ success: false, message: "Escribí un mensaje." });
    if (image && !isValidImage(image)) return res.json({ success: false, message: "Imagen inválida (PNG, JPG, GIF o WEBP de hasta 2MB)." });
    if (image && t.messages.filter(m => m.image).length >= 10) return res.json({ success: false, message: "Máximo 10 imágenes por ticket." });
    if (t.messages.length >= 300) return res.json({ success: false, message: "El ticket llegó al máximo de mensajes." });
    if (!ticketRateOk('sup:' + acc.session.nickname)) return res.json({ success: false, message: "Vas muy rápido. Esperá un momento." });
    const now = Date.now();
    t.messages.push({ id: crypto.randomBytes(6).toString('hex'), from: acc.as, author: acc.session.nickname, text, image, date: now });
    t.updatedAt = now;
    if (acc.as === 'staff') { t.lastStaffAt = t.staffSeenAt = now; t.status = 'answered'; }
    else { t.lastUserAt = t.userSeenAt = now; t.status = 'open'; }
    writeSupport(data);
    if (acc.as === 'staff') {
        const db = readDB();
        createNotification(db, t.nickname, '🛟 Te respondieron tu ticket', `«${t.subject}»: ${text ? (text.length > 90 ? text.slice(0, 90) + '…' : text) : '[imagen]'}`, 'success');
        writeDB(db);
    }
    res.json({ success: true });
});
app.post('/api/support/:id/close', (req, res) => {
    const data = readSupport();
    const t = data.tickets.find(x => x.id === req.params.id);
    const acc = supportAccess(req, t);
    if (!acc) return res.json({ success: false, message: "Ticket no encontrado." });
    if (t.status === 'closed') return res.json({ success: false, message: "Ya estaba cerrado." });
    const now = Date.now();
    t.status = 'closed'; t.closedBy = acc.session.nickname; t.updatedAt = now;
    t.messages.push({ id: crypto.randomBytes(6).toString('hex'), from: 'system', author: 'FORJAREX', text: `Ticket cerrado por ${acc.as === 'staff' ? 'el staff (' + acc.session.nickname + ')' : 'el jugador'}.`, date: now });
    writeSupport(data);
    if (acc.as === 'staff') { const db = readDB(); createNotification(db, t.nickname, '🛟 Ticket cerrado', `El staff cerró tu ticket «${t.subject}». Si seguís con el problema, abrí uno nuevo.`, 'info'); writeDB(db); }
    res.json({ success: true });
});
app.get('/api/admin/support', requireAdmin, (req, res) => {
    const st = ['open', 'answered', 'closed', 'all'].includes(req.query.status) ? req.query.status : 'open';
    const data = readSupport();
    const list = data.tickets.filter(t => st === 'all' || t.status === st).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).slice(0, 200).map(t => supportView(t, 'staff', false));
    res.json({ success: true, tickets: list, openCount: data.tickets.filter(t => t.status === 'open').length,
        unread: data.tickets.filter(t => t.status !== 'closed' && (t.lastUserAt || 0) > (t.staffSeenAt || 0)).length });
});

// --- Lado jugador ---
// Abrir (o recuperar) un ticket de desbaneo con email + contraseña.
// Abrir (o recuperar) un ticket. Si el jugador tiene sesion web iniciada se usa
// esa; si no, se identifica con email + contraseña.
// kind: 'error' (cree que fue un error, cuenta que paso) | 'cheat' (solo desban por trampas)
app.post('/api/tickets/open', (req, res) => {
    const { email, password } = req.body;
    const kind = req.body.kind === 'cheat' ? 'cheat' : 'error';
    let message = cleanText(req.body.message, 2000);
    const clientIP = req.ip || 'unknown';
    const db = readDB();
    let user = null;
    const session = getUserFromToken(req);
    if (session) {
        user = db.users.find(u => u.nickname === session.nickname);
    } else {
        if (!email || !password) return res.json({ success: false, message: "Completá email y contraseña." });
        if (!checkRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados intentos. Probá más tarde." });
        user = db.users.find(u => u.email === String(email).toLowerCase());
        if (!user) { recordFailedAttempt(clientIP); return res.json({ success: false, message: "Email o contraseña incorrectos." }); }
        if (isAccountLocked(user.nickname)) return res.json({ success: false, message: "Cuenta bloqueada temporalmente por intentos fallidos. Probá en 15 minutos." });
        if (hashPassword(String(password), user.salt) !== user.passwordHash) {
            recordFailedAttempt(clientIP); recordAccountFail(user.nickname);
            return res.json({ success: false, message: "Email o contraseña incorrectos." });
        }
        clearAccountFails(user.nickname);
    }
    if (!user) return res.json({ success: false, message: "Cuenta no encontrada." });
    const data = readTickets();
    const key = crypto.randomBytes(24).toString('hex');
    let ticket = data.tickets.find(t => t.nickname === user.nickname && t.status === 'open');
    if (ticket) {
        // Ya tenia un ticket abierto: se le da una clave nueva para entrar.
        ticket.keyHash = hashTicketKey(key);
        writeTickets(data);
        return res.json({ success: true, id: ticket.id, key, existing: true });
    }
    if (user.status !== 'banned') return res.json({ success: false, message: "Tu cuenta no está baneada. No hace falta abrir un ticket de desbaneo." });
    if (kind === 'cheat') {
        message = "Solo desbaneo por trampas." + (message ? "\n\n" + message : "");
    } else if (!message || message.length < 10) {
        return res.json({ success: false, message: "Si creés que fue un error, contanos qué ocurrió (mínimo 10 caracteres)." });
    }
    if (!checkRegisterRateLimit(clientIP)) return res.json({ success: false, message: "Demasiados tickets desde tu conexión. Probá más tarde." });
    const now = Date.now();
    ticket = {
        id: crypto.randomBytes(6).toString('hex'), keyHash: hashTicketKey(key), kind,
        nickname: user.nickname, email: user.email, status: 'open', resolution: null,
        banReason: publicBanReason(user), createdAt: now, updatedAt: now, lastUserAt: now, lastStaffAt: 0, staffSeenAt: 0,
        messages: [
            { id: crypto.randomBytes(6).toString('hex'), from: 'system', author: 'FORJAREX', text: `Ticket de desbaneo abierto (${kind === 'cheat' ? 'desbaneo por trampas' : 'el jugador cree que fue un error'}). Motivo de la sanción: ${publicBanReason(user)}. Costo del desbaneo: ${pagosInfo(db).desbanPrecio}. Enviá el comprobante de pago por este chat. Si no te contestamos, enviá lo mismo a ${pagosInfo(db).contactEmail}.`, image: null, date: now },
            { id: crypto.randomBytes(6).toString('hex'), from: 'user', author: user.nickname, text: message, image: null, date: now }
        ]
    };
    data.tickets.push(ticket);
    writeTickets(data);
    recordRegisterAttempt(clientIP);
    res.json({ success: true, id: ticket.id, key, existing: false });
});
// Ver el ticket (el jugador manda la clave en el header X-Ticket-Key).
app.get('/api/tickets/:id', (req, res) => {
    const data = readTickets();
    const t = data.tickets.find(x => x.id === req.params.id);
    if (!t || !ticketKeyOk(t, req.headers['x-ticket-key'])) return res.status(404).json({ success: false, message: "Ticket no encontrado o clave inválida." });
    res.json({ success: true, ticket: ticketView(t, true), price: pagosInfo(db).desbanPrecio, contactEmail: pagosInfo(db).contactEmail });
});
app.post('/api/tickets/:id/message', (req, res) => {
    const data = readTickets();
    const t = data.tickets.find(x => x.id === req.params.id);
    if (!t || !ticketKeyOk(t, req.headers['x-ticket-key'])) return res.status(404).json({ success: false, message: "Ticket no encontrado o clave inválida." });
    if (t.status !== 'open') return res.json({ success: false, message: "Este ticket está cerrado." });
    if (!ticketRateOk('u:' + t.id) || !ticketRateOk('ip:' + (req.ip || ''))) return res.json({ success: false, message: "Vas muy rápido. Esperá un momento." });
    const r = buildTicketMessage(t, 'user', t.nickname, req.body);
    if (r.error) return res.json({ success: false, message: r.error });
    t.messages.push(r.msg); t.updatedAt = t.lastUserAt = Date.now();
    writeTickets(data);
    res.json({ success: true });
});

// --- Lado staff (panel admin del dashboard) ---
app.get('/api/admin/tickets', requireAdmin, (req, res) => {
    const status = req.query.status === 'closed' ? 'closed' : (req.query.status === 'all' ? 'all' : 'open');
    const data = readTickets();
    const list = data.tickets.filter(t => status === 'all' || t.status === status)
        .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).slice(0, 200).map(t => ticketView(t, false));
    const openCount = data.tickets.filter(t => t.status === 'open').length;
    const unread = data.tickets.filter(t => t.status === 'open' && (t.lastUserAt || 0) > (t.staffSeenAt || 0)).length;
    res.json({ success: true, tickets: list, openCount, unread });
});
app.get('/api/admin/tickets/:id', requireAdmin, (req, res) => {
    const data = readTickets();
    const t = data.tickets.find(x => x.id === req.params.id);
    if (!t) return res.json({ success: false, message: "Ticket no encontrado." });
    t.staffSeenAt = Date.now(); writeTickets(data);
    const db = readDB();
    const u = db.users.find(x => x.nickname === t.nickname);
    const userInfo = u ? { nickname: u.nickname, email: u.email, status: u.status, banReason: u.banReason || '', banDetails: u.banDetails || '', banType: u.banType || null, banDate: u.banDate || null, hwid: u.hwid, hwidBlacklisted: !!db.blacklist.find(b => b.hwid === u.hwid) } : null;
    res.json({ success: true, ticket: ticketView(t, true), user: userInfo });
});
app.post('/api/admin/tickets/:id/message', requireAdmin, (req, res) => {
    const data = readTickets();
    const t = data.tickets.find(x => x.id === req.params.id);
    if (!t) return res.json({ success: false, message: "Ticket no encontrado." });
    if (t.status !== 'open') return res.json({ success: false, message: "El ticket está cerrado." });
    const r = buildTicketMessage(t, 'staff', req.session.nickname, req.body);
    if (r.error) return res.json({ success: false, message: r.error });
    t.messages.push(r.msg); t.updatedAt = t.lastStaffAt = t.staffSeenAt = Date.now();
    writeTickets(data);
    res.json({ success: true });
});
// Cerrar un ticket. resolution: 'approved' (desbanea) o 'rejected'.
app.post('/api/admin/tickets/:id/close', requireAdmin, (req, res) => {
    const { resolution } = req.body;
    if (!['approved', 'rejected'].includes(resolution)) return res.json({ success: false, message: "Resolución inválida." });
    const data = readTickets();
    const t = data.tickets.find(x => x.id === req.params.id);
    if (!t) return res.json({ success: false, message: "Ticket no encontrado." });
    if (t.status !== 'open') return res.json({ success: false, message: "El ticket ya estaba cerrado." });
    let note = '';
    if (resolution === 'approved') {
        const db = readDB();
        const user = db.users.find(u => u.nickname === t.nickname);
        if (!user) return res.json({ success: false, message: "La cuenta ya no existe." });
        if (!canModerate(req.session.role, user)) return res.json({ success: false, message: "No podés desbanear a ese usuario." });
        user.status = 'active'; user.banReason = ""; user.banDate = null;
        // El HWID en la blacklist bloquea el launcher ("PC BANEADA"): solo el owner lo levanta.
        if (db.blacklist.find(b => b.hwid === user.hwid)) {
            if (req.session.role === 'owner') { db.blacklist = db.blacklist.filter(b => b.hwid !== user.hwid); note = ' También se quitó el HWID de la blacklist.'; }
            else note = ' OJO: su HWID sigue en la blacklist; pedile al Desarrollador que lo quite o no va a poder usar el launcher.';
        }
        // Quitar su SteamID de la blacklist (si estaba), para que pueda volver a entrar.
        const sidU = steamDeUsuario(user);
        if (sidU && db.blacklist.find(b => b.steamId === sidU)) {
            if (req.session.role === 'owner') { db.blacklist = db.blacklist.filter(b => b.steamId !== sidU); note += ' Se quitó su SteamID de la blacklist.'; }
            else note += ' OJO: su SteamID sigue en la blacklist; pedile al Desarrollador que lo quite.';
        }
        createNotification(db, user.nickname, "Has sido DESBANEADO", "Tu ticket de desbaneo fue aprobado. Ya podés volver a entrar a los servidores.", "success");
        writeDB(db);
    }
    const now = Date.now();
    t.messages.push({ id: crypto.randomBytes(6).toString('hex'), from: 'system', author: 'FORJAREX',
        text: resolution === 'approved' ? `Desbaneo APROBADO por ${req.session.nickname}. Ya podés volver a entrar a los servidores.` : `Solicitud RECHAZADA por ${req.session.nickname}.`,
        image: null, date: now });
    t.status = 'closed'; t.resolution = resolution; t.closedBy = req.session.nickname; t.updatedAt = now; t.staffSeenAt = now;
    writeTickets(data);
    res.json({ success: true, message: (resolution === 'approved' ? 'Ticket cerrado y usuario desbaneado.' : 'Ticket cerrado como rechazado.') + note });
});
app.get('/health', (req, res) => {
    const db = readDB();
    // 'ip' = IP publica con la que llega el pedido: el modulo AMXX la usa para
    // saber la IP de su servidor sin que la configuren a mano.
    // 'message' = texto de mantenimiento (el modulo lo muestra en el chat).
    res.json({ status: 'ok', module_version: db.config.module_version, launcher_version: db.config.launcher_version, active_protections: activeProtections.size, maintenance: db.config.maintenance, message: db.config.maintenance ? db.config.message : '', ip: normIP(req.ip), uptime: process.uptime(), heatmap: db.config.heatmap === true });
});
// Contador de descargas del launcher = veces que apretan el boton.
// Anti-spam: la misma IP suma como mucho 1 cada 60 s (apretar 50 veces seguidas no infla).
const descargaIP = new Map();
app.get('/api/downloads', (req, res) => {
    const db = peekDB();
    res.json({ success: true, launcher: (db.stats && db.stats.launcherDownloads) || 0, available: !!(avPrincipal('launcher') || LAUNCHER_DOWNLOAD.url),
        modulo: (db.stats && db.stats.moduleDownloads) || 0, moduloAvailable: !!(avPrincipal('modulo') || MODULE_DOWNLOAD.url) });
});
const descargaModIP = new Map();
app.post('/api/downloads/plugin', (req, res) => {
    const ip = normIP(req.ip) || 'x';
    const now = Date.now();
    const db = readDB();
    if (!db.stats || typeof db.stats !== 'object') db.stats = {};
    if (now - (descargaModIP.get(ip) || 0) >= 60000) {
        descargaModIP.set(ip, now);
        if (descargaModIP.size > 5000) for (const [k, t] of descargaModIP) if (now - t > 60000) descargaModIP.delete(k);
        db.stats.moduleDownloads = (db.stats.moduleDownloads || 0) + 1;
        writeDB(db);
    }
    const av = avPrincipal('modulo');
    res.json({ success: true, modulo: db.stats.moduleDownloads || 0, url: av ? avUrl(av) : (MODULE_DOWNLOAD.url || ''), estado: avEstadoCategoria('modulo') });
});
app.post('/api/downloads/launcher', (req, res) => {
    const ip = normIP(req.ip) || 'x';
    const now = Date.now();
    const db = readDB();
    if (!db.stats || typeof db.stats !== 'object') db.stats = {};
    if (now - (descargaIP.get(ip) || 0) >= 60000) {
        descargaIP.set(ip, now);
        if (descargaIP.size > 5000) for (const [k, t] of descargaIP) if (now - t > 60000) descargaIP.delete(k);
        db.stats.launcherDownloads = (db.stats.launcherDownloads || 0) + 1;
        writeDB(db);
    }
    const av = avPrincipal('launcher');
    res.json({ success: true, launcher: db.stats.launcherDownloads || 0, url: av ? avUrl(av) : (LAUNCHER_DOWNLOAD.url || ''), estado: avEstadoCategoria('launcher') });
});
app.get('/api/slots', (req, res) => {
    const db = readDB();
    res.json({ total: db.users.length, approved: db.users.filter(u => u.status === 'active').length });
});

// Registro de descarga desde productos.html (antes no existia -> 404).
app.post('/api/request', (req, res) => {
    const { email, comunidad, ip } = req.body;
    if (!email || !comunidad || !ip) return res.json({ success: false, error: "Completa todos los datos." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json({ success: false, error: "Email inválido." });
    const clientIP = req.ip || 'unknown';
    if (!checkRegisterRateLimit(clientIP)) return res.json({ success: false, error: "Demasiadas solicitudes, intenta más tarde." });
    const db = readDB();
    if (!Array.isArray(db.downloadRequests)) db.downloadRequests = [];
    db.downloadRequests.push({
        id: crypto.randomBytes(6).toString('hex'),
        email: String(email).toLowerCase().slice(0, 120),
        comunidad: String(comunidad).slice(0, 80),
        serverIP: String(ip).slice(0, 64),
        reqIP: clientIP, date: Date.now()
    });
    writeDB(db);
    recordRegisterAttempt(clientIP);
    res.json({ success: true });
});

// ============================================================
//  ARCHIVOS VALIDOS  (pagina /archivos-validos)
//  Descargas oficiales: SOLO el staff (admin/owner) sube archivos y cambia su
//  estado desde el panel. Los jugadores solo descargan los que estan en
//  "Disponible". Categorias: launcher, modulo (plugin de servidor) y otros.
//  - Los archivos se guardan en /subidas_validas con nombre interno <id>.bin
//    (nunca se sirven como estatico: el guardia los bloquea y solo salen por
//    /api/archivos-validos/:id/descargar, que revisa el estado).
//  - El launcher y el modulo "Disponibles" alimentan automaticamente los
//    botones de /productos (si no hay ninguno, se usa LAUNCHER_DOWNLOAD /
//    MODULE_DOWNLOAD como antes).
// ============================================================
const AV_DIR = path.join(__dirname, 'subidas_validas');
const AV_FILE = path.join(DATA_DIR, 'archivos_validos.json');
try { fs.mkdirSync(AV_DIR, { recursive: true }); } catch (e) {}
const AV_MAX_BYTES = 300 * 1024 * 1024;   // 300 MB por archivo
const AV_MAX_FILES = 200;
const AV_EXT = new Set(['.exe', '.zip', '.rar', '.7z', '.dll', '.so', '.cfg', '.ini', '.txt', '.amxx', '.sma', '.pdf']);
const AV_CATS = { launcher: 'Launcher', modulo: 'Módulo para servidores', otro: 'Otros archivos' };
const AV_STATES = {
    disponible: 'Disponible',
    desarrollo: 'En desarrollo',
    mantenimiento: 'En mantenimiento',
    deshabilitado: 'Deshabilitado'
};
const AV_STATE_MSG = {
    disponible: 'Disponible',
    desarrollo: 'En desarrollo — disponible próximamente',
    mantenimiento: 'En mantenimiento — volvé en un rato',
    deshabilitado: 'Descarga deshabilitada por el staff'
};
// Firma (primeros bytes) esperada segun la extension: evita subir un archivo con la extension cambiada.
const AV_SIGS = { '.exe': [0x4d, 0x5a], '.dll': [0x4d, 0x5a], '.zip': [0x50, 0x4b], '.rar': [0x52, 0x61, 0x72, 0x21], '.7z': [0x37, 0x7a, 0xbc, 0xaf], '.pdf': [0x25, 0x50, 0x44, 0x46], '.so': [0x7f, 0x45, 0x4c, 0x46] };

function avRead() {
    const d = makeJsonFile(AV_FILE, { files: [] });
    if (!Array.isArray(d.files)) d.files = [];
    return d;
}
function avWrite(d) { saveJson(AV_FILE, d); }
function avPeek() { const d = peekJsonFile(AV_FILE, { files: [] }); return Array.isArray(d.files) ? d : { files: [] }; }
const avStoredPath = f => path.join(AV_DIR, f.id + '.bin');
function avSafeName(s) {
    return path.basename(String(s || '')).replace(/[^\w.\- ()\[\]]/g, '_').replace(/\s+/g, ' ').trim().slice(0, 120);
}
const avTxt = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
function avPublic(f) {
    return {
        id: f.id, category: f.category, categoryLabel: AV_CATS[f.category] || f.category,
        name: f.name, description: f.description || '', version: f.version || '', filename: f.filename,
        size: f.size, sha256: f.sha256, status: f.status, statusLabel: AV_STATES[f.status] || f.status,
        downloadable: f.status === 'disponible' && !f.missing,
        downloads: f.downloads || 0, uploadedAt: f.uploadedAt, updatedAt: f.updatedAt
    };
}
function avStaffView(f) { return { ...avPublic(f), uploadedBy: f.uploadedBy, updatedBy: f.updatedBy || f.uploadedBy, missing: !!f.missing }; }
// Archivo "principal" de una categoria = el Disponible mas reciente (alimenta /productos).
function avPrincipal(cat) {
    const list = avPeek().files.filter(f => f.category === cat && f.status === 'disponible' && !f.missing);
    list.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
    return list[0] || null;
}
// Estado a mostrar cuando NO hay uno disponible (ej. "En desarrollo"), segun el archivo mas reciente de la categoria.
function avEstadoCategoria(cat) {
    const list = avPeek().files.filter(f => f.category === cat);
    list.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
    return list[0] ? (AV_STATE_MSG[list[0].status] || '') : '';
}
function avUrl(f) { return '/api/archivos-validos/' + f.id + '/descargar'; }
function avNotifyOwners(db, actor, text) {
    for (const o of db.users.filter(u => u.role === 'owner')) {
        if (o.nickname !== actor) createNotification(db, o.nickname, '📁 Archivos válidos', text, 'info');
    }
}

// ---- Publico: lista y descarga ----
app.get('/archivos-validos', (req, res) => { sendPage(res, 'archivos-validos.html', pageMeta('archivos')); });
app.get('/api/archivos-validos', (req, res) => {
    const files = avPeek().files.slice().sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).map(avPublic);
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, categories: AV_CATS, states: AV_STATES, files });
});
const avDlIP = new Map();
app.get('/api/archivos-validos/:id/descargar', (req, res) => {
    const ip = normIP(req.ip) || 'x';
    if (!rateLimitOk('avdl:' + ip, 30, 60000)) return res.status(429).json({ success: false, message: 'Demasiadas descargas seguidas. Esperá un minuto.' });
    if (!/^[a-f0-9]{12}$/.test(req.params.id)) return res.status(404).json({ success: false, message: 'Archivo no encontrado.' });
    const f = avPeek().files.find(x => x.id === req.params.id);
    if (!f) return res.status(404).json({ success: false, message: 'Archivo no encontrado.' });
    if (f.status !== 'disponible') return res.status(403).json({ success: false, message: AV_STATE_MSG[f.status] || 'No disponible.' });
    const p = avStoredPath(f);
    if (!fs.existsSync(p)) return res.status(404).json({ success: false, message: 'El archivo no está en el servidor. Avisá al staff.' });
    // contador por archivo: 1 por IP cada 60 s
    const now = Date.now(), k = ip + ':' + f.id;
    if (now - (avDlIP.get(k) || 0) >= 60000) {
        avDlIP.set(k, now);
        if (avDlIP.size > 5000) for (const [kk, t] of avDlIP) if (now - t > 60000) avDlIP.delete(kk);
        const d = avRead(); const r = d.files.find(x => x.id === f.id);
        if (r) { r.downloads = (r.downloads || 0) + 1; avWrite(d); }
    }
    res.set('X-File-SHA256', f.sha256);
    res.download(p, f.filename, { headers: { 'X-Content-Type-Options': 'nosniff' } }, err => { if (err && !res.headersSent) res.status(500).json({ success: false, message: 'No se pudo enviar el archivo.' }); });
});

// ---- Staff: listar / bajar cualquier estado / subir / editar / borrar ----
app.get('/api/staff/archivos-validos', requireAdmin, (req, res) => {
    const files = avPeek().files.slice().sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).map(f => {
        const v = avStaffView(f); v.missing = !fs.existsSync(avStoredPath(f)); return v;
    });
    res.json({ success: true, categories: AV_CATS, states: AV_STATES, maxMB: Math.round(AV_MAX_BYTES / 1048576), files });
});
app.get('/api/staff/archivos-validos/:id/descargar', requireAdmin, (req, res) => {
    if (!/^[a-f0-9]{12}$/.test(req.params.id)) return res.status(404).json({ success: false, message: 'No encontrado.' });
    const f = avPeek().files.find(x => x.id === req.params.id);
    if (!f || !fs.existsSync(avStoredPath(f))) return res.status(404).json({ success: false, message: 'No encontrado.' });
    res.download(avStoredPath(f), f.filename, err => { if (err && !res.headersSent) res.status(500).json({ success: false, message: 'No se pudo enviar el archivo.' }); });
});

// Subida: el cuerpo es el archivo crudo (application/octet-stream) y los datos van en la URL.
//   POST /api/staff/archivos-validos/subir?filename=..&category=..&name=..&version=..&description=..&status=..[&replace=<id>]
// Se escribe a disco en streaming (no carga el archivo en memoria) con tope de tamaño.
app.post('/api/staff/archivos-validos/subir', requireAdmin, (req, res) => {
    const q = req.query || {};
    const filename = avSafeName(q.filename);
    const ext = path.extname(filename).toLowerCase();
    const bye = (code, message) => { res.set('Connection', 'close'); return res.status(code).json({ success: false, message }); };
    if (!filename || !AV_EXT.has(ext)) return bye(400, 'Tipo de archivo no permitido. Se aceptan: ' + [...AV_EXT].join(' '));
    const declared = parseInt(req.headers['content-length'] || '0', 10);
    if (!declared) return bye(411, 'Falta el tamaño del archivo.');
    if (declared > AV_MAX_BYTES) return bye(413, `El archivo supera el máximo de ${Math.round(AV_MAX_BYTES / 1048576)} MB.`);
    const replaceId = q.replace ? String(q.replace) : '';
    const meta0 = avPeek();
    const target = replaceId ? meta0.files.find(f => f.id === replaceId) : null;
    if (replaceId && !target) return bye(404, 'El archivo a reemplazar no existe.');
    if (!target && meta0.files.length >= AV_MAX_FILES) return bye(400, 'Llegaste al máximo de archivos. Borrá alguno.');
    const category = target ? target.category : String(q.category || '');
    if (!AV_CATS[category]) return bye(400, 'Categoría inválida.');
    const name = avTxt(q.name, 80) || (target ? target.name : '');
    if (name.length < 2) return bye(400, 'Poné un nombre para el archivo.');
    let status = String(q.status || (target ? target.status : 'desarrollo'));
    if (!AV_STATES[status]) status = 'desarrollo';
    const id = target ? target.id : crypto.randomBytes(6).toString('hex');
    const tmp = path.join(AV_DIR, id + '.' + Date.now() + '.tmp');

    const hash = crypto.createHash('sha256');
    let size = 0, head = Buffer.alloc(0), over = false, finished = false;
    const out = fs.createWriteStream(tmp, { flags: 'wx' });
    const cleanup = () => { try { out.destroy(); } catch (e) {} fs.unlink(tmp, () => {}); };
    out.on('error', () => { if (finished) return; finished = true; cleanup(); if (!res.headersSent) bye(500, 'No se pudo guardar el archivo.'); });
    req.on('aborted', () => { if (finished) return; finished = true; cleanup(); });
    req.on('data', c => {
        if (over) return;
        size += c.length;
        if (size > AV_MAX_BYTES) { over = true; return; }
        if (head.length < 8) head = Buffer.concat([head, c.subarray(0, 8 - head.length)]);
        hash.update(c);
        if (!out.write(c)) { req.pause(); out.once('drain', () => req.resume()); }
    });
    req.on('end', () => {
        if (finished) return;
        if (over) { finished = true; cleanup(); return bye(413, `El archivo supera el máximo de ${Math.round(AV_MAX_BYTES / 1048576)} MB.`); }
        out.end(() => {
            if (finished) return;
            finished = true;
            if (!size) { fs.unlink(tmp, () => {}); return bye(400, 'El archivo está vacío.'); }
            const sig = AV_SIGS[ext];
            if (sig && !sig.every((b, i) => head[i] === b)) { fs.unlink(tmp, () => {}); return bye(400, `El contenido no corresponde a un archivo ${ext}.`); }
            const finalPath = path.join(AV_DIR, id + '.bin');
            try { fs.renameSync(tmp, finalPath); } catch (e) { fs.unlink(tmp, () => {}); return bye(500, 'No se pudo guardar el archivo.'); }
            const sha256 = hash.digest('hex');
            const now = Date.now();
            const d = avRead();
            let rec = d.files.find(f => f.id === id);
            if (rec) {
                rec.filename = filename; rec.size = size; rec.sha256 = sha256; rec.updatedAt = now; rec.updatedBy = req.session.nickname; rec.missing = false;
                if (q.name) rec.name = name;
                if (q.version !== undefined) rec.version = avTxt(q.version, 24);
                if (q.description !== undefined) rec.description = avTxt(q.description, 400);
                if (q.status) rec.status = status;
            } else {
                rec = { id, category, name, description: avTxt(q.description, 400), version: avTxt(q.version, 24), filename, size, sha256, status, downloads: 0, uploadedBy: req.session.nickname, uploadedAt: now, updatedAt: now };
                d.files.push(rec);
            }
            const db = readDB();
            if (category !== 'otro') avNotifyOwners(db, req.session.nickname, `${req.session.nickname} ${target ? 'reemplazó' : 'subió'} "${rec.name}" (${AV_CATS[category]}, ${rec.filename}). SHA-256: ${sha256.slice(0, 16)}… Estado: ${AV_STATES[rec.status]}.`);
            avWrite(d); writeDB(db);
            res.json({ success: true, file: avStaffView(rec) });
        });
    });
});

// Cambiar estado / datos (solo metadatos)
app.post('/api/staff/archivos-validos/:id', requireAdmin, (req, res) => {
    const d = avRead();
    const f = d.files.find(x => x.id === req.params.id);
    if (!f) return res.json({ success: false, message: 'Archivo no encontrado.' });
    const b = req.body || {};
    const before = f.status;
    if (b.status !== undefined) { if (!AV_STATES[b.status]) return res.json({ success: false, message: 'Estado inválido.' }); f.status = b.status; }
    if (b.name !== undefined) { const n = avTxt(b.name, 80); if (n.length < 2) return res.json({ success: false, message: 'Nombre demasiado corto.' }); f.name = n; }
    if (b.version !== undefined) f.version = avTxt(b.version, 24);
    if (b.description !== undefined) f.description = avTxt(b.description, 400);
    if (b.category !== undefined) { if (!AV_CATS[b.category]) return res.json({ success: false, message: 'Categoría inválida.' }); f.category = b.category; }
    if (f.status === 'disponible' && !fs.existsSync(avStoredPath(f))) return res.json({ success: false, message: 'El archivo no está en el servidor: volvé a subirlo antes de habilitarlo.' });
    f.updatedAt = Date.now(); f.updatedBy = req.session.nickname;
    if (before !== f.status && f.category !== 'otro') { const db = readDB(); avNotifyOwners(db, req.session.nickname, `${req.session.nickname} cambió "${f.name}" de ${AV_STATES[before]} a ${AV_STATES[f.status]}.`); writeDB(db); }
    avWrite(d);
    res.json({ success: true, file: avStaffView(f) });
});
app.delete('/api/staff/archivos-validos/:id', requireAdmin, (req, res) => {
    const d = avRead();
    const i = d.files.findIndex(x => x.id === req.params.id);
    if (i < 0) return res.json({ success: false, message: 'Archivo no encontrado.' });
    const [f] = d.files.splice(i, 1);
    fs.unlink(avStoredPath(f), () => {});
    if (f.category !== 'otro') { const db = readDB(); avNotifyOwners(db, req.session.nickname, `${req.session.nickname} borró "${f.name}" (${AV_CATS[f.category]}).`); writeDB(db); }
    avWrite(d);
    res.json({ success: true });
});

// ============ MONITORIZACION EN VIVO ============
// Latidos de jugadores (launcher) + servidores de juego reportando.
// Protegido: solo admin/owner (expone IPs/HWIDs).
app.get('/api/monitor/live', requireAdmin, (req, res) => {
    const now = Date.now();
    const db = readDB();

    // Servidores de juego activos (reportan por /api/server/report)
    const servers = Array.from(activeServers.values()).map(s => ({
        id: `${s.ip}:${s.port}`,
        ip: s.ip, port: s.port,
        map: s.map || 'unknown',
        players: s.players || 0,
        maxPlayers: s.max_players || 32,
        anticheat: s.anticheat_status || 'DESCONOCIDO',
        hostname: s.hostname || '',
        secondsSinceReport: Math.round((now - s.last_update) / 1000),
        online: (now - s.last_update) < 120000
    })).sort((a, b) => a.id.localeCompare(b.id));

    const maskIP = ip => {
        ip = String(ip || '');
        if (ip.startsWith('::ffff:')) ip = ip.slice(7);
        const parts = ip.split('.');
        if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
        return ip.length > 6 ? ip.slice(0, 6) + '…' : ip;
    };

    // Jugadores con latidos vivos (launcher conectado)
    const players = [];
    for (const [nickLower, d] of activeProtections.entries()) {
        const secs = Math.round((now - (d.lastSeen || 0)) / 1000);
        if (secs > 25) continue; // solo latidos recientes (si cierra el launcher, cae en ~25s)
        const user = db.users.find(u => u.nickname.toLowerCase() === nickLower);
        const pub = d.pubip || d.ip || '';
        // Servidor donde lo verifico el modulo en los ultimos 30 s
        const playing = playingInfo(nickLower);
        players.push({
            nickname: user ? user.nickname : nickLower,
            role: user ? user.role : 'player',
            verified: d.verified === true,
            coLocated: !!(d.lastMathOk && (now - d.lastMathOk < 90000)),
            ip: normIP(pub) || '—',
            ipMasked: maskIP(pub),
            hwid: d.hwid ? String(d.hwid) : '—',
            hwidMasked: d.hwid ? String(d.hwid).slice(0, 6) + '…' : '—',
            secondsSinceBeat: secs,
            onServer: playing ? playing.addr : null,
            onServerName: playing ? (playing.hostname || (playing.server && playing.server.name) || '') : ''
        });
    }
    players.sort((a, b) => a.secondsSinceBeat - b.secondsSinceBeat);

    res.json({
        success: true,
        now,
        apiHost: req.headers.host || null,
        totals: {
            playersLive: players.length,
            serversOnline: servers.filter(s => s.online).length,
            protections: activeProtections.size
        },
        players, servers
    });
});

// Lectura sin clonar (solo para consultas que no modifican nada).
function peekDB() { const d = peekJsonFile(DB_FILE, getDefaultDB()); return Array.isArray(d.users) ? d : { ...d, users: [] }; }
// Limite generico: max "n" acciones por "windowMs" para una clave.
const genericRate = new Map();
function rateLimitOk(key, n, windowMs) {
    const now = Date.now();
    const arr = (genericRate.get(key) || []).filter(t => now - t < windowMs);
    if (arr.length >= n) { genericRate.set(key, arr); return false; }
    arr.push(now); genericRate.set(key, arr);
    if (genericRate.size > 5000) for (const [k, v] of genericRate) if (!v.length || now - v[v.length - 1] > windowMs) genericRate.delete(k);
    return true;
}
// ============================================================
//  NUMEROS EN VIVO (portada)
// ============================================================
function bumpDailyStat(db, key) {
    if (!db.dailyStats || typeof db.dailyStats !== 'object') db.dailyStats = {};
    const day = todayKey();
    if (!db.dailyStats[day]) db.dailyStats[day] = {};
    db.dailyStats[day][key] = (db.dailyStats[day][key] || 0) + 1;
    const days = Object.keys(db.dailyStats).sort();
    while (days.length > 30) delete db.dailyStats[days.shift()];
}
let liveStatsCache = { at: 0, data: null };
app.get('/api/public/live', (req, res) => {
    if (liveStatsCache.data && Date.now() - liveStatsCache.at < 10000) return res.json(liveStatsCache.data);
    const now = Date.now();
    const db = peekDB();
    const dayStart = Date.parse(todayKey() + 'T03:00:00Z'); // 00:00 en Argentina
    let protectedNow = 0;
    for (const d of activeProtections.values()) if (now - (d.lastSeen || 0) <= 25000) protectedNow++;
    const users = db.users || [];
    const protectedToday = users.filter(u => (u.lastHeartbeat || 0) >= dayStart).length;
    const bansWeek = users.filter(u => u.status === 'banned' && (u.banDate || 0) >= now - 7 * 86400000).length;
    const sessionsToday = ((db.dailyStats || {})[todayKey()] || {}).sessions || 0;
    let serversOnline = 0;
    for (const s of activeServers.values()) if (now - (s.last_update || 0) < 120000) serversOnline++;
    liveStatsCache = { at: now, data: { success: true, protectedNow, protectedToday, sessionsToday, bansWeek, serversOnline, users: users.length, updatedAt: now } };
    res.json(liveStatsCache.data);
});

// ============================================================
//  MERCADO: "BUSCO EQUIPO" / "BUSCO JUGADOR"
//  - Un jugador tiene como maximo 1 aviso de "busco equipo".
//  - Cada equipo tiene como maximo 1 aviso de "busco jugador" (lo publica
//    cualquier miembro). Los avisos vencen a los 30 dias.
// ============================================================
const LFG_FILE = path.join(DATA_DIR, 'lfg.json');
const LFG_TTL = 30 * 86400000;
const LFG_TIMES = ['Mañana', 'Tarde', 'Noche', 'Madrugada', 'Fines de semana'];
const LFG_LEVELS = ['Casual', 'Intermedio', 'Competitivo'];
function readLfg() { const d = makeJsonFile(LFG_FILE, { posts: [] }); if (!Array.isArray(d.posts)) d.posts = []; return d; }
function writeLfg(d) { saveJson(LFG_FILE, d); }
function lfgClean(d) { const now = Date.now(); const before = d.posts.length; d.posts = d.posts.filter(p => p.expiresAt > now); return d.posts.length !== before; }
function lfgView(p, db, teamsAll, viewer) {
    const u = db.users.find(x => x.nickname === p.author);
    const team = p.type === 'team' ? teamsAll.find(t => t.id === p.teamId) : null;
    if (p.type === 'team' && !team) return null;
    if (!u || u.status === 'banned') return null;
    const mine = !!viewer && (p.type === 'player' ? p.author === viewer.nickname : isMemberOf(team, viewer.nickname));
    const out = { id: p.id, type: p.type, roles: p.roles, maps: p.maps, times: p.times, level: p.level, side: p.side || '', notes: p.notes, createdAt: p.createdAt, updatedAt: p.updatedAt, expiresAt: p.expiresAt, mine,
        author: { nickname: u.nickname, avatar: avatarOf(u), color: getEffectiveColor(u), cx: getCx(u), playtime: u.totalPlaytime || 0, achievements: (u.achievements || []).length, steam: !!u.steamId, favorites: u.favorites || null } };
    if (team) out.team = { id: team.id, name: team.name, tag: team.tag, color: team.color, logo: team.logo || null, owner: team.owner, members: (team.members || []).length };
    if (viewer && p.type === 'player') {
        // equipos del que mira que podrian invitarlo (solo el dueno invita)
        out.canInvite = teamsAll.filter(t => t.owner === viewer.nickname && !(t.members || []).includes(p.author) && !(t.invites || []).includes(p.author)).map(t => ({ id: t.id, name: t.name, tag: t.tag }));
    }
    return out;
}
function lfgSanitize(body) {
    const roles = Array.isArray(body.roles) ? [...new Set(body.roles.filter(r => CS_ROLES.includes(r)))].slice(0, 3) : [];
    const maps = Array.isArray(body.maps) ? [...new Set(body.maps.filter(m => CS_MAPS.includes(m)))].slice(0, 5) : [];
    const times = Array.isArray(body.times) ? [...new Set(body.times.filter(t => LFG_TIMES.includes(t)))] : [];
    const level = LFG_LEVELS.includes(body.level) ? body.level : '';
    const side = ['CT', 'TT', 'Ambos'].includes(body.side) ? body.side : '';
    const notes = cleanText(body.notes, 400);
    if (!roles.length) return { error: "Elegí al menos un rol." };
    if (!level) return { error: "Elegí el nivel." };
    if (!times.length) return { error: "Elegí al menos un horario." };
    return { roles, maps, times, level, side, notes };
}
app.get('/api/lfg', (req, res) => {
    const viewer = getUserFromToken(req);
    const data = readLfg();
    if (lfgClean(data)) writeLfg(data);
    const db = peekDB();
    const teamsAll = readTeams().teams;
    const posts = data.posts.slice().sort((a, b) => b.updatedAt - a.updatedAt).map(p => lfgView(p, db, teamsAll, viewer)).filter(Boolean);
    res.json({ success: true, posts, myTeams: viewer ? teamsOfMember(teamsAll, viewer.nickname).map(t => ({ id: t.id, name: t.name, tag: t.tag })) : [],
        me: viewer ? { nickname: viewer.nickname, favorites: (db.users.find(u => u.nickname === viewer.nickname) || {}).favorites || null } : null,
        options: { roles: CS_ROLES, maps: CS_MAPS, times: LFG_TIMES, levels: LFG_LEVELS } });
});
app.post('/api/lfg', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión para publicar." });
    if (!rateLimitOk('lfg:' + session.nickname, 6, 3600000)) return res.json({ success: false, message: "Publicaste muchos avisos. Probá más tarde." });
    const type = req.body.type === 'team' ? 'team' : 'player';
    const clean = lfgSanitize(req.body);
    if (clean.error) return res.json({ success: false, message: clean.error });
    const data = readLfg(); lfgClean(data);
    const now = Date.now();
    let teamId = null;
    if (type === 'team') {
        const team = readTeams().teams.find(t => t.id === req.body.teamId);
        if (!team || !isMemberOf(team, session.nickname)) return res.json({ success: false, message: "Elegí uno de tus equipos." });
        teamId = team.id;
    } else {
        const inTeams = teamsOfMember(readTeams().teams, session.nickname).length;
        if (inTeams >= 3) return res.json({ success: false, message: "Ya estás en 3 equipos." });
    }
    // un aviso por jugador / por equipo: si existe, se actualiza
    let post = data.posts.find(p => p.type === type && (type === 'team' ? p.teamId === teamId : p.author === session.nickname));
    if (post) Object.assign(post, clean, { author: session.nickname, updatedAt: now, expiresAt: now + LFG_TTL });
    else { post = { id: crypto.randomBytes(6).toString('hex'), type, teamId, author: session.nickname, ...clean, createdAt: now, updatedAt: now, expiresAt: now + LFG_TTL }; data.posts.push(post); }
    writeLfg(data);
    res.json({ success: true, id: post.id });
});
app.delete('/api/lfg/:id', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    const data = readLfg();
    const post = data.posts.find(p => p.id === req.params.id);
    if (!post) return res.json({ success: false, message: "El aviso ya no existe." });
    const isStaff = session.role === 'admin' || session.role === 'owner';
    const team = post.type === 'team' ? readTeams().teams.find(t => t.id === post.teamId) : null;
    const own = post.type === 'player' ? post.author === session.nickname : isMemberOf(team, session.nickname);
    if (!own && !isStaff) return res.json({ success: false, message: "No podés borrar este aviso." });
    data.posts = data.posts.filter(p => p.id !== post.id);
    writeLfg(data);
    res.json({ success: true });
});
// "Me interesa": avisa por notificacion al jugador o a los miembros del equipo.
app.post('/api/lfg/:id/interest', (req, res) => {
    const session = getUserFromToken(req);
    if (!session) return res.json({ success: false, message: "Iniciá sesión." });
    if (!rateLimitOk('lfgint:' + session.nickname, 20, 3600000)) return res.json({ success: false, message: "Esperá un rato." });
    const data = readLfg();
    const post = data.posts.find(p => p.id === req.params.id && p.expiresAt > Date.now());
    if (!post) return res.json({ success: false, message: "El aviso ya no existe." });
    if (!Array.isArray(post.interested)) post.interested = [];
    if (post.interested.includes(session.nickname)) return res.json({ success: false, message: "Ya avisaste que te interesa." });
    const db = readDB();
    if (post.type === 'player') {
        if (post.author === session.nickname) return res.json({ success: false, message: "Es tu propio aviso." });
        createNotification(db, post.author, "🤝 Interés en tu aviso", `${session.nickname} vio tu aviso de "Busco equipo" y le interesa. Escribile por mensajes.`, "info");
    } else {
        const team = readTeams().teams.find(t => t.id === post.teamId);
        if (!team) return res.json({ success: false, message: "El equipo ya no existe." });
        if (isMemberOf(team, session.nickname)) return res.json({ success: false, message: "Ya sos parte de este equipo." });
        notifyTeam(db, team, "🙋 Quieren sumarse", `${session.nickname} quiere jugar en ${team.name} (vio su aviso en el Mercado).`, "info");
    }
    post.interested.push(session.nickname);
    writeDB(db); writeLfg(data);
    res.json({ success: true });
});
app.get('/mercado', (req, res) => { sendPage(res, 'mercado.html', pageMeta('mercado')); });
app.get('/cs16', (req, res) => { sendPage(res, 'cs16.html', pageMeta('cs16')); });
app.get('/apoyar', (req, res) => { sendPage(res, 'apoyar.html', pageMeta('apoyar')); });
app.get('/api/public/cs16', (req, res) => {
    const url = String(CS16_DOWNLOAD.url || '').trim();
    const ok = /^https:\/\//i.test(url) || /^\/[A-Za-z0-9._\/-]+\.(zip|exe)$/.test(url);
    res.json({ success: true, available: ok, url: ok ? url : null, version: CS16_DOWNLOAD.version || '', size: CS16_DOWNLOAD.size || '', sha256: /^[a-f0-9]{64}$/i.test(CS16_DOWNLOAD.sha256 || '') ? CS16_DOWNLOAD.sha256.toLowerCase() : '' });
});

// ============================================================
//  VISTAS PREVIAS AL COMPARTIR (Open Graph)
//  WhatsApp, Discord, Telegram, X, Facebook leen las etiquetas <meta og:*>
//  del HTML y muestran una tarjeta con imagen. Se inyectan en el servidor
//  (los bots no ejecutan JS) y la imagen se genera al vuelo con "sharp".
//  Si sharp no esta instalado se usa /og-default.png.
// ============================================================
const SITE_URL = (process.env.SITE_URL || 'https://forjarex.com').replace(/\/+$/, '');
let sharpLib = null;
try { sharpLib = (await import('sharp')).default; console.log('✅ sharp cargado: vistas previas al compartir activadas'); }
catch (e) { console.log('ℹ️  sharp no instalado: las vistas previas usan og-default.png (npm install sharp)\n    motivo: ' + String(e && e.message || e).split('\n').slice(0, 3).join(' | ')); }
const htmlCache = new Map();
function readHtml(file) {
    const p = path.join(PUBLIC_DIR, file);
    const st = fs.statSync(p);
    const c = htmlCache.get(p);
    if (c && c.mtime === st.mtimeMs) return c.html;
    const html = fs.readFileSync(p, 'utf8');
    htmlCache.set(p, { mtime: st.mtimeMs, html });
    return html;
}
const attr = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function sendPage(res, file, meta) {
    let html;
    try { html = readHtml(file); } catch (e) { return res.status(404).send('No encontrado'); }
    if (meta) {
        const img = meta.image || (sharpLib ? SITE_URL + '/api/og/site' : SITE_URL + '/og-default.png');
        const url = SITE_URL + (meta.path || '/');
        const tags = [
            `<meta property="og:site_name" content="FORJAREX">`, `<meta property="og:type" content="${meta.type || 'website'}">`, `<meta property="og:locale" content="es_AR">`,
            `<meta property="og:title" content="${attr(meta.title)}">`, `<meta property="og:description" content="${attr(meta.desc)}">`, `<meta property="og:url" content="${attr(url)}">`,
            `<meta property="og:image" content="${attr(img)}">`, `<meta property="og:image:secure_url" content="${attr(img)}">`, `<meta property="og:image:type" content="${/\/api\/og\//.test(img) ? 'image/jpeg' : 'image/png'}">`, `<meta property="og:image:width" content="1200">`, `<meta property="og:image:height" content="630">`, `<meta property="og:image:alt" content="${attr(meta.title)}">`,
            `<meta name="twitter:card" content="summary_large_image">`, `<meta name="twitter:title" content="${attr(meta.title)}">`, `<meta name="twitter:description" content="${attr(meta.desc)}">`, `<meta name="twitter:image" content="${attr(img)}">`,
            `<meta name="theme-color" content="${/^#[0-9a-f]{6}$/i.test(meta.color || '') ? meta.color : '#3d7bff'}">`, `<link rel="canonical" href="${attr(url)}">`
        ].join('\n');
        html = html.replace(/<meta property="og:[^>]*>\s*/g, '').replace(/<meta name="twitter:[^>]*>\s*/g, '');
        if (/<title>[\s\S]*?<\/title>/.test(html)) html = html.replace(/<title>[\s\S]*?<\/title>/, `<title>${attr(meta.title)}</title>`);
        if (/<meta name="description"[^>]*>/.test(html)) html = html.replace(/<meta name="description"[^>]*>/, `<meta name="description" content="${attr(meta.desc)}">`);
        else html = html.replace('</title>', `</title>\n<meta name="description" content="${attr(meta.desc)}">`);
        html = html.replace('</head>', tags + '\n</head>');
    }
    res.set('Content-Type', 'text/html; charset=utf-8').send(html);
}
const STATIC_META = {
    apoyar: { path: '/apoyar', title: 'Apoyá a FORJAREX', desc: 'FORJAREX es gratis. Si querés ayudar a pagar los servidores, podés donar con Mercado Pago y recibís la insignia de Donador.' },
    home: { path: '/', title: 'FORJAREX — Anti-cheat para Counter-Strike 1.6', desc: 'Launcher anti-cheat, plugin de servidor y comunidad para CS 1.6: equipos, scrims, torneos, rankings y foro. Jugá limpio.' },
    foro: { path: '/foro', title: 'Foro — FORJAREX', desc: 'La comunidad de CS 1.6 de FORJAREX: soporte, sugerencias, anuncios y charla general.' },
    equipos: { path: '/equipos', title: 'Equipos — FORJAREX', desc: 'Escuadras de Counter-Strike 1.6 de la comunidad FORJAREX.' },
    servidores: { path: '/servidores', title: 'Servidores protegidos — FORJAREX', desc: 'Servidores de CS 1.6 protegidos con el anti-cheat FORJAREX.' },
    torneos: { path: '/torneos', title: 'Torneos — FORJAREX', desc: 'Torneos de Counter-Strike 1.6 con llaves en vivo, apuestas con ForjCoins y premios.' },
    scrims: { path: '/scrims', title: 'Scrims: buscá rival — FORJAREX', desc: 'Publicá cuándo quiere jugar tu equipo, recibí postulaciones y elegí rival.' },
    rankings: { path: '/rankings', title: 'Rankings — FORJAREX', desc: 'Los jugadores y equipos que más se destacan en FORJAREX.' },
    guia: { path: '/guia', title: 'Guía completa — FORJAREX', desc: 'Cómo funciona FORJAREX: launcher anti-cheat, stats, nivel, ELO, temporada, ForjCoins, cajas, equipos, scrims, torneos, foro y soporte.' },
    soporte: { path: '/soporte', title: 'Soporte — FORJAREX', desc: 'Abrí un ticket de ayuda: launcher, cuenta, servidores, stats o ForjCoins. El staff te responde por chat.' },
    jugadores: { path: '/jugadores', title: 'Buscar jugadores — FORJAREX', desc: 'Encontrá a cualquier jugador de la comunidad FORJAREX: nivel, equipo, kills y perfil.' },
    mercado: { path: '/mercado', title: 'Mercado: busco equipo / busco jugador — FORJAREX', desc: 'Jugadores que buscan equipo y equipos que buscan jugadores de CS 1.6. Encontrá tu lugar.' },
    archivos: { path: '/archivos-validos', title: 'Archivos válidos — FORJAREX', desc: 'Descargas oficiales de FORJAREX: launcher anti-cheat, módulo para servidores y otros archivos verificados por el staff.' },
    productos: { path: '/productos', title: 'Descargas — FORJAREX', desc: 'Descargá el launcher anti-cheat y el plugin de servidor de FORJAREX para CS 1.6.' },
    reportar: { path: '/reportar', title: 'Reportar jugador — FORJAREX', desc: 'Reportá a un jugador sospechoso de usar trampas. Lo revisa el staff.' },
    envivo: { path: '/en-vivo', title: 'Servidores en vivo — FORJAREX Anti-Cheat', desc: 'Servidores de Counter-Strike 1.6 funcionando ahora con el anti-cheat FORJAREX: mapa, jugadores, slots y quiénes juegan protegidos.' },
    cs16: { path: '/cs16', title: 'CS 1.6 de FORJAREX (No-Steam) — Descarga', desc: 'Si jugás CS 1.6 No-Steam, descargá el Counter-Strike de FORJAREX: sus archivos están registrados y evitás falsos positivos del anti-cheat.' },
    desban: { path: '/desban', title: 'Pedido de desbaneo — FORJAREX', desc: 'Si fuiste sancionado podés pedir la revisión de tu caso.' }
};
function pageMeta(key) { return STATIC_META[key]; }
const ROLE_NAME = { owner: 'Desarrollador', admin: 'Staff', player: 'Jugador' };
const fmtHours = s => { const h = Math.floor((s || 0) / 3600); return h >= 1 ? h + ' h' : Math.floor((s || 0) / 60) + ' min'; };
function ogVersion(...parts) { return crypto.createHash('md5').update(parts.join('|')).digest('hex').slice(0, 8); }
function metaFor(kind, id) {
    try {
        if (kind === 'perfil') {
            const db = peekDB();
            const u = db.users.find(x => x.nickname.toLowerCase() === String(id).toLowerCase());
            if (!u) return null;
            const team = readTeams().teams.find(t => (t.members || []).includes(u.nickname));
            const ach = (u.achievements || []).length;
            const sv = statsView(u);
            const combate = sv ? ` · ${sv.kills} kills · K/D ${Number(sv.kd).toFixed(2)} · ${sv.hsPct}% HS${sv.weapons && sv.weapons[0] ? ' · arma favorita: ' + (OG_WNAME[sv.weapons[0].weapon] || sv.weapons[0].weapon) : ''}` : '';
            const desc = u.status === 'banned' ? `${u.nickname} está sancionado en FORJAREX.` : `${ROLE_NAME[u.role] || 'Jugador'}${team ? ' de ' + team.name + ' [' + team.tag + ']' : ''}${combate} · ${fmtHours(u.totalPlaytime)} jugadas · ${ach} logros. Mirá su perfil en FORJAREX.`;
            const st = u.stats || {};
            return { path: '/perfil/' + encodeURIComponent(u.nickname), title: `${u.nickname} — Perfil en FORJAREX`, desc, color: getEffectiveColor(u), type: 'profile',
                image: SITE_URL + '/api/og/perfil/' + encodeURIComponent(u.nickname) + '?v=' + ogVersion('p2', u.avatar ? u.avatar.length : 'op' + defaultAvatarIndex(u), u.totalPlaytime, ach, (u.followers || []).length, JSON.stringify(u.equipped || {}), u.status, u.role,
                    team ? [team.id, team.name, team.tag, team.color, team.logo ? team.logo.length : 0].join(',') : '', st.kills, st.deaths, st.hs, JSON.stringify(st.weapons || {}), u.xpBonus || 0, Math.floor((u.serverPlaytime || 0) / 600)) };
        }
        if (kind === 'equipo') {
            const t = readTeams().teams.find(x => x.id === id); if (!t) return null;
            const wins = readTournaments().tournaments.filter(x => x.winner === t.id).length;
            return { path: '/equipo/' + t.id, title: `${t.name} [${t.tag}] — Equipo en FORJAREX`, color: t.color,
                desc: `${(t.members || []).length} miembros · ${(t.followers || []).length} seguidores${wins ? ` · ${wins} torneo${wins > 1 ? 's' : ''} ganado${wins > 1 ? 's' : ''}` : ''}. Equipo de CS 1.6 de la comunidad FORJAREX.`,
                image: SITE_URL + '/api/og/equipo/' + t.id + '?v=' + ogVersion(t.name, t.logo ? t.logo.length : 0, (t.members || []).length, (t.followers || []).length, wins, t.color) };
        }
        if (kind === 'servidor') {
            const s = readServers().servers.find(x => x.id === id); if (!s) return null;
            return { path: '/servidor/' + s.id, title: `${s.name} — Servidor protegido FORJAREX`, color: s.color,
                desc: `${s.ip}:${s.port} · ${(s.followers || []).length} seguidores. ${s.description ? cleanText(s.description, 140) : 'Servidor de CS 1.6 protegido con el anti-cheat FORJAREX.'}`,
                image: SITE_URL + '/api/og/servidor/' + s.id + '?v=' + ogVersion(s.name, s.logo ? s.logo.length : 0, (s.followers || []).length, s.description, s.color) };
        }
        if (kind === 'torneo') {
            const t = readTournaments().tournaments.find(x => x.id === id); if (!t) return null;
            const teams = readTeams().teams;
            const win = t.winner ? teams.find(x => x.id === t.winner) : null;
            const st = { open: 'Inscripciones abiertas', started: 'En juego', finished: 'Finalizado' }[t.status] || 'Torneo';
            return { path: '/torneo/' + t.id, title: `${t.name} — Torneo de CS 1.6 en FORJAREX`, color: '#f5c542',
                desc: `${st} · ${(t.teams || []).length}/${t.maxTeams || '?'} equipos · ${t.format || ''}${win ? ` · Campeón: ${win.name}` : ''}. Seguí las llaves en vivo.`,
                image: SITE_URL + '/api/og/torneo/' + t.id + '?v=' + ogVersion(t.status, (t.teams || []).length, t.winner, t.name) };
        }
        if (kind === 'foro') {
            const th = (readForum().threads || []).find(x => x.id === id); if (!th) return null;
            const body = cleanText(String(th.content || '').replace(/\s+/g, ' '), 160);
            return { path: '/foro/' + th.id, title: `${th.title} — Foro FORJAREX`, type: 'article',
                desc: `${th.author} · ${(th.replies || []).length} respuestas. ${body}`,
                image: SITE_URL + '/api/og/foro/' + th.id + '?v=' + ogVersion(th.title, (th.replies || []).length, (th.likes || []).length) };
        }
    } catch (e) { console.error('meta', e.message); }
    return null;
}
// ---------- imagen 1200x630 ----------
const ogEsc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/[\u{1F000}-\u{1FFFF}\u{2600}-\u{27BF}️]/gu, '').trim();
function ogWrap(text, maxChars, maxLines) {
    const words = String(text || '').split(/\s+/).filter(Boolean); const lines = []; let cur = '';
    for (const w of words) {
        if ((cur + ' ' + w).trim().length <= maxChars) cur = (cur + ' ' + w).trim();
        else { if (cur) lines.push(cur); cur = w.length > maxChars ? w.slice(0, maxChars - 1) + '…' : w; }
        if (lines.length === maxLines) break;
    }
    if (lines.length < maxLines && cur) lines.push(cur);
    if (lines.length === maxLines && words.join(' ').length > lines.join(' ').length + 1) lines[maxLines - 1] = lines[maxLines - 1].replace(/.{0,2}$/, '') + '…';
    return lines;
}
const FRAME_COLORS = { 'frame-neon-blue': '#3d7bff', 'frame-neon-pink': '#ff4fd8', 'frame-ice': '#9fe8ff', 'frame-gold': '#f5c542', 'frame-fire': '#ff6a2a', 'frame-aura': '#b67dff', 'frame-toxic': '#39ff7a', 'frame-electric': '#7df9ff' };
async function ogAvatar(dataUrl) {
    const m = /^data:image\/[a-z0-9.+-]+;base64,(.+)$/i.exec(String(dataUrl || ''));
    if (!m || !sharpLib) return null;
    try { const buf = await sharpLib(Buffer.from(m[1], 'base64')).resize(240, 240, { fit: 'cover' }).png().toBuffer(); return 'data:image/png;base64,' + buf.toString('base64'); }
    catch (e) { return null; }
}
function ogSvg(o) {
    const c = /^#[0-9a-f]{6}$/i.test(o.color || '') ? o.color : '#3d7bff';
    const ring = /^#[0-9a-f]{6}$/i.test(o.ring || '') ? o.ring : c;
    const F = "Inter, 'DejaVu Sans', 'Liberation Sans', Arial, sans-serif";
    const hasAv = o.avatar !== undefined;
    const tx = hasAv ? 400 : 80;
    const titleLines = ogWrap(ogEsc(o.title), hasAv ? (o.title.length > 16 ? 18 : 16) : 34, o.titleLines || 2);
    const tSize = hasAv ? (titleLines.length > 1 || o.title.length > 12 ? 62 : 82) : (titleLines.length > 2 ? 52 : 62);
    let y = hasAv ? (titleLines.length > 1 ? 225 : 250) : 205;
    let out = '';
    titleLines.forEach((l, i) => { out += `<text x="${tx}" y="${y + i * (tSize * 1.12)}" font-family="${F}" font-weight="800" font-size="${tSize}" fill="#ffffff">${l}</text>`; });
    y += (titleLines.length - 1) * tSize * 1.12 + 52;
    if (o.sub) { out += `<text x="${tx}" y="${y}" font-family="${F}" font-weight="500" font-size="30" fill="#aab4c8">${ogEsc(o.sub).slice(0, 52)}</text>`; y += 30; }
    if (o.excerpt) { ogWrap(ogEsc(o.excerpt), 62, 2).forEach((l, i) => { out += `<text x="${tx}" y="${y + 20 + i * 38}" font-family="${F}" font-size="28" fill="#8c97ab">${l}</text>`; }); }
    // fichas de estadisticas
    let sx = tx; const sy = 448;
    (o.stats || []).slice(0, 4).forEach(s => {
        const v = ogEsc(s.v), l = ogEsc(s.l).toUpperCase();
        const w = Math.max(v.length * 25, l.length * 11.5) + 44;
        if (sx + w > 1140) return;
        out += `<rect x="${sx}" y="${sy}" width="${w}" height="96" rx="18" fill="#ffffff" fill-opacity="0.045" stroke="#ffffff" stroke-opacity="0.09"/>`;
        out += `<text x="${sx + 22}" y="${sy + 50}" font-family="${F}" font-weight="800" font-size="40" fill="${s.c || '#ffffff'}">${v}</text>`;
        out += `<text x="${sx + 22}" y="${sy + 78}" font-family="${F}" font-weight="600" font-size="17" letter-spacing="1.5" fill="#8c97ab">${l}</text>`;
        sx += w + 16;
    });
    let av = '';
    if (hasAv) {
        av += `<rect x="80" y="150" width="270" height="270" rx="44" fill="${ring}" fill-opacity="0.18" stroke="${ring}" stroke-width="6"/>`;
        av += `<clipPath id="avc"><rect x="95" y="165" width="240" height="240" rx="34"/></clipPath>`;
        if (o.avatar) av += `<image x="95" y="165" width="240" height="240" href="${o.avatar}" clip-path="url(#avc)" preserveAspectRatio="xMidYMid slice"/>`;
        else av += `<rect x="95" y="165" width="240" height="240" rx="34" fill="${c}"/><text x="215" y="320" text-anchor="middle" font-family="${F}" font-weight="800" font-size="120" fill="#04101f">${ogEsc((o.initial || o.title || '?')[0].toUpperCase())}</text>`;
    }
    const pill = ogEsc(o.kind || '').toUpperCase();
    const pw = pill.length * 13 + 40;
    const flag = o.flag ? `<rect x="${1120 - (ogEsc(o.flag.t).length * 13 + 40)}" y="56" width="${ogEsc(o.flag.t).length * 13 + 40}" height="44" rx="12" fill="${o.flag.c}"/><text x="${1120 - (ogEsc(o.flag.t).length * 13 + 40) / 2}" y="85" text-anchor="middle" font-family="${F}" font-weight="800" font-size="19" letter-spacing="1.5" fill="#06101d">${ogEsc(o.flag.t).toUpperCase()}</text>` : '';
    return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
<defs>
<radialGradient id="g1" cx="0.92" cy="0.05" r="0.75"><stop offset="0" stop-color="${c}" stop-opacity="0.42"/><stop offset="1" stop-color="${c}" stop-opacity="0"/></radialGradient>
<radialGradient id="g2" cx="0.05" cy="1" r="0.6"><stop offset="0" stop-color="#2be0ff" stop-opacity="0.12"/><stop offset="1" stop-color="#2be0ff" stop-opacity="0"/></radialGradient>
<pattern id="grid" width="48" height="48" patternUnits="userSpaceOnUse"><path d="M48 0H0V48" fill="none" stroke="#ffffff" stroke-opacity="0.035" stroke-width="1"/></pattern>
<linearGradient id="bar" x1="0" x2="1"><stop offset="0" stop-color="${c}"/><stop offset="1" stop-color="#2be0ff"/></linearGradient>
</defs>
<rect width="1200" height="630" fill="#07090f"/><rect width="1200" height="630" fill="url(#grid)"/><rect width="1200" height="630" fill="url(#g1)"/><rect width="1200" height="630" fill="url(#g2)"/>
<text x="80" y="88" font-family="${F}" font-weight="800" font-size="34" letter-spacing="5" fill="#ffffff">FORJAREX<tspan fill="#2be0ff">.</tspan></text>
${pill ? `<rect x="322" y="58" width="${pw}" height="40" rx="11" fill="${c}" fill-opacity="0.2" stroke="${c}" stroke-opacity="0.7"/><text x="${322 + pw / 2}" y="85" text-anchor="middle" font-family="${F}" font-weight="700" font-size="18" letter-spacing="2" fill="#ffffff">${pill}</text>` : ''}
${flag}${av}${out}
<text x="80" y="592" font-family="${F}" font-weight="600" font-size="22" fill="#6d788c">${ogEsc(o.url || 'forjarex.com')}</text>
<text x="1120" y="592" text-anchor="end" font-family="${F}" font-weight="600" font-size="22" fill="#6d788c">Anti-cheat · Counter-Strike 1.6</text>
<rect x="0" y="622" width="1200" height="8" fill="url(#bar)"/>
</svg>`;
}

// ---------- tarjeta de PERFIL para compartir (WhatsApp, Discord, etc.) ----------
// Iconos de armas (los mismos de perfil.html). viewBox 0 0 64 24.
const OG_WICON = (() => {
const R = (x, y, w, h, rx) => `<rect x="${x}" y="${y}" width="${w}" height="${h}"${rx ? ` rx="${rx}"` : ''}/>`;
const P = pts => `<polygon points="${pts}"/>`;
const D = d => `<path d="${d}"/>`;
const GRIP = (x) => P(`${x},12 ${x + 4},12 ${x + 2.5},18.5 ${x - 1.5},18.5`);
const GUARD = (x) => `<path d="M${x} 12v3.2h4.2V12" fill="none" stroke="currentColor" stroke-width="1"/>`;
const WICON = {
  ak47: P('2,8 20,7.5 20,12 5,15.5 2,15.5') + R(20, 7, 20, 5, .6) + R(40, 7.4, 10, 4, 1) + R(40, 5.6, 12, 1.4) +
        R(50, 8.4, 12, 1.6) + R(58, 6.2, 1.4, 2.2) + D('M30 12h5q1 6 4.5 10l-4.6 1.4Q31.3 18 30 12z') + GRIP(23.5) + GUARD(27.5),
  m4a1: R(2, 7.6, 4, 6.6, 1) + R(6, 9, 14, 2.6) + R(20, 7, 18, 5, .5) + R(22, 4, 12, 1.8, .6) + R(23, 4, 1.6, 3.2) + R(32.4, 4, 1.6, 3.2) +
        R(38, 7.2, 12, 4.4, .8) + R(50, 8.5, 9, 1.5) + P('49.5,8.6 51.5,4.6 53,8.6') + R(59, 8, 3.4, 2.5) +
        P('31,12 35,12 36.2,20 32.2,20.4') + GRIP(23) + GUARD(27),
  awp: D('M2 9L22 7.6V13h-7q-2 4-6.5 4H2z') + R(22, 8, 14, 4, .6) + R(24, 3.2, 16, 3.4, 1.6) + R(21.6, 2.4, 3.2, 5) + R(38.4, 1.8, 4.2, 6.2, .8) +
       R(29, 6.4, 4, 1.8) + R(36, 8.7, 24, 2) + R(59, 7.9, 4, 3.6, .6) + R(29.5, 12, 4, 4) + R(33, 6.2, 3.6, 1.2),
  scout: P('2,10.4 22,8.8 22,12 11,13 2,15.6') + R(22, 8.5, 10, 3.2, .5) + R(23.5, 4.8, 12, 2.4, 1.2) + R(22.2, 4.2, 2.6, 3.6) + R(34.2, 3.8, 3, 4.4, .6) +
         R(32, 9.2, 28, 1.3) + R(27, 11.6, 3, 3) + R(30.5, 7.4, 3, 1),
  deagle: R(20, 5.6, 32, 6.4, 1) + R(48.8, 4.6, 1.6, 1.2) + R(22, 12, 16, 2) + P('22.5,12 30,12 28,22.5 19.2,22.5') + GUARD(30) + R(18.6, 4.6, 2.4, 3) +
          R(24, 7, 22, .9),
  usp: R(18, 7, 22, 5, .8) + R(40, 7.6, 17, 3.8, 1.8) + R(18, 12, 14, 1.6) + P('19,12 25.5,12 24.2,21.5 17,21.5') + GUARD(26.5) + R(36.5, 6.2, 1.4, .9),
  glock: R(20, 7, 22, 5) + R(40.6, 6.2, 1.2, .9) + R(20, 12, 15, 1.8) + P('21,12 28,12 26.4,21.5 19,21.5') + GUARD(28.8) + R(21.8, 6.2, 1.2, .9),
  p228: P('20,7 41,7 42,8 42,12 20,12') + R(20, 12, 13, 1.6) + D('M21 12h6.5l-.9 4.5q-.4 3 .2 5H18.8q-.6-2.6.6-5z') + GUARD(27.5) + R(18.8, 6, 2, 2.6),
  fiveseven: R(17, 7.4, 26, 4.4, .6) + R(17, 11.8, 16, 1.6) + P('18.4,11.8 25.4,11.8 24.6,22.2 17.2,22.2') + GUARD(26) + R(41, 6.6, 1.2, .9),
  elites: `<g opacity=".55" transform="translate(17,-5.4)">${R(14, 9, 18, 4.6, .6) + R(14, 13.6, 10, 1.4) + P('15,13.6 21.6,13.6 20.2,22.4 13.4,22.4') + GUARD(22.2).replace('M22.2 12', 'M22.2 13.6') + R(30.6, 8.2, 1.2, .9)}</g>` +
          R(14, 9, 18, 4.6, .6) + R(14, 13.6, 10, 1.4) + P('15,13.6 21.6,13.6 20.2,22.4 13.4,22.4') + GUARD(22.2).replace('M22.2 12', 'M22.2 13.6') + R(30.6, 8.2, 1.2, .9),
  m3: P('2,9 20,7.8 20,12 5,15.6 2,15.6') + R(20, 7, 12, 5, .6) + R(32, 7.4, 28, 1.9) + R(32, 9.9, 22, 2) + R(38, 9.2, 11, 3.6, 1.2) +
      R(59, 6.4, 1.2, 1.2) + GRIP(22.5) + GUARD(26.5),
  xm1014: R(2, 7.6, 4, 6.8, 1) + R(6, 9, 14, 2.4) + R(20, 6.8, 15, 5.2, .6) + R(35, 7.4, 26, 1.9) + R(35, 9.9, 20, 2.1) +
          R(36, 9.4, 8, 3.2, .8) + R(33, 5.4, 2, 1.6) + GRIP(23) + GUARD(27),
  mp5: R(3.6, 7.6, 2.2, 7) + R(5.8, 8.2, 14.2, 1.2) + R(5.8, 12, 14.2, 1.2) + R(20, 7, 18, 5, 1) + R(38, 7.2, 8, 5.4, 2.2) +
       R(46, 8.8, 7, 1.6) + R(22, 5.2, 3.2, 1.8) + R(42, 5.6, 2.4, 1.6) + D('M28.4 12h3.4q.8 5.2 3 8.6l-3.2 1.1q-2.4-4.2-3.2-9.7z') + GRIP(22.5),
  p90: D('M4 8.4Q4 6 8 6h36l6 2.4V13H40l-3.4 5.4h-8L26.4 13h-8l-3.8 4.6H6.8Q4 17.6 4 14z') + R(11, 3.4, 30, 2.4, 1) + R(50, 9, 8, 1.6) +
       `<circle cx="22" cy="10.4" r="1.8" fill="#0e1420"/>`,
  ump45: R(2, 7.6, 2.6, 7.6) + R(4.6, 7.6, 15.4, 1.8) + R(4.6, 13.4, 9, 1.8) + R(20, 7, 20, 5, .6) + R(40, 8.4, 9, 2.2) +
         P('30,12 34,12 34.6,21.4 30.6,21.4') + R(36, 6, 2.4, 1) + GRIP(23) + GUARD(26.6),
  tmp: R(18, 7, 20, 5, 1.2) + R(38, 8.4, 9, 2.2, .4) + P('24,12 28.4,12 28.4,21.6 24,21.6') + R(34, 12, 3, 6.4, 1) +
       R(20, 5.6, 2.4, 1.4) + GUARD(28.4),
  mac10: R(20, 6, 16, 7, .6) + R(36, 8, 6, 2.6) + R(24, 13, 4.6, 9.4, .4) + R(17.6, 6.4, 2.4, 3) + R(8, 8, 12, 1.6) + R(8, 8, 1.6, 4.6) +
         GUARD(28.6),
  famas: P('2,8.4 40,8 40,13 30.2,13 28.4,18.4 24,18.4 22.4,13 5,13 2,15.4') + R(12, 3.8, 28, 1.6, .6) + R(13, 3.8, 2, 4.4) + R(38, 3.8, 2, 4.4) +
         R(40, 9, 16, 1.6) + R(12, 13, 4.2, 6.4) + R(54, 7.4, 1.2, 1.6),
  galil: R(2, 7.6, 2.2, 7) + R(4.2, 7.6, 15.8, 1.6) + R(4.2, 12.8, 15.8, 1.6) + R(20, 7, 18, 5, .6) + R(38, 7.4, 10, 4.2, .8) +
         R(48, 8.6, 12, 1.6) + R(57, 6.4, 1.3, 2.2) + D('M29 12h4.6q1.4 5.6 5.4 9.4l-4.4 1.6Q30.4 18.4 29 12z') + GRIP(23) + GUARD(27),
  aug: D('M2 9.2Q2 7 6 7h30.6l3.4 2V13H28.6l-1.8 5.4h-4.2L22 13H8.4Q2 13 2 10.4z') + R(21.6, 3, 15, 3, 1.5) + R(22, 6, 3, 1) + R(33, 6, 3, 1) +
       R(40, 9, 18, 1.6) + R(34, 13, 3, 6.4, 1) + R(11, 13, 4.2, 6.4),
  sg552: P('2,8 20,8 20,10.6 7,12 7,14.6 2,14.6') + R(20, 7, 16, 5, .6) + R(22, 4, 10, 2.4, 1.2) + R(25.6, 6.2, 2.4, 1) +
         R(36, 7.4, 10, 4.2, .8) + R(46, 8.6, 10, 1.6) + P('30,12 34,12 35.6,20.4 31.6,20.8') + GRIP(23) + GUARD(26.4),
  sg550: P('2,8 22,7.6 22,12 14,12 10.4,16 2,16') + R(22, 7, 14, 5, .6) + R(24, 3, 14, 3, 1.5) + R(22.6, 2.4, 3, 4.2) + R(36.4, 2.2, 3.6, 4.6, .6) +
         R(36, 7.4, 10, 4.2, .8) + R(46, 8.6, 14, 1.6) + P('29,12 33,12 34,19 30,19.4') + P('44,11.4 45.2,11.4 48.6,20 47.4,20') +
         P('44,11.4 45.2,11.4 42.4,20 41.2,20') + GRIP(23),
  g3sg1: P('2,7.2 20,7.6 20,12 5,16 2,16') + R(20, 7, 16, 5, .6) + R(22, 2.6, 15, 3.4, 1.6) + R(20.6, 2, 3, 4.6) + R(35.4, 1.6, 3.8, 5.4, .6) +
         R(27, 6, 4, 1.4) + R(36, 7, 12, 5, 1) + R(48, 8.6, 12, 1.6) + R(29.6, 12, 4.6, 7.4, .4) + GRIP(23),
  m249: P('2,8 18,8 18,12 4,15.6 2,15.6') + R(18, 6, 20, 6, .6) + R(23, 12, 11, 7.4, 1) + R(38, 8.5, 22, 1.8) + R(38, 6.6, 14, 1.6) +
        R(42, 3.8, 7, 1.8, .6) + R(44.6, 3.8, 1.6, 3) + P('53,10.4 54.2,10.4 57.6,19.4 56.4,19.4') + P('53,10.4 54.2,10.4 51,19.4 49.8,19.4') +
        GRIP(19.6),
  knife: D('M20 9.6L50 6.6q8 0 12.4 3.6Q56 13.6 50 13.6H20z') + R(17.6, 6.4, 2.6, 10, .6) + R(4, 9, 13.6, 5.2, 2.4) +
         `<path d="M24 11.4h22" stroke="#0e1420" stroke-width=".8"/>`,
  he: `<circle cx="30" cy="15.4" r="7"/>` + R(27, 5.8, 6, 3.6, .6) + D('M33 5.8h9.4l-3.2 9.4h-2.4l1.6-7.2H33z') +
      `<circle cx="24.6" cy="6.6" r="2.4" fill="none" stroke="currentColor" stroke-width="1.1"/>` +
      `<path d="M26 15.4h8M30 11.4v8" stroke="#0e1420" stroke-width=".8"/>`
};
    return WICON;
})();
const OG_WNAME = { ak47: 'AK-47', m4a1: 'M4A1', awp: 'AWP', scout: 'Scout', deagle: 'Desert Eagle', usp: 'USP', glock: 'Glock-18', famas: 'FAMAS',
    galil: 'Galil', aug: 'AUG', sg552: 'SG-552', mp5: 'MP5', p90: 'P90', ump45: 'UMP45', tmp: 'TMP', mac10: 'MAC-10', m3: 'M3', xm1014: 'XM1014',
    m249: 'M249', fiveseven: 'Five-SeveN', p228: 'P228', elites: 'Dual Elites', knife: 'Cuchillo', he: 'Granada HE', sg550: 'SG-550', g3sg1: 'G3SG1' };
// Ancho aproximado de un texto (para centrar fichas sin medir fuentes)
const ogTextW = (t, size, bold) => String(t).length * size * (bold ? 0.6 : 0.54);
function ogProfileSvg(o) {
    const F = "Inter, 'DejaVu Sans', 'Liberation Sans', Arial, sans-serif";
    const c = /^#[0-9a-f]{6}$/i.test(o.color || '') ? o.color : '#3d7bff';
    const ring = /^#[0-9a-f]{6}$/i.test(o.ring || '') ? o.ring : c;
    const nick = ogEsc(o.nick).slice(0, 20);
    // el nombre tiene ~410 px libres (entre el avatar y el panel de armas)
    const nSize = Math.max(34, Math.min(78, Math.floor(410 / (Math.max(nick.length, 1) * 0.6))));
    let s = '';
    // ---- fondo ----
    s += `<rect width="1200" height="630" fill="#06080e"/><rect width="1200" height="630" fill="url(#grid)"/>`;
    s += `<rect width="1200" height="630" fill="url(#glowA)"/><rect width="1200" height="630" fill="url(#glowB)"/>`;
    s += `<path d="M0 630 L0 520 L420 630 Z" fill="${c}" fill-opacity="0.07"/><path d="M1200 0 L1200 120 L760 0 Z" fill="#2be0ff" fill-opacity="0.05"/>`;
    // ---- cabecera ----
    s += `<text x="60" y="78" font-family="${F}" font-weight="800" font-size="30" letter-spacing="5" fill="#ffffff">FORJAREX<tspan fill="#2be0ff">.</tspan></text>`;
    const pill = 'PERFIL DE JUGADOR', pw = ogTextW(pill, 15, true) + pill.length * 2 + 34;
    s += `<rect x="290" y="52" width="${pw}" height="36" rx="10" fill="${c}" fill-opacity="0.18" stroke="${c}" stroke-opacity="0.75"/>`;
    s += `<text x="${290 + pw / 2}" y="76" text-anchor="middle" font-family="${F}" font-weight="700" font-size="15" letter-spacing="2" fill="#ffffff">${pill}</text>`;
    if (o.flag) {
        const ft = ogEsc(o.flag.t).toUpperCase(), fw = ogTextW(ft, 16, true) + ft.length * 1.5 + 44;
        s += `<rect x="${1140 - fw}" y="50" width="${fw}" height="40" rx="11" fill="${o.flag.c}"/><text x="${1140 - fw / 2}" y="77" text-anchor="middle" font-family="${F}" font-weight="800" font-size="16" letter-spacing="1.5" fill="#06101d">${ft}</text>`;
    }
    // ---- avatar ----
    s += `<rect x="54" y="124" width="196" height="196" rx="40" fill="${ring}" fill-opacity="0.16" stroke="${ring}" stroke-width="5"/>`;
    s += `<rect x="46" y="116" width="212" height="212" rx="46" fill="none" stroke="${ring}" stroke-opacity="0.25" stroke-width="2"/>`;
    s += `<clipPath id="avc"><rect x="66" y="136" width="172" height="172" rx="30"/></clipPath>`;
    if (o.avatar) s += `<image x="66" y="136" width="172" height="172" href="${o.avatar}" clip-path="url(#avc)" preserveAspectRatio="xMidYMid slice"/>`;
    else s += `<rect x="66" y="136" width="172" height="172" rx="30" fill="${c}"/><text x="152" y="252" text-anchor="middle" font-family="${F}" font-weight="800" font-size="96" fill="#04101f">${ogEsc((o.nick || '?')[0].toUpperCase())}</text>`;
    // ---- nombre + rol + equipo ----
    s += `<text x="282" y="${178 + (78 - nSize) * 0.3}" font-family="${F}" font-weight="800" font-size="${nSize}" fill="#ffffff">${nick}</text>`;
    const roleTxt = ogEsc(o.role).slice(0, 26);
    s += `<text x="284" y="222" font-family="${F}" font-weight="600" font-size="24" fill="${c}">${roleTxt}</text>`;
    if (o.level) {   // ficha de nivel al lado del rol
        const LC = { 1: '#8a95a8', 2: '#22d07a', 3: '#3d7bff', 4: '#b67dff', 5: '#f5c542', 6: '#ff4d6d', 7: '#2be0ff' };
        const lc = LC[o.level.t] || '#8a95a8', lt = 'NIVEL ' + o.level.n, lx = 284 + ogTextW(roleTxt, 24, false) + 16, lw = ogTextW(lt, 14, true) + lt.length * 1.5 + 26;
        s += `<rect x="${lx}" y="200" width="${lw}" height="28" rx="8" fill="${lc}" fill-opacity="0.18" stroke="${lc}" stroke-width="1.5"/>`;
        s += `<text x="${lx + lw / 2}" y="219" text-anchor="middle" font-family="${F}" font-weight="800" font-size="14" letter-spacing="1.5" fill="${lc}">${lt}</text>`;
    }
    if (o.team) {
        const tc = /^#[0-9a-f]{6}$/i.test(o.team.color || '') ? o.team.color : '#2be0ff';
        const tag = ogEsc(o.team.tag).slice(0, 6), tn = ogEsc(o.team.name).slice(0, 22);
        const tw = 58 + ogTextW('[' + tag + ']', 20, true) + ogTextW(tn, 20, false) + 34;
        s += `<rect x="282" y="248" width="${tw}" height="52" rx="14" fill="${tc}" fill-opacity="0.14" stroke="${tc}" stroke-opacity="0.8" stroke-width="2"/>`;
        s += `<clipPath id="tlc"><rect x="292" y="256" width="36" height="36" rx="9"/></clipPath>`;
        if (o.team.logo) s += `<image x="292" y="256" width="36" height="36" href="${o.team.logo}" clip-path="url(#tlc)" preserveAspectRatio="xMidYMid slice"/>`;
        else s += `<rect x="292" y="256" width="36" height="36" rx="9" fill="${tc}"/><text x="310" y="281" text-anchor="middle" font-family="${F}" font-weight="800" font-size="17" fill="#06101d">${tag.slice(0, 2)}</text>`;
        s += `<text x="340" y="281" font-family="${F}" font-size="20" fill="#ffffff"><tspan font-weight="800" fill="${tc}">[${tag}]</tspan> ${tn}</text>`;
    } else {
        s += `<rect x="282" y="248" width="196" height="52" rx="14" fill="#ffffff" fill-opacity="0.04" stroke="#ffffff" stroke-opacity="0.12" stroke-dasharray="6 5"/>`;
        s += `<text x="380" y="281" text-anchor="middle" font-family="${F}" font-weight="600" font-size="19" fill="#8c97ab">Agente libre</text>`;
    }
    // ---- fichas de stats (2 x 3) ----
    const tiles = o.tiles.slice(0, 6);
    tiles.forEach((t, i) => {
        const col = i % 3, row = Math.floor(i / 3);
        const x = 60 + col * 210, y = 352 + row * 104, w = 196, h = 90;
        s += `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="16" fill="#ffffff" fill-opacity="0.045" stroke="#ffffff" stroke-opacity="0.09"/>`;
        s += `<rect x="${x}" y="${y + 18}" width="4" height="${h - 36}" rx="2" fill="${t.c || c}"/>`;
        const v = ogEsc(t.v), vs = v.length > 7 ? 30 : 38;
        s += `<text x="${x + 22}" y="${y + 48}" font-family="${F}" font-weight="800" font-size="${vs}" fill="${t.c || '#ffffff'}">${v}</text>`;
        s += `<text x="${x + 22}" y="${y + 74}" font-family="${F}" font-weight="700" font-size="14" letter-spacing="1.6" fill="#8c97ab">${ogEsc(t.l).toUpperCase()}</text>`;
    });
    // ---- panel radar de armas ----
    const px = 720, py = 118, pW = 430, pH = 440, cx = px + pW / 2, cy = py + 240, R = 96;
    s += `<rect x="${px}" y="${py}" width="${pW}" height="${pH}" rx="24" fill="#0b1120" fill-opacity="0.85" stroke="#ffffff" stroke-opacity="0.08"/>`;
    s += `<text x="${px + 28}" y="${py + 44}" font-family="${F}" font-weight="800" font-size="16" letter-spacing="2.5" fill="#8c97ab">ARMAS MÁS USADAS</text>`;
    const list = (o.weapons || []).slice(0, 4);
    // el % nunca supera 100: el total es como minimo la suma de las armas mostradas
    const total = Math.max(o.weaponKills || 0, list.reduce((a, w) => a + (Number(w && w.kills) || 0), 0));
    const top = list.concat([null, null, null, null]).slice(0, 4);
    const pct = top.map(w => (w && total) ? w.kills / total * 100 : 0);
    const maxP = Math.max(...pct) || 1;
    const pt = (i, r) => { const a = -Math.PI / 2 + i * Math.PI / 2; return [cx + r * Math.cos(a), cy + r * Math.sin(a)]; };
    const f = n => n.toFixed(1);
    [0.25, 0.5, 0.75, 1].forEach(k => { s += `<circle cx="${cx}" cy="${cy}" r="${R * k}" fill="${k === 1 ? '#ffffff' : 'none'}" fill-opacity="${k === 1 ? 0.025 : 0}" stroke="${k === 1 ? '#2a3a55' : '#1c2536'}" stroke-width="${k === 1 ? 2 : 1.2}"/>`; });
    for (let i = 0; i < 4; i++) { const [x, y] = pt(i, R); s += `<line x1="${cx}" y1="${cy}" x2="${f(x)}" y2="${f(y)}" stroke="#22304a" stroke-width="1.2" stroke-dasharray="4 4"/>`; }
    const hasData = !!(total && top[0]);
    if (hasData) {
        const vtx = pct.map((p, i) => pt(i, R * Math.max(0.14, p / maxP)));
        s += `<polygon points="${vtx.map(([x, y]) => f(x) + ',' + f(y)).join(' ')}" fill="url(#rdFill)" stroke="#00e5ff" stroke-width="3" stroke-linejoin="round"/>`;
        vtx.forEach(([x, y], i) => { if (top[i]) s += `<circle cx="${f(x)}" cy="${f(y)}" r="6" fill="#ffffff" stroke="#00e5ff" stroke-width="3"/>`; });
    } else {
        s += `<text x="${cx}" y="${cy - 4}" text-anchor="middle" font-family="${F}" font-weight="800" font-size="20" fill="#8c97ab">SIN DATOS</text>`;
        s += `<text x="${cx}" y="${cy + 22}" text-anchor="middle" font-family="${F}" font-weight="600" font-size="15" fill="#5d687c">todavía</text>`;
    }
    // etiquetas de cada punta (icono + nombre + %)
    const lab = [[cx, cy - R - 80], [cx + R + 64, cy - 18], [cx, cy + R + 18], [cx - R - 64, cy - 18]];
    top.forEach((w, i) => {
        const [lx, ly] = lab[i];
        if (!w) { s += `<text x="${lx}" y="${ly + 40}" text-anchor="middle" font-family="${F}" font-weight="700" font-size="17" fill="#3a4a63">—</text>`; return; }
        if (OG_WICON[w.weapon]) s += `<svg x="${lx - 34}" y="${ly}" width="68" height="25.5" viewBox="0 0 64 24" fill="#d8ecff" color="#d8ecff">${OG_WICON[w.weapon]}</svg>`;
        s += `<text x="${lx}" y="${ly + 44}" text-anchor="middle" font-family="${F}" font-weight="700" font-size="15" fill="#d6dde6">${ogEsc(OG_WNAME[w.weapon] || w.weapon)}</text>`;
        s += `<text x="${lx}" y="${ly + 64}" text-anchor="middle" font-family="${F}" font-weight="800" font-size="17" fill="#00e5ff">${pct[i].toFixed(1)}%</text>`;
    });
    // ---- pie ----
    s += `<text x="60" y="598" font-family="${F}" font-weight="600" font-size="21" fill="#6d788c">${ogEsc(o.url)}</text>`;
    s += `<text x="1140" y="598" text-anchor="end" font-family="${F}" font-weight="600" font-size="21" fill="#6d788c">Anti-cheat · Counter-Strike 1.6</text>`;
    s += `<rect x="0" y="622" width="1200" height="8" fill="url(#bar)"/>`;
    return `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1200" height="630" viewBox="0 0 1200 630">
<defs>
<radialGradient id="glowA" cx="0.2" cy="0.3" r="0.55"><stop offset="0" stop-color="${c}" stop-opacity="0.38"/><stop offset="1" stop-color="${c}" stop-opacity="0"/></radialGradient>
<radialGradient id="glowB" cx="0.8" cy="0.6" r="0.5"><stop offset="0" stop-color="#00e5ff" stop-opacity="0.16"/><stop offset="1" stop-color="#00e5ff" stop-opacity="0"/></radialGradient>
<radialGradient id="rdFill" cx="0.5" cy="0.5" r="0.6"><stop offset="0" stop-color="#00e5ff" stop-opacity="0.6"/><stop offset="1" stop-color="#2f81f7" stop-opacity="0.32"/></radialGradient>
<pattern id="grid" width="44" height="44" patternUnits="userSpaceOnUse"><path d="M44 0H0V44" fill="none" stroke="#ffffff" stroke-opacity="0.035" stroke-width="1"/></pattern>
<linearGradient id="bar" x1="0" x2="1"><stop offset="0" stop-color="${c}"/><stop offset="1" stop-color="#2be0ff"/></linearGradient>
</defs>
${s}
</svg>`;
}
async function ogBuild(kind, id) {
    if (kind === 'site') return ogSvg({ title: 'Jugá limpio en Counter-Strike 1.6', titleLines: 2, kind: '', sub: 'Launcher anti-cheat · Plugin de servidor · Comunidad', excerpt: 'Equipos, scrims, torneos, rankings y foro en una sola plataforma.', stats: [], color: '#3d7bff' });
    if (kind === 'perfil') {
        const db = peekDB();
        const u = db.users.find(x => x.nickname.toLowerCase() === String(id).toLowerCase()); if (!u) return null;
        const team = readTeams().teams.find(t => (t.members || []).includes(u.nickname));
        const cx = getCx(u);
        const color = getEffectiveColor(u);
        const sv = statsView(u) || { kills: 0, deaths: 0, kd: 0, hsPct: 0, weapons: [], weaponKills: 0 };
        // puesto en el top de kills (si tiene kills); si no, seguidores
        let sixth = { v: String((u.followers || []).length), l: 'Seguidores' };
        if (sv.kills > 0) {
            const pos = db.users.filter(x => x.stats && (x.stats.kills || 0) > 0).sort((a, b) => (b.stats.kills || 0) - (a.stats.kills || 0)).findIndex(x => x.nickname === u.nickname);
            if (pos >= 0) sixth = { v: '#' + (pos + 1), l: 'Top kills', c: '#f5c542' };
        }
        const tiles = [
            { v: String(sv.kills), l: 'Kills' },
            { v: Number(sv.kd || 0).toFixed(2), l: 'K/D', c: sv.kd >= 1 ? '#22d07a' : (sv.kills ? '#ff6b81' : null) },
            { v: Number(sv.hsPct || 0) + '%', l: 'Headshots' },
            { v: fmtHours(u.totalPlaytime), l: 'Tiempo jugado' },
            { v: `${(u.achievements || []).length}/${ACHIEVEMENTS.length}`, l: 'Logros' },
            sixth
        ];
        return ogProfileSvg({
            nick: u.nickname, color, ring: FRAME_COLORS[cx.frame] || color,
            avatar: await ogAvatar(u.avatar || ('data:image/svg+xml;base64,' + Buffer.from(OPERATORS[defaultAvatarIndex(u) - 1]).toString('base64'))),
            role: cx.title || ROLE_NAME[u.role] || 'Jugador', level: lvlOf(u),
            team: team ? { name: team.name, tag: team.tag, color: team.color, logo: await ogAvatar(team.logo) } : null,
            tiles, weapons: sv.weapons, weaponKills: sv.weaponKills,
            url: 'forjarex.com/perfil/' + u.nickname,
            flag: u.status === 'banned' ? { t: 'Sancionado', c: '#ff4d5e' } : (u.role === 'owner' || u.role === 'admin' ? { t: ROLE_NAME[u.role], c: '#2be0ff' } : null)
        });
    }
    if (kind === 'equipo') {
        const t = readTeams().teams.find(x => x.id === id); if (!t) return null;
        const wins = readTournaments().tournaments.filter(x => x.winner === t.id).length;
        const stats = [{ v: String((t.members || []).length), l: 'Miembros' }, { v: String((t.followers || []).length), l: 'Seguidores' }, { v: String(wins), l: 'Torneos ganados', c: wins ? '#f5c542' : null }];
        return ogSvg({ kind: 'Equipo', title: t.name, initial: t.tag, avatar: await ogAvatar(t.logo), color: t.color, sub: `[${t.tag}] · dueño ${t.owner}`, stats, url: 'forjarex.com/equipo/' + t.id });
    }
    if (kind === 'servidor') {
        const s = readServers().servers.find(x => x.id === id); if (!s) return null;
        return ogSvg({ kind: 'Servidor', title: s.name, initial: s.name, avatar: await ogAvatar(s.logo), color: s.color, sub: `${s.ip}:${s.port}`,
            stats: [{ v: String((s.followers || []).length), l: 'Seguidores' }, { v: 'ON', l: 'Anti-cheat', c: '#22d07a' }], url: 'forjarex.com/servidor/' + s.id, flag: { t: 'Protegido', c: '#22d07a' } });
    }
    if (kind === 'torneo') {
        const t = readTournaments().tournaments.find(x => x.id === id); if (!t) return null;
        const teams = readTeams().teams; const win = t.winner ? teams.find(x => x.id === t.winner) : null;
        const st = { open: ['Inscripciones abiertas', '#22d07a'], started: ['En juego', '#2be0ff'], finished: ['Finalizado', '#f5c542'] }[t.status] || ['Torneo', '#2be0ff'];
        const stats = [{ v: `${(t.teams || []).length}/${t.maxTeams || '?'}`, l: 'Equipos' }, { v: t.format || '—', l: 'Formato' }];
        if (win) stats.push({ v: win.tag, l: 'Campeón', c: '#f5c542' });
        return ogSvg({ kind: 'Torneo', title: t.name, titleLines: 2, color: '#f5c542', sub: win ? 'Campeón: ' + win.name : 'Llaves en vivo · Apuestas con ForjCoins', stats, url: 'forjarex.com/torneo/' + t.id, flag: { t: st[0], c: st[1] } });
    }
    if (kind === 'foro') {
        const th = (readForum().threads || []).find(x => x.id === id); if (!th) return null;
        const cat = { general: 'General', soporte: 'Soporte', sugerencias: 'Sugerencias', anuncios: 'Anuncios' }[th.category] || 'Foro';
        return ogSvg({ kind: 'Foro · ' + cat, title: th.title, titleLines: 3, color: '#7c5cff', sub: 'por ' + th.author, excerpt: String(th.content || '').replace(/\s+/g, ' ').slice(0, 200),
            stats: [{ v: String((th.replies || []).length), l: 'Respuestas' }, { v: String((th.likes || []).length), l: 'Likes' }, { v: String(th.views || 0), l: 'Vistas' }], url: 'forjarex.com/foro/' + th.id });
    }
    return null;
}
const ogCache = new Map();
async function ogRoute(req, res) {
    if (!sharpLib) return res.redirect(302, '/og-default.png');
    const kind = String(req.params.kind), id = String(req.params.id || '').slice(0, 64);
    if (!['site', 'perfil', 'equipo', 'servidor', 'torneo', 'foro'].includes(kind)) return res.status(404).end();
    const key = kind + ':' + id.toLowerCase() + ':' + String(req.query.v || '').slice(0, 12);
    const hit = ogCache.get(key);
    if (hit && Date.now() - hit.at < 600000) return res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=600' }).send(hit.buf);
    try {
        const svg = await ogBuild(kind, id);
        if (!svg) return res.redirect(302, '/api/og/site');
        // JPEG: pesa ~80-120 KB (un PNG con degradados y foto pasa los 300 KB y
        // WhatsApp a veces no muestra la vista previa con imagenes pesadas)
        const buf = await sharpLib(Buffer.from(svg)).flatten({ background: '#06080e' }).jpeg({ quality: 86, progressive: true, mozjpeg: true }).toBuffer();
        ogCache.set(key, { at: Date.now(), buf });
        if (ogCache.size > 300) ogCache.delete(ogCache.keys().next().value);
        res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=600' }).send(buf);
    } catch (e) { console.error('og', e.message); res.redirect(302, '/og-default.png'); }
}
app.get('/api/og/:kind', ogRoute);
app.get('/api/og/:kind/:id', ogRoute);

// ============ SERVE FILES ============
app.get('/', (req, res) => { sendPage(res, 'index.html', pageMeta('home')); });
app.get('/admin', (req, res) => { res.redirect(302, '/dashboard'); });   // no hay admin.html: el panel de staff es el mismo /dashboard (se muestra segun el rol)
app.get('/dashboard', (req, res) => { res.set('Cache-Control', 'no-store'); res.sendFile(path.join(PUBLIC_DIR, 'dashboard.html')); });
app.get('/foro', (req, res) => { sendPage(res, 'foro.html', pageMeta('foro')); });
app.get('/foro/:id', (req, res) => { sendPage(res, 'thread.html', metaFor('foro', req.params.id) || pageMeta('foro')); });
app.get('/perfil/:nick', (req, res) => { sendPage(res, 'perfil.html', metaFor('perfil', req.params.nick) || pageMeta('home')); });
app.get('/equipos', (req, res) => { sendPage(res, 'teams.html', pageMeta('equipos')); });
app.get('/equipo/:id', (req, res) => { sendPage(res, 'team.html', metaFor('equipo', req.params.id) || pageMeta('equipos')); });
app.get('/torneos', (req, res) => { sendPage(res, 'tournaments.html', pageMeta('torneos')); });
app.get('/torneo/:id', (req, res) => { sendPage(res, 'tournament.html', metaFor('torneo', req.params.id) || pageMeta('torneos')); });
app.get('/servidores', (req, res) => { sendPage(res, 'servers.html', pageMeta('servidores')); });
app.get('/servidor/:id', (req, res) => { sendPage(res, 'server.html', metaFor('servidor', req.params.id) || pageMeta('servidores')); });
app.get('/monitor', (req, res) => { res.sendFile(path.join(STAFF_DIR, 'monitor.html')); });
app.get('/en-vivo', (req, res) => { sendPage(res, 'en-vivo.html', pageMeta('envivo')); });
app.get('/automensajes', (req, res) => { res.sendFile(path.join(STAFF_DIR, 'automensajes.html')); });
app.get('/desban', (req, res) => { sendPage(res, 'desban.html', pageMeta('desban')); });
app.get('/ticket', (req, res) => { res.sendFile(path.join(PUBLIC_DIR, 'ticket.html')); });
app.get('/soporte', (req, res) => { sendPage(res, 'soporte.html', pageMeta('soporte')); });
app.get('/guia', (req, res) => { sendPage(res, 'guia.html', pageMeta('guia')); });
app.get('/recomendaciones', (req, res) => res.redirect(302, '/guia#recomendaciones'));
app.get('/productos', (req, res) => { sendPage(res, 'productos.html', pageMeta('productos')); });

// ============ INICIAR ============
// LIMPIEZA (una vez al arrancar): las notificaciones de bans automaticos
// viejas guardaban el motivo tecnico, el archivo, la ubicacion y el hash
// ("Razón: MANUAL_MAP. Archivo: ... SHA256: ..."). Se reescriben al texto
// publico. El detalle real sigue en banDetails y en el historial del staff.
(function limpiarNotificacionesDeBan() {
    try {
        const db = readDB();
        let n = 0;
        for (const x of db.notifications || []) {
            if (x.title === 'Has sido BANEADO' && /^Razón:/.test(String(x.message || ''))) {
                x.message = `${PUBLIC_CHEAT_REASON}. No podés entrar a los servidores. Podés pedir el desbaneo en /desban`;
                n++;
            }
        }
        if (n) { writeDB(db); console.log(`🧹 ${n} notificaciones de ban sin detalle tecnico`); }
    } catch (e) { console.error('limpiarNotificacionesDeBan:', e.message); }
})();

app.listen(PORT, '127.0.0.1', () => {
    console.log(`🚀 FORJAREX API corriendo en puerto ${PORT}`);
    console.log(`📁 DB: ${DB_FILE}`);
    console.log(`📁 Foro: ${FORUM_FILE}`);
    console.log(`📁 Equipos: ${TEAMS_FILE}`);
    console.log(`📁 Torneos: ${TOURNAMENTS_FILE}`);
    console.log(`📁 Servidores: ${SERVERS_FILE}`);
    console.log(`📁 Badges: ${BADGES_FILE}`);
});
