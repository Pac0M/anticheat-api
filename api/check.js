import { createClient } from '@supabase/supabase-js'

// Conexión automática usando las variables que pusimos en Vercel
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
)

export default async function handler(req, res) {
  const { hwid, v, name } = req.query;
//
  try {
    // --- 1. VALIDACIÓN PARA EL LAUNCHER (Versión y HWID) ---
    if (hwid && v) {
      // Consultamos la versión oficial en la tabla 'config'
      const { data: config } = await supabase
        .from('config')
        .select('version')
        .single();

      if (v !== config.version) {
        return res.send("UPDATE"); // Versión vieja
      }

      // Consultamos si el HWID está autorizado en 'usuarios'
      const { data: user } = await supabase
        .from('usuarios')
        .select('autorizado')
        .eq('hwid', hwid)
        .single();

      if (user && user.autorizado === false) {
        return res.send("BANNED"); // Usuario bloqueado
      }

      // Si no existe el usuario, podrías elegir registrarlo o solo dar OK
      return res.send("OK"); 
    }

    // --- 2. VALIDACIÓN PARA EL PLUGIN (AMXX) ---
    if (name) {
      // El plugin pregunta si el nombre está "autorizado" y activo
      const { data: player } = await supabase
        .from('usuarios')
        .select('autorizado')
        .eq('nombre', name)
        .single();

      if (player && player.autorizado === true) {
        return res.send("1"); // El plugin lo deja jugar
      } else {
        return res.send("0"); // El plugin lo banea/kickea
      }
    }

    return res.status(400).send("PETICION_INVALIDA");

  } catch (error) {
    return res.status(500).send("ERROR_SERVIDOR");
  }
}
