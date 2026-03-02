import { createClient } from '@supabase/supabase-js';

export default async function handler(req, res) {
  // 1. Conexión con las variables de entorno de Vercel
  const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_KEY
  );

  const { v, hwid, name } = req.query;

  try {
    // Validación básica de parámetros
    if (!v || !hwid || !name) {
      return res.status(400).send("FALTAN_PARAMETROS");
    }

    // 2. LEER CONFIGURACIÓN DESDE LA TABLA 'config'
    // Traemos la fila con ID 1 (la principal)
    const { data: config, error: configError } = await supabase
      .from('config')
      .select('version_minima, mantenimiento')
      .eq('id', 1) 
      .single();

    if (configError || !config) {
      return res.send("ERROR_CONFIG_DB");
    }

    // 3. ¿ESTÁ EL SERVIDOR EN MANTENIMIENTO?
    if (config.mantenimiento === true) {
      return res.send("MANTENIMIENTO");
    }

    // 4. ¿LA VERSIÓN DEL LAUNCHER ES LA CORRECTA?
    // Compara la 'v' que envía el Launcher con 'version_minima' de la DB
    if (v !== config.version_minima) {
      return res.send("UPDATE");
    }

    // 5. REGISTRAR O ACTUALIZAR AL JUGADOR (Heartbeat)
    const { error: dbError } = await supabase
      .from('usuarios')
      .upsert(
        { 
          name: name, 
          hwid: hwid, 
          last_login: new Date().toISOString() 
        }, 
        { onConflict: 'hwid' }
      );

    if (dbError) {
      return res.send("ERROR_UPSERT");
    }

    // SI TODO PASÓ LAS PRUEBAS
    return res.send("OK");

  } catch (err) {
    console.error(err);
    return res.send("ERROR_INTERNO");
  }
}
