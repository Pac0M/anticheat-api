import { createClient } from '@supabase/supabase-js';

export default async function handler(req, res) {
  // 1. Conexión con Supabase
  const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_KEY
  );

  // 2. Obtener datos de la URL
  const { v, hwid, name } = req.query;

  try {
    // Validación de seguridad: si falta algo, devolvemos error de texto
    if (!v || !hwid || !name) {
      return res.send("FALTAN_PARAMETROS");
    }

    // 3. LEER CONFIGURACIÓN (Sin importar el ID)
    // Traemos la primera fila disponible de la tabla config
    const { data: config, error: configError } = await supabase
      .from('config')
      .select('version_minima, mantenimiento')
      .limit(1)
      .single();

    if (configError || !config) {
      console.error("Error al leer tabla config:", configError);
      return res.send("ERROR_CONFIG_DB");
    }

    // 4. VERIFICAR MANTENIMIENTO
    if (config.mantenimiento === true || config.mantenimiento === "true") {
      return res.send("MANTENIMIENTO");
    }

    // 5. VERIFICAR VERSIÓN
    if (v !== config.version_minima) {
      return res.send("UPDATE");
    }

    // 6. REGISTRAR / ACTUALIZAR USUARIO (Heartbeat)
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
      console.error("Error al actualizar usuario:", dbError);
      return res.send("ERROR_JUGADOR_DB");
    }

    // SI TODO ESTÁ PERFECTO
    return res.send("OK");

  } catch (err) {
    console.error("Error crítico:", err);
    return res.send("ERROR_INTERNO");
  }
}
