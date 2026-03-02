import { createClient } from '@supabase/supabase-js';

export default async function handler(req, res) {
  // 1. Configuración de Supabase (Revisa que estas variables estén en el Panel de Vercel)
  const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_KEY
  );

  // 2. Obtener datos de la URL
  const { v, hwid, name } = req.query;

  // 3. LOGICA DE SEGURIDAD
  try {
    // Si falta algún dato, avisamos (esto ayuda a debuguear)
    if (!v || !hwid || !name) {
      return res.status(400).json({ error: "Faltan parametros (v, hwid o name)" });
    }

    // A) REGISTRAR O ACTUALIZAR USUARIO
    // Importante: La tabla debe llamarse 'usuarios' y tener la columna 'hwid' como UNIQUE o Primary Key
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
      return res.status(500).json({ error: "Error en Supabase: " + dbError.message });
    }

    // B) VERIFICAR VERSIÓN (Ajusta el '1.0.0' a lo que necesites)
    const VERSION_PERMITIDA = "1.0.0";
    if (v !== VERSION_PERMITIDA) {
      return res.send("UPDATE");
    }

    // SI TODO ESTÁ BIEN
    return res.send("OK");

  } catch (err) {
    return res.status(500).json({ error: "Error interno: " + err.message });
  }
}
