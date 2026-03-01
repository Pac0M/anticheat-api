export default function handler(req, res) {
    const { hwid, v, name } = req.query;

    // --- LOGICA PARA EL LAUNCHER ---
    if (hwid && v) {
        const versionOficial = "1.0.0";
        if (v !== versionOficial) return res.send("UPDATE");
        
        // Aquí luego consultaremos a la DB si el HWID está baneado
        return res.send("OK");
    }

    // --- LOGICA PARA EL PLUGIN AMXX ---
    if (name) {
        // Aquí consultaremos si el usuario 'name' tiene el launcher abierto
        // Por ahora respondemos "1" (Simulando que está activo)
        return res.send("1");
    }

    res.status(400).send("Peticion Invalida");
}
