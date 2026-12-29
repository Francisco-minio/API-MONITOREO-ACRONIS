# Servidor MCP — Acronis VM Monitor

Módulo independiente que expone el monitor de Acronis como herramientas y recursos **MCP (Model Context Protocol)** sobre `stdio`, consumiendo `api_server.py` vía HTTP.

## Instalación

```bash
python3 -m venv mcp_server/.venv
source mcp_server/.venv/bin/activate
pip install -r mcp_server/requirements.txt
```

## Configuración en cliente MCP (ej. Antigravity / Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "acronis-monitor": {
      "command": "/ruta/al/proyecto/mcp_server/.venv/bin/python",
      "args": ["/ruta/al/proyecto/mcp_server/acronis_mcp.py"],
      "env": {
        "ACRONIS_MONITOR_API_URL": "http://localhost:8085",
        "API_AUTH_TOKEN": ""
      }
    }
  }
}
```

> Para apuntar a tu servidor remoto (`vm-des01`), cambia `ACRONIS_MONITOR_API_URL` a `http://<IP_SERVIDOR>:8085` y coloca el `API_AUTH_TOKEN` configurado en el `.env` del servidor.
