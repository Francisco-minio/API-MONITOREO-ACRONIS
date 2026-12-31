"""
mcp_server/acronis_mcp.py

Servidor MCP (Model Context Protocol) independiente para Acronis VM Monitor.
Consume la API REST de api_server.py vía HTTP (localhost o servidor remoto)
usando únicamente la librería estándar para HTTP + el SDK oficial `mcp` (FastMCP).

Variables de entorno:
  ACRONIS_MONITOR_API_URL  (default: http://localhost:8085)
  API_AUTH_TOKEN           (opcional: token Bearer si la API tiene auth activa)
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

API_BASE_URL = os.getenv("ACRONIS_MONITOR_API_URL", "http://localhost:8085").rstrip("/")
API_AUTH_TOKEN = os.getenv("API_AUTH_TOKEN", "").strip()


def _api_call(
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Ejecuta una petición HTTP JSON contra api_server.py."""
    url = f"{API_BASE_URL}{path}"
    if params:
        clean_params = {k: v for k, v in params.items() if v is not None and v != ""}
        if clean_params:
            url = f"{url}?{urllib.parse.urlencode(clean_params)}"

    headers = {"Accept": "application/json"}
    if API_AUTH_TOKEN:
        headers["Authorization"] = f"Bearer {API_AUTH_TOKEN}"

    data_bytes = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data_bytes = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {"ok": True}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(err_body)
            return {"ok": False, "status_code": e.code, "error": parsed.get("error", err_body)}
        except Exception:
            return {"ok": False, "status_code": e.code, "error": err_body or str(e)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def filter_machines(
    machines: List[Dict[str, Any]],
    tenant_id: Optional[str] = None,
    status: Optional[str] = None,
    resource_type: Optional[str] = None,
    without_plan: Optional[bool] = None,
    search: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Filtra y resume la lista de máquinas devuelta por /api/machines."""
    out = []
    q = (search or "").strip().lower()
    st_f = (status or "").strip().lower()
    rt_f = (resource_type or "").strip().lower()

    for m in machines:
        if tenant_id and str(m.get("tenant_id") or "") != str(tenant_id):
            continue
        if st_f and (m.get("protection_status") or "").lower() != st_f:
            continue
        if rt_f and (m.get("resource_type") or "machine").lower() != rt_f:
            continue

        plan = (m.get("protection_plan") or "").strip()
        has_plan = bool(plan and plan.lower() not in ("sin plan", "no plan", "none", "-"))
        if without_plan is True and has_plan:
            continue
        if without_plan is False and not has_plan:
            continue

        if q:
            haystack = " ".join([
                str(m.get("name") or ""),
                str(m.get("tenant_name") or ""),
                plan,
            ]).lower()
            if q not in haystack:
                continue

        out.append({
            "vm_id": m.get("vm_id"),
            "name": m.get("name"),
            "tenant_id": m.get("tenant_id"),
            "tenant_name": m.get("tenant_name"),
            "resource_type": m.get("resource_type", "machine"),
            "protection_status": m.get("protection_status"),
            "protection_plan": plan or "Sin Plan",
            "last_backup_success": m.get("last_backup_success"),
            "last_backup_run": m.get("last_backup_run"),
            "next_backup": m.get("next_backup"),
            "cyberfit_score": m.get("cyberfit_score"),
            "agent_version": m.get("agent_version"),
            "agent_online": m.get("agent_online"),
            "recovery_points_count": m.get("recovery_points_count", 0),
            "latest_recovery_point": m.get("latest_recovery_point"),
            "patch_status": m.get("patch_status"),
            "running_task": m.get("running_task"),
            "native_alerts": m.get("native_alerts", []),
            "alerts": m.get("alerts", []),
        })
        if len(out) >= max(1, int(limit)):
            break
    return out


# ── Registro de Tools y Resources MCP (MCPServer v2 / FastMCP v1) ─────────
try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as _MCPServer
    except ImportError:
        _MCPServer = None  # Permite importar utilidades puras en entornos sin `mcp`

if _MCPServer is not None:
    mcp = _MCPServer("acronis-monitor")

    @mcp.resource("acronis://summary")
    def resource_summary() -> str:
        """Resumen global de equipos, tareas activas y alertas de seguridad."""
        status_res = _api_call("GET", "/api/status", params={"all": "true"})
        sec_res = _api_call("GET", "/api/security/summary")
        tasks_res = _api_call("GET", "/api/tasks/running")
        return json.dumps({
            "api_url": API_BASE_URL,
            "machines_stats": status_res.get("stats", {}),
            "security_summary": sec_res.get("data", {}),
            "running_tasks": tasks_res.get("data", {}),
        }, ensure_ascii=False, indent=2)

    @mcp.tool()
    def list_machines(
        tenant_id: Optional[str] = None,
        status: Optional[str] = None,
        resource_type: Optional[str] = None,
        without_plan: Optional[bool] = None,
        search: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Lista equipos monitoreados con filtros por cliente, estado, tipo (vm/machine/database/cloud_app), plan o texto."""
        res = _api_call("GET", "/api/machines")
        if not res.get("ok"):
            return res
        items = filter_machines(
            res.get("data", []),
            tenant_id=tenant_id,
            status=status,
            resource_type=resource_type,
            without_plan=without_plan,
            search=search,
            limit=limit,
        )
        return {"ok": True, "count": len(items), "machines": items}

    @mcp.tool()
    def get_machine_history(vm_id: str, limit: int = 30) -> Dict[str, Any]:
        """Obtiene el historial de cambios de una máquina específica por vm_id."""
        return _api_call("GET", f"/api/history/{urllib.parse.quote(vm_id)}", params={"limit": limit})

    @mcp.tool()
    def get_running_tasks() -> Dict[str, Any]:
        """Devuelve los respaldos que se están ejecutando actualmente en vivo y su progreso."""
        return _api_call("GET", "/api/tasks/running")

    @mcp.tool()
    def list_security_alerts(
        status: str = "active",
        category: Optional[str] = None,
        severity: Optional[str] = None,
        tenant_id: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Lista incidentes de seguridad (ransomware, malware, web_threat, cyberfit, vulnerability)."""
        return _api_call("GET", "/api/security/alerts", params={
            "status": status,
            "category": category,
            "severity": severity,
            "tenant_id": tenant_id,
            "limit": limit,
        })

    @mcp.tool()
    def get_tenant_storage_summary() -> Dict[str, Any]:
        """Obtiene el almacenamiento usado (local/cloud) y cuotas por cliente/tenant."""
        return _api_call("GET", "/api/tenants/storage")

    @mcp.tool()
    def get_backup_report_summary(days: int = 7, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Genera un resumen ejecutivo de cumplimiento de respaldos para los últimos N días."""
        end_dt = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(days=max(1, int(days)))
        return _api_call("POST", "/api/reports/generate", body={
            "start_iso": start_dt.isoformat(),
            "end_iso": end_dt.isoformat(),
            "tenant_id": tenant_id,
        }, timeout=60)

    @mcp.tool()
    def sync_acronis_now() -> Dict[str, Any]:
        """Dispara una sincronización inmediata de estados y respaldos en curso desde Acronis Cloud."""
        return _api_call("POST", "/api/sync", timeout=90)

    @mcp.tool()
    def acknowledge_security_alert(alert_id: str) -> Dict[str, Any]:
        """Marca una alerta de seguridad como atendida en el monitor."""
        return _api_call("POST", f"/api/security/alerts/{urllib.parse.quote(alert_id)}/acknowledge")

    @mcp.tool()
    def resolve_security_alert(alert_id: str, sync_acronis: bool = False) -> Dict[str, Any]:
        """Marca una alerta de seguridad como resuelta (y opcionalmente la cierra en Acronis si sync_acronis=True)."""
        return _api_call(
            "POST",
            f"/api/security/alerts/{urllib.parse.quote(alert_id)}/resolve",
            body={"sync_acronis": sync_acronis},
        )


if __name__ == "__main__":
    if _MCPServer is None:
        raise SystemExit("Instala la dependencia MCP primero: pip install -r mcp_server/requirements.txt")
    mcp.run()
