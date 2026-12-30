"""
acronis_normalizer.py

Funciones puras de normalización y mapeo de estados para respuestas de la API de Acronis:
  - parse_iso(): parsing tolerante de timestamps ISO-8601 con nanosegundos.
  - classify_activity_result(): mapeo de estados de Task Manager API v2.
  - normalize_vm(): normalización de recursos de Resource Management v4 y reglas de alerta.
"""

from datetime import datetime, timezone, timedelta
from typing import Optional

ACRONIS_ERROR_LABELS = {
    'ProxmoxQmpCommandTimeout': 'Timeout de instantánea QMP/VSS en Proxmox (revisar QEMU Guest Agent)',
    'ActivityFinishedWithWarnings': 'Actividad completada con advertencias',
    'BackupStatusUnknown': 'Estado de respaldo desconocido',
    'AgentOffline': 'Agente desconectado',
    'MachineOffline': 'Equipo desconectado',
    'NotEnoughSpace': 'Espacio insuficiente en el destino de respaldo',
    'QuotaExceeded': 'Cuota de almacenamiento excedida',
    'NetworkError': 'Error de red hacia el destino de respaldo',
    'ConnectionTimeout': 'Tiempo de espera agotado en la conexión',
}


def format_acronis_error_code(code_or_msg: Optional[str]) -> str:
    """Traduce códigos técnicos frecuentes de Acronis a mensajes legibles."""
    raw = (code_or_msg or '').strip()
    if not raw:
        return ''
    return ACRONIS_ERROR_LABELS.get(raw, raw)


def parse_iso(iso_str: Optional[str]) -> Optional[datetime]:
    """Parsea fechas ISO con nanosegundos (tolerante a variaciones)."""
    if not iso_str:
        return None
    try:
        if '.' in iso_str:
            parts = iso_str.split('.')
            time_part = parts[0]
            tail = parts[1]
            if '+' in tail:
                tz_parts = tail.split('+')
                nano_part = tz_parts[0][:6]
                return datetime.fromisoformat(f"{time_part}.{nano_part}+{tz_parts[1]}")
            elif 'Z' in tail:
                nano_part = tail.split('Z')[0][:6]
                return datetime.fromisoformat(f"{time_part}.{nano_part}+00:00")
        return datetime.fromisoformat(iso_str.replace('Z', '+00:00'))
    except Exception:
        return None


def classify_activity_result(state: str, result_code: str = '') -> Optional[str]:
    """
    Mapea el estado/resultado de Task Manager v2 a un estado interno.
    Retorna None si la actividad sigue en curso o tiene un estado desconocido.
    """
    st = (state or '').lower()
    rc = (result_code or '').lower()

    if st in ('started', 'running', 'enqueued', 'paused', 'in_progress'):
        return None
    if st in ('failed', 'error') or rc in ('error', 'failed'):
        return 'failed'
    if st in ('warning', 'completed_with_warnings') or rc == 'warning':
        return 'warning'
    if st in ('canceled', 'cancelled') or rc in ('canceled', 'cancelled'):
        return 'canceled'
    if st in ('completed', 'success') or rc == 'ok':
        return 'success'
    return None


def classify_resource_type(raw_type: Optional[str], name: Optional[str] = None) -> str:
    """Normaliza context.type de Acronis a: vm | machine | database | cloud_app."""
    rt = (raw_type or '').lower()
    nm = (name or '').lower()
    if 'database' in rt or 'mssql' in rt or '://' in nm:
        return 'database'
    if any(k in rt for k in ('o365', 'm365', 'exchange', 'sharepoint', 'onedrive', 'google_workspace')):
        return 'cloud_app'
    if 'virtual_machine' in rt or '.vm' in rt:
        return 'vm'
    return 'machine'


def normalize_vm(item: dict, cyberfit_threshold: int = 500, now: Optional[datetime] = None) -> dict:
    """Normaliza un recurso de resource_statuses v4 y evalúa sus alertas base."""
    context = item.get('context', {})
    aggregate = item.get('aggregate', {})
    policies = item.get('policies', [])

    attrs = {}
    for sec in context.get('attributes', []):
        if isinstance(sec, dict):
            for kv in sec.get('kvs', []):
                attrs[kv.get('key')] = kv.get('value')
    if isinstance(item.get('attributes'), dict):
        attrs.update(item['attributes'])

    backup_policies = [p for p in policies if 'backup' in p.get('type', '').lower()]
    am_policy = next(
        (p for p in policies if 'antimalware' in p.get('type', '').lower()
         or 'alert.malware' in p.get('type', '').lower()),
        {}
    )

    latest_success_iso = None
    latest_success_dt = None
    latest_run_iso = None
    latest_run_dt = None
    earliest_next_iso = None
    earliest_next_dt = None
    failed_policy_runs = []

    for bp in backup_policies:
        ls_iso = bp.get('last_success_run')
        lr_iso = bp.get('last_run')
        nr_iso = bp.get('next_run')

        ls_dt = parse_iso(ls_iso)
        lr_dt = parse_iso(lr_iso)
        nr_dt = parse_iso(nr_iso)

        if ls_dt and (latest_success_dt is None or ls_dt > latest_success_dt):
            latest_success_dt = ls_dt
            latest_success_iso = ls_iso
        if lr_dt and (latest_run_dt is None or lr_dt > latest_run_dt):
            latest_run_dt = lr_dt
            latest_run_iso = lr_iso
        if nr_dt and (earliest_next_dt is None or nr_dt < earliest_next_dt):
            earliest_next_dt = nr_dt
            earliest_next_iso = nr_iso

        if lr_dt and (ls_dt is None or lr_dt > ls_dt):
            failed_policy_runs.append(bp.get('type', 'backup'))

    raw_names = aggregate.get('names', [])
    plan_name = (
        raw_names[0] if isinstance(raw_names, list) and raw_names
        else (raw_names if isinstance(raw_names, str) else "Sin Plan")
    )

    raw_ver = attrs.get('version') or attrs.get('agent_version')
    agent_version = f"v{raw_ver}" if raw_ver and not str(raw_ver).startswith('v') else (raw_ver or 'Unknown')

    cf_raw = attrs.get('cyberfit_score_value') or attrs.get('cyberfit_score') or 0
    try:
        cyberfit_score = int(cf_raw)
    except (ValueError, TypeError):
        cyberfit_score = 0

    backup_size_gb = 0.0
    if attrs.get('sql_server_database_size'):
        try:
            backup_size_gb = round(float(attrs['sql_server_database_size']) / (1024**3), 4)
        except (ValueError, TypeError):
            backup_size_gb = 0.0
    elif attrs.get('last_backup_size_gb'):
        try:
            backup_size_gb = round(float(attrs['last_backup_size_gb']), 4)
        except (ValueError, TypeError):
            backup_size_gb = 0.0

    resource_type = classify_resource_type(context.get('type'), context.get('name'))

    vm = {
        "vm_id": context.get('id'),
        "name": context.get('name'),
        "tenant_id": context.get('tenant_id'),
        "tenant_name": context.get('tenant_name') or f"Cliente {context.get('tenant_id')}",
        "resource_type": resource_type,
        "agent_version": agent_version,
        "protection_plan": plan_name,
        "protection_status": aggregate.get('status', 'unknown'),
        "cyberfit_score": cyberfit_score,
        "last_backup_success": latest_success_iso,
        "last_backup_run": latest_run_iso,
        "next_backup": earliest_next_iso,
        "backup_size_gb": backup_size_gb,
        "last_antimalware_scan": am_policy.get('last_success_run'),
        "next_antimalware_scan": am_policy.get('next_run'),
    }

    alerts = []
    ref_now = now or datetime.now(timezone.utc)

    pstatus = (vm['protection_status'] or '').lower()
    if pstatus == 'critical':
        alerts.append("CRITICAL: Estado de protección es CRITICAL")
    elif pstatus == 'warning':
        alerts.append("WARNING: Estado de protección es WARNING")

    if backup_policies:
        if failed_policy_runs and pstatus not in ('in_progress', 'running'):
            alerts.append(
                f"CRITICAL: Último intento de respaldo falló o no completó ({', '.join(failed_policy_runs)})"
            )

        if latest_success_dt:
            # Solo alertar por >25h si no hay próxima fecha programada;
            # si el plan tiene next_run futuro (ej. cada 2 o 3 días), respetar su programación.
            if earliest_next_dt is None and (ref_now - latest_success_dt > timedelta(hours=25)):
                alerts.append("WARNING: Último backup atrasado (>25h)")
        else:
            alerts.append("WARNING: No hay registros de backup exitoso")

        if earliest_next_dt and ref_now > (earliest_next_dt + timedelta(hours=1)):
            alerts.append("WARNING: Backup programado está vencido")
    elif plan_name in ('Sin Plan', 'No plan', None, ''):
        alerts.append("WARNING: Equipo sin plan de protección asignado")

    if resource_type not in ('database', 'cloud_app'):
        score = vm['cyberfit_score']
        if isinstance(score, (int, float)) and score > 0 and score < cyberfit_threshold:
            alerts.append(f"WARNING: CyberFit Score bajo ({score}/{cyberfit_threshold})")

        next_scan = parse_iso(vm['next_antimalware_scan'])
        if next_scan and ref_now > next_scan:
            alerts.append("WARNING: Escaneo antimalware vencido")

    vm['alerts'] = alerts
    return vm
