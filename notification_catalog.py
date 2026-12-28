"""
notification_catalog.py — Catálogo central de gravedades y tipos de alerta.

Fuente única de verdad compartida por:
  - notification_engine.py  → construye eventos y decide a qué destinos enviar
  - api_server.py           → expone el catálogo al Dashboard
  - acronis_db.py           → valores por defecto en migraciones

Modelo de ruteo (dos capas):
  1. Regla global por tipo de alerta  (¿se envía este tipo?)
  2. Filtros por destino              (gravedades ∩ tipos ∩ clientes)
"""

import os
from typing import Optional

# ─────────────────────────── Gravedades ────────────────────────────────────

SEVERITIES = [
    {'key': 'critical', 'label': 'Crítico',     'icon': '🔴', 'color': '#ef4444'},
    {'key': 'warning',  'label': 'Advertencia', 'icon': '🟡', 'color': '#f59e0b'},
    {'key': 'resolved', 'label': 'Resuelto',    'icon': '✅', 'color': '#10b981'},
    {'key': 'success',  'label': 'Exitoso',     'icon': '🟢', 'color': '#22c55e'},
    {'key': 'info',     'label': 'Info',        'icon': 'ℹ️', 'color': '#38bdf8'},
]
SEVERITY_KEYS = [s['key'] for s in SEVERITIES]

# ─────────────────────────── Tipos de alerta ───────────────────────────────
# 'native' lista los tipos de la API de Acronis que se agrupan en esa clave.
# 'env_default' permite que el .env defina el estado inicial de la regla.

ALERT_TYPES = [
    # Respaldo
    {'key': 'BACKUP_OVERDUE_25H', 'label': 'Backup atrasado (umbral advertencia)', 'category': 'Respaldo',
     'severity': 'warning'},
    {'key': 'BACKUP_OVERDUE_48H', 'label': 'Backup atrasado (umbral crítico)',     'category': 'Respaldo',
     'severity': 'critical'},
    {'key': 'BACKUP_NO_RECORD',   'label': 'Sin registro de backup',               'category': 'Respaldo',
     'severity': 'warning'},
    {'key': 'BACKUP_LAST_RUN_FAILED', 'label': 'Último intento de respaldo fallido', 'category': 'Respaldo',
     'severity': 'critical'},
    {'key': 'BACKUP_SUCCESS',     'label': 'Respaldo exitoso',                     'category': 'Respaldo',
     'severity': 'success', 'env_default': ('NOTIFY_BACKUP_SUCCESS', 'NOTIFY_SUCCESS_BACKUP')},
    # Estado
    {'key': 'STATUS_CRITICAL',    'label': 'Estado de protección crítico',        'category': 'Estado',
     'severity': 'critical'},
    {'key': 'STATUS_WARNING',     'label': 'Estado de protección advertencia',    'category': 'Estado',
     'severity': 'warning'},
    # Seguridad & Amenazas
    {'key': 'CYBERFIT_LOW',            'label': 'CyberFit Score bajo',               'category': 'Seguridad',
     'severity': 'warning'},
    {'key': 'ACRONIS_RANSOMWARE',      'label': 'Ransomware detectado',             'category': 'Seguridad',
     'severity': 'critical', 'native': ['antimalware.ransomware_detected', 'active_protection.ransomware'],
     'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    {'key': 'ACRONIS_THREAT',          'label': 'Amenaza detectada (antimalware)',  'category': 'Seguridad',
     'severity': 'critical', 'native': ['antimalware.threat_detected', 'antimalware.suspicious_activity', 'antimalware.crypto_mining', 'EDRIncidentDetected', 'QuarantineFailed'],
     'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    {'key': 'ACRONIS_WEB_THREAT',      'label': 'URL / Web maliciosa bloqueada',     'category': 'Seguridad',
     'severity': 'warning',  'native': ['url_filtering.threat_detected', 'web_protection.threat_detected', 'antimalware.malicious_url', 'TotalProtectDeniedCategoryURLDetected'],
     'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    {'key': 'ACRONIS_VULNERABILITY',   'label': 'Vulnerabilidad crítica detectada', 'category': 'Seguridad',
     'severity': 'warning',  'native': ['vulnerability.critical_detected', 'vulnerabilities.found'],
     'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    {'key': 'ACRONIS_PATCH_FAILED',    'label': 'Fallo al aplicar parche',          'category': 'Seguridad',
     'severity': 'warning',  'native': ['patch.failed'],
     'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    # Nativas Acronis (Operación y Licencias)
    {'key': 'ACRONIS_BACKUP_FAILED',   'label': 'Backup fallido (Acronis)',        'category': 'Nativas Acronis',
     'severity': 'critical', 'native': ['backup.failed'], 'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    {'key': 'ACRONIS_MACHINE_OFFLINE', 'label': 'Equipo / agente offline',          'category': 'Nativas Acronis',
     'severity': 'warning',  'native': ['backup.machine_offline', 'agent.offline'], 'env_default': ('ACRONIS_ALERTS_ENABLED',)},
    {'key': 'ACRONIS_LICENSE',         'label': 'Licencia por vencer / vencida',    'category': 'Nativas Acronis',
     'severity': 'warning',  'native': ['license.expiring', 'license.expired'], 'env_default': ('ACRONIS_ALERTS_ENABLED',)},
]
ALERT_TYPE_KEYS = [a['key'] for a in ALERT_TYPES]
_ALERT_BY_KEY   = {a['key']: a for a in ALERT_TYPES}

# Tipo nativo Acronis → clave del catálogo
NATIVE_TYPE_MAP = {n: a['key'] for a in ALERT_TYPES for n in a.get('native', [])}


def map_native_type(native_type: str) -> Optional[str]:
    """Mapea un tipo de evento nativo de Acronis a la clave del catálogo."""
    return NATIVE_TYPE_MAP.get(native_type)


def alert_label(key: str) -> str:
    a = _ALERT_BY_KEY.get(key)
    return a['label'] if a else key


def _env_bool(names: tuple, default: bool = True) -> bool:
    for n in names:
        v = os.getenv(n)
        if v is not None and v != '':
            return v.strip().lower() == 'true'
    return default


def default_rules() -> dict:
    """Estado inicial de las reglas globales (todas activas salvo que el .env diga lo contrario)."""
    return {a['key']: _env_bool(a['env_default']) if a.get('env_default') else True for a in ALERT_TYPES}


def merge_rules(stored: Optional[dict]) -> dict:
    """Combina reglas guardadas con los defaults (tipos nuevos quedan activos por defecto)."""
    rules = default_rules()
    if isinstance(stored, dict):
        for k, v in stored.items():
            if k in rules:
                rules[k] = bool(v)
    return rules


def destination_matches(dest: dict, alert_type: str, severity: str, tenant_id: Optional[str]) -> bool:
    """
    Capa 2: ¿este destino acepta el evento?
      - severities  : debe incluir la gravedad del evento
      - alert_types : vacío = todos; si no, debe incluir el tipo
      - tenant_ids  : vacío = todos; si no, debe incluir el cliente del evento
    """
    if not dest.get('enabled'):
        return False
    if severity not in (dest.get('severities') or []):
        return False
    types = dest.get('alert_types') or []
    if types and alert_type not in types:
        return False
    tenants = dest.get('tenant_ids') or []
    if tenants and (not tenant_id or tenant_id not in tenants):
        return False
    return True
