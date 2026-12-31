"""
acronis_db.py
Capa de base de datos SQLite para el Monitor de Acronis.
Gestiona: estado actual de máquinas, historial de cambios y configuración del dashboard.
"""
import sqlite3
import json
import os
from typing import Optional, List
from datetime import datetime, timezone, timedelta

# DATA_DIR permite montar un volumen Docker: -e DATA_DIR=/app/data
_DATA_DIR = os.getenv('DATA_DIR', os.path.dirname(os.path.abspath(__file__)))
os.makedirs(_DATA_DIR, exist_ok=True)
DB_PATH = os.getenv('DB_PATH', os.path.join(_DATA_DIR, 'acronis_monitor.db'))

# ─────────────────────────── Conexión ──────────────────────────────────────

def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # escrituras concurrentes
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

# ─────────────────────────── Inicialización ────────────────────────────────

def init_db():
    """Crea las tablas si no existen."""
    with get_conn() as conn:
        conn.executescript("""
            -- Estado actual de cada máquina (una fila por VM)
            CREATE TABLE IF NOT EXISTS machines (
                vm_id               TEXT PRIMARY KEY,
                name                TEXT,
                tenant_id           TEXT,
                tenant_name         TEXT,
                agent_version       TEXT,
                protection_plan     TEXT,
                protection_status   TEXT,
                cyberfit_score      INTEGER DEFAULT 0,
                last_backup_success TEXT,
                last_backup_run     TEXT,
                next_backup         TEXT,
                backup_size_gb      REAL DEFAULT 0,
                last_antimalware    TEXT,
                next_antimalware    TEXT,
                resource_type       TEXT DEFAULT 'machine',
                agent_online        INTEGER,
                agent_os            TEXT,
                agent_last_seen     TEXT,
                recovery_points_count INTEGER DEFAULT 0,
                oldest_recovery_point TEXT,
                latest_recovery_point TEXT,
                archive_size_bytes  INTEGER DEFAULT 0,
                patch_status        TEXT,
                alerts              TEXT DEFAULT '[]',  -- JSON array
                visible             INTEGER DEFAULT 1,  -- 1 = visible en dashboard
                pinned              INTEGER DEFAULT 0,  -- 1 = fijada arriba
                notify_telegram     INTEGER DEFAULT 0,  -- 1 = enviar alertas Telegram
                tv_visible          INTEGER DEFAULT 1,  -- 1 = mostrar en Modo TV
                dashboard_order     INTEGER DEFAULT 9999,
                first_seen          TEXT,
                last_seen           TEXT,
                last_changed        TEXT,               -- última vez que algo cambió
                muted_until         TEXT,               -- ISO timestamp hasta cuándo silenciar
                tags                TEXT DEFAULT '[]'   -- JSON array de etiquetas
            );

            -- Historial: un registro cada vez que cambia algo relevante
            CREATE TABLE IF NOT EXISTS history (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                vm_id           TEXT NOT NULL,
                vm_name         TEXT,
                tenant_name     TEXT,
                timestamp       TEXT NOT NULL,
                field_changed   TEXT NOT NULL,          -- campo que cambió
                old_value       TEXT,
                new_value       TEXT,
                severity        TEXT DEFAULT 'info'     -- info | warning | critical
            );

            -- Configuración global del dashboard
            CREATE TABLE IF NOT EXISTS dashboard_config (
                key     TEXT PRIMARY KEY,
                value   TEXT NOT NULL
            );

            -- Índices
            CREATE INDEX IF NOT EXISTS idx_history_vm   ON history(vm_id);
            CREATE INDEX IF NOT EXISTS idx_history_ts   ON history(timestamp);
            CREATE INDEX IF NOT EXISTS idx_machines_tenant ON machines(tenant_id);

            -- ─── Registro de notificaciones enviadas (anti-spam) ───────────
            -- Una fila por (vm_id + alert_type). Se reutiliza mientras la
            -- condición siga activa; se marca resuelta cuando desaparece.
            CREATE TABLE IF NOT EXISTS notifications_sent (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                vm_id           TEXT NOT NULL,
                vm_name         TEXT,
                tenant_name     TEXT,
                alert_type      TEXT NOT NULL,   -- BACKUP_OVERDUE_25H | BACKUP_OVERDUE_48H |
                                                 -- CYBERFIT_LOW | STATUS_CRITICAL | etc.
                severity        TEXT NOT NULL,   -- warning | critical
                first_sent      TEXT NOT NULL,   -- ISO timestamp primer envío
                last_sent       TEXT NOT NULL,   -- ISO timestamp último envío
                send_count      INTEGER DEFAULT 1,
                acknowledged    INTEGER DEFAULT 0, -- 1 = operador lo atendió
                resolved_at     TEXT,              -- cuando la condición desapareció
                channel         TEXT DEFAULT 'telegram',
                extra_data      TEXT DEFAULT '{}'  -- JSON con detalles adicionales
            );

            -- ─── Historial de ejecuciones de respaldos (Task Manager / Activities) ───
            CREATE TABLE IF NOT EXISTS backup_executions (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                activity_id         TEXT UNIQUE,
                vm_id               TEXT,
                vm_name             TEXT,
                tenant_id           TEXT,
                tenant_name         TEXT,
                plan_name           TEXT,
                start_time          TEXT,
                end_time            TEXT,
                duration_seconds    INTEGER DEFAULT 0,
                result              TEXT NOT NULL, -- success | warning | failed
                error_message       TEXT,
                size_bytes          INTEGER DEFAULT 0,
                storage_target      TEXT DEFAULT 'cloud_acronis', -- local_ntfs | cloud_acronis
                bytes_processed     INTEGER DEFAULT 0,
                bytes_saved         INTEGER DEFAULT 0,
                speed_bps           REAL DEFAULT 0.0,
                bottleneck_source   INTEGER DEFAULT 0,
                bottleneck_dest     INTEGER DEFAULT 0,
                bottleneck_label    TEXT,
                run_mode            TEXT DEFAULT 'Scheduled',
                initiator           TEXT,
                task_id             TEXT,
                created_at          TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_exec_vm_id   ON backup_executions(vm_id);
            CREATE INDEX IF NOT EXISTS idx_exec_end_time ON backup_executions(end_time);
            CREATE INDEX IF NOT EXISTS idx_exec_tenant   ON backup_executions(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_exec_result   ON backup_executions(result);

            -- ─── Historial de capacidad de almacenamiento (NTFS local y Cloud) ───────
            CREATE TABLE IF NOT EXISTS storage_history (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id           TEXT,
                tenant_name         TEXT,
                storage_name        TEXT,
                storage_type        TEXT NOT NULL, -- local_ntfs | cloud_acronis
                total_bytes         INTEGER DEFAULT 0,
                used_bytes          INTEGER DEFAULT 0,
                free_bytes          INTEGER DEFAULT 0,
                usage_percent       REAL DEFAULT 0.0,
                timestamp           TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_storage_ts   ON storage_history(timestamp);
            CREATE INDEX IF NOT EXISTS idx_storage_type ON storage_history(storage_type);

            -- ─── Almacenamiento y cuotas por Tenant / Cliente ─────────────────────────
            CREATE TABLE IF NOT EXISTS tenant_storage (
                tenant_id           TEXT PRIMARY KEY,
                tenant_name         TEXT NOT NULL,
                kind                TEXT,
                total_bytes         INTEGER DEFAULT 0,
                local_bytes         INTEGER DEFAULT 0,
                cloud_bytes         INTEGER DEFAULT 0,
                vm_bytes            INTEGER DEFAULT 0,
                server_bytes        INTEGER DEFAULT 0,
                workstation_bytes   INTEGER DEFAULT 0,
                m365_bytes          INTEGER DEFAULT 0,
                quota_bytes         INTEGER,
                usage_percent       REAL DEFAULT 0.0,
                tenant_status       TEXT DEFAULT 'active',
                licenses_used       INTEGER DEFAULT 0,
                licenses_json       TEXT DEFAULT '{}',
                updated_at          TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_tenant_storage_name ON tenant_storage(tenant_name);

            -- ─── Destinos Multi-Canal de Notificaciones (Telegram, Email, etc.) ───
            CREATE TABLE IF NOT EXISTS notification_destinations (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                name          TEXT NOT NULL,
                channel_type  TEXT NOT NULL,                 -- telegram | email
                enabled       INTEGER DEFAULT 1,
                config        TEXT NOT NULL DEFAULT '{}',    -- JSON (chat_id, bot_token, to_emails, etc.)
                severities    TEXT NOT NULL DEFAULT '["critical","warning","resolved"]',
                alert_types   TEXT NOT NULL DEFAULT '[]',    -- JSON array, vacío = todos
                tenant_ids    TEXT NOT NULL DEFAULT '[]',    -- JSON array, vacío = todos
                created_at    TEXT NOT NULL,
                updated_at    TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_notif_dest_type ON notification_destinations(channel_type);
            CREATE INDEX IF NOT EXISTS idx_notif_dest_en   ON notification_destinations(enabled);

            -- ─── Auditoría de Envíos / Entregas por Destino ──────────────────────
            CREATE TABLE IF NOT EXISTS notification_deliveries (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                notification_id INTEGER,                     -- FK opcional notifications_sent.id
                destination_id  INTEGER,
                destination_name TEXT,
                channel_type    TEXT,
                alert_type      TEXT,
                severity        TEXT,
                recipient       TEXT,
                ok              INTEGER NOT NULL,            -- 1 = exitoso, 0 = falló
                error           TEXT,
                sent_at         TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_deliv_dest ON notification_deliveries(destination_id);
            CREATE INDEX IF NOT EXISTS idx_deliv_ts   ON notification_deliveries(sent_at);

            -- ─── Módulo de Seguridad & Amenazas (Ransomware, Antimalware, CyberFit, etc.) ───
            CREATE TABLE IF NOT EXISTS security_alerts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id        TEXT UNIQUE NOT NULL,      -- ID nativo de Acronis o hash único
                type            TEXT NOT NULL,             -- antimalware.ransomware_detected, etc.
                category        TEXT NOT NULL,             -- ransomware | malware | web_threat | vulnerability | cyberfit | system
                severity        TEXT NOT NULL,             -- critical | warning | info
                tenant_id       TEXT,
                tenant_name     TEXT,
                resource_id     TEXT,
                resource_name   TEXT,
                title           TEXT,
                details         TEXT,
                raw_json        TEXT DEFAULT '{}',
                status          TEXT DEFAULT 'active',     -- active | acknowledged | resolved
                first_seen      TEXT NOT NULL,
                last_seen       TEXT NOT NULL,
                acknowledged_at TEXT,
                resolved_at     TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_sec_alerts_status   ON security_alerts(status);
            CREATE INDEX IF NOT EXISTS idx_sec_alerts_category ON security_alerts(category);
            CREATE INDEX IF NOT EXISTS idx_sec_alerts_tenant   ON security_alerts(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_sec_alerts_res      ON security_alerts(resource_id);
        """)

    # Migraciones en caliente
    with get_conn() as conn:
        try:
            conn.execute("ALTER TABLE machines ADD COLUMN notify_telegram INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE machines ADD COLUMN muted_until TEXT")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE machines ADD COLUMN tags TEXT DEFAULT '[]'")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE machines ADD COLUMN last_backup_success_notified TEXT")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE machines ADD COLUMN tv_visible INTEGER DEFAULT 1")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE machines ADD COLUMN last_backup_run TEXT")
        except sqlite3.OperationalError:
            pass

        for col, col_type in [
            ("resource_type", "TEXT DEFAULT 'machine'"),
            ("agent_online", "INTEGER"),
            ("agent_os", "TEXT"),
            ("agent_last_seen", "TEXT"),
            ("recovery_points_count", "INTEGER DEFAULT 0"),
            ("oldest_recovery_point", "TEXT"),
            ("latest_recovery_point", "TEXT"),
            ("archive_size_bytes", "INTEGER DEFAULT 0"),
            ("patch_status", "TEXT"),
        ]:
            try:
                conn.execute(f"ALTER TABLE machines ADD COLUMN {col} {col_type}")
            except sqlite3.OperationalError:
                pass

        for col, col_type in [
            ("tenant_status", "TEXT DEFAULT 'active'"),
            ("licenses_used", "INTEGER DEFAULT 0"),
            ("licenses_json", "TEXT DEFAULT '{}'"),
        ]:
            try:
                conn.execute(f"ALTER TABLE tenant_storage ADD COLUMN {col} {col_type}")
            except sqlite3.OperationalError:
                pass

        for col, col_type in [
            ("storage_target", "TEXT DEFAULT 'cloud_acronis'"),
            ("bytes_processed", "INTEGER DEFAULT 0"),
            ("bytes_saved", "INTEGER DEFAULT 0"),
            ("speed_bps", "REAL DEFAULT 0.0"),
            ("bottleneck_source", "INTEGER DEFAULT 0"),
            ("bottleneck_dest", "INTEGER DEFAULT 0"),
            ("bottleneck_label", "TEXT"),
            ("run_mode", "TEXT DEFAULT 'Scheduled'"),
            ("initiator", "TEXT"),
            ("task_id", "TEXT"),
        ]:
            try:
                conn.execute(f"ALTER TABLE backup_executions ADD COLUMN {col} {col_type}")
            except sqlite3.OperationalError:
                pass

        _migrate_legacy_destinations(conn)

    print(f"[DB] Base de datos inicializada en: {DB_PATH}")

# ─────────────────────────── Máquinas ──────────────────────────────────────

def upsert_machine(vm: dict, now: str) -> List[dict]:
    """
    Inserta o actualiza una máquina.
    Detecta cambios y devuelve la lista de cambios encontrados.
    """
    changes = []
    alerts_json = json.dumps(vm.get('alerts', []), ensure_ascii=False)

    TRACKED_FIELDS = [
        'protection_status', 'cyberfit_score', 'agent_version',
        'protection_plan', 'last_backup_success', 'last_backup_run', 'alerts'
    ]

    with get_conn() as conn:
        existing = conn.execute(
            "SELECT * FROM machines WHERE vm_id = ?", (vm['vm_id'],)
        ).fetchone()

        if existing:
            # Detectar qué campos cambiaron (evitar ping-pong de agent_version Unknown/build)
            existing_alerts = existing['alerts'] or '[]'
            incoming_ver = vm.get('agent_version')
            existing_ver = existing['agent_version']
            if incoming_ver in (None, '', 'Unknown', 'Desconocido') and existing_ver:
                effective_ver = existing_ver
            elif existing_ver and '(' in str(existing_ver) and incoming_ver and '(' not in str(incoming_ver):
                effective_ver = existing_ver
            else:
                effective_ver = incoming_ver

            vm_data_flat = {
                'protection_status': vm.get('protection_status'),
                'cyberfit_score':    vm.get('cyberfit_score', 0),
                'agent_version':     effective_ver,
                'protection_plan':   vm.get('protection_plan'),
                'last_backup_success': vm.get('last_backup_success'),
                'last_backup_run':     vm.get('last_backup_run'),
                'alerts':            alerts_json,
            }
            for field in TRACKED_FIELDS:
                old_val = str(existing[field]) if existing[field] is not None else None
                new_val = str(vm_data_flat[field]) if vm_data_flat[field] is not None else None

                if old_val != new_val:
                    # Determinar severidad del cambio
                    sev = 'info'
                    if field == 'protection_status' and new_val in ('critical', 'warning'):
                        sev = new_val
                    elif field == 'alerts' and len(vm.get('alerts', [])) > 0:
                        sev = 'warning'

                    changes.append({
                        'vm_id':        vm['vm_id'],
                        'vm_name':      vm.get('name'),
                        'tenant_name':  vm.get('tenant_name'),
                        'timestamp':    now,
                        'field_changed': field,
                        'old_value':    old_val,
                        'new_value':    new_val,
                        'severity':     sev
                    })

            # Actualizar estado actual (preservando agent_version y backup_size_gb si el nuevo viene vacío o en 0)
            conn.execute("""
                UPDATE machines SET
                    name=?, tenant_id=?, tenant_name=?,
                    agent_version = CASE WHEN ? IS NOT NULL AND ? != 'Unknown' THEN ? ELSE COALESCE(agent_version, 'Desconocido') END,
                    protection_plan=?, protection_status=?, cyberfit_score=?,
                    last_backup_success=?, last_backup_run=?, next_backup=?,
                    backup_size_gb = CASE WHEN ? > 0 THEN ? ELSE COALESCE(backup_size_gb, 0) END,
                    last_antimalware=?, next_antimalware=?, resource_type=?, alerts=?,
                    last_seen=?,
                    last_changed = CASE WHEN ? > 0 THEN ? ELSE last_changed END
                WHERE vm_id=?
            """, (
                vm.get('name'), vm.get('tenant_id'), vm.get('tenant_name'),
                vm.get('agent_version'), vm.get('agent_version'), vm.get('agent_version'),
                vm.get('protection_plan'), vm.get('protection_status'), vm.get('cyberfit_score', 0),
                vm.get('last_backup_success'), vm.get('last_backup_run'), vm.get('next_backup'),
                vm.get('backup_size_gb', 0), vm.get('backup_size_gb', 0),
                vm.get('last_antimalware_scan'), vm.get('next_antimalware_scan'),
                vm.get('resource_type', 'machine'), alerts_json,
                now, len(changes), now, vm['vm_id']
            ))
        else:
            # Primera vez que vemos esta máquina
            conn.execute("""
                INSERT INTO machines (
                    vm_id, name, tenant_id, tenant_name, agent_version,
                    protection_plan, protection_status, cyberfit_score,
                    last_backup_success, last_backup_run, next_backup, backup_size_gb,
                    last_antimalware, next_antimalware, resource_type, alerts,
                    first_seen, last_seen, last_changed
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                vm['vm_id'], vm.get('name'), vm.get('tenant_id'),
                vm.get('tenant_name'), vm.get('agent_version'),
                vm.get('protection_plan'), vm.get('protection_status'),
                vm.get('cyberfit_score', 0), vm.get('last_backup_success'),
                vm.get('last_backup_run'), vm.get('next_backup'), vm.get('backup_size_gb', 0),
                vm.get('last_antimalware_scan'), vm.get('next_antimalware_scan'),
                vm.get('resource_type', 'machine'), alerts_json, now, now, now
            ))
            changes.append({
                'vm_id':        vm['vm_id'],
                'vm_name':      vm.get('name'),
                'tenant_name':  vm.get('tenant_name'),
                'timestamp':    now,
                'field_changed': 'NUEVO_EQUIPO',
                'old_value':    None,
                'new_value':    vm.get('protection_status'),
                'severity':     'info'
            })

        # Guardar cambios en historial
        if changes:
            conn.executemany("""
                INSERT INTO history (vm_id, vm_name, tenant_name, timestamp,
                    field_changed, old_value, new_value, severity)
                VALUES (:vm_id, :vm_name, :tenant_name, :timestamp,
                    :field_changed, :old_value, :new_value, :severity)
            """, changes)

    return changes


def get_all_machines() -> List[dict]:
    """Devuelve todas las máquinas con su estado actual."""
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM machines ORDER BY pinned DESC, dashboard_order ASC, name ASC
        """).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['alerts'] = json.loads(d.get('alerts') or '[]')
            result.append(d)
        return result


def get_machines_for_dashboard() -> List[dict]:
    """Solo las máquinas marcadas como visibles."""
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM machines WHERE visible=1
            ORDER BY pinned DESC, dashboard_order ASC, name ASC
        """).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['alerts'] = json.loads(d.get('alerts') or '[]')
            result.append(d)
        return result


def set_machine_visibility(vm_id: str, visible: bool, pinned: bool = None, notify: bool = None, muted_until: str = None):
    with get_conn() as conn:
        if pinned is not None:
            conn.execute(
                "UPDATE machines SET visible=?, pinned=? WHERE vm_id=?",
                (1 if visible else 0, 1 if pinned else 0, vm_id)
            )
        else:
            conn.execute(
                "UPDATE machines SET visible=? WHERE vm_id=?",
                (1 if visible else 0, vm_id)
            )
        if notify is not None:
            conn.execute(
                "UPDATE machines SET notify_telegram=? WHERE vm_id=?",
                (1 if notify else 0, vm_id)
            )
        if muted_until is not None:
            conn.execute(
                "UPDATE machines SET muted_until=? WHERE vm_id=?",
                (muted_until, vm_id)
            )


def set_backup_success_notified(vm_id: str, timestamp_iso: str):
    """Guarda el timestamp del último respaldo exitoso notificado para evitar notificaciones duplicadas."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE machines SET last_backup_success_notified=? WHERE vm_id=?",
            (timestamp_iso, vm_id)
        )


def set_bulk_notifications(notify: bool, tenant_id: str = None):
    """Activa o desactiva alertas masivamente."""
    with get_conn() as conn:
        q = "UPDATE machines SET notify_telegram = ?"
        params = [1 if notify else 0]
        if tenant_id:
            q += " WHERE tenant_id = ?"
            params.append(tenant_id)
        conn.execute(q, params)


def set_bulk_visibility(visible: bool, tenant_id: str = None):
    """Muestra u oculta equipos masivamente."""
    with get_conn() as conn:
        q = "UPDATE machines SET visible = ?"
        params = [1 if visible else 0]
        if tenant_id:
            q += " WHERE tenant_id = ?"
            params.append(tenant_id)
        conn.execute(q, params)

# ─────────────────────────── Historial ────────────────────────────────────

def get_history(vm_id: str = None, limit: int = 100, severity: str = None) -> List[dict]:
    """Obtiene el historial de cambios. Filtra por VM y/o severidad."""
    filters = []
    params = []

    if vm_id:
        filters.append("vm_id = ?")
        params.append(vm_id)
    if severity:
        filters.append("severity = ?")
        params.append(severity)

    where = ("WHERE " + " AND ".join(filters)) if filters else ""
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM history {where} ORDER BY timestamp DESC LIMIT ?",
            params
        ).fetchall()
        return [dict(r) for r in rows]


def get_history_summary() -> dict:
    """Resumen del historial: total cambios, por severidad, últimas 24h."""
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM history").fetchone()[0]
        critical = conn.execute(
            "SELECT COUNT(*) FROM history WHERE severity='critical'"
        ).fetchone()[0]
        warning = conn.execute(
            "SELECT COUNT(*) FROM history WHERE severity='warning'"
        ).fetchone()[0]
        last_24h = conn.execute(
            "SELECT COUNT(*) FROM history WHERE timestamp > datetime('now', '-1 day')"
        ).fetchone()[0]
        return {
            'total': total,
            'critical': critical,
            'warning': warning,
            'last_24h': last_24h
        }

# ─────────────────────────── Config Dashboard ──────────────────────────────

def get_config(key: str, default=None):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT value FROM dashboard_config WHERE key=?", (key,)
        ).fetchone()
        if row:
            try:
                return json.loads(row['value'])
            except Exception:
                return row['value']
        return default


def set_config(key: str, value):
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO dashboard_config (key, value) VALUES (?,?)",
            (key, json.dumps(value))
        )

# ─────────────────────── Config de Canales de Notificación ────────────────

_CHANNEL_DEFAULTS = {
    'telegram': {
        'enabled':   False,
        'bot_token': '',
        'chat_ids':  [],    # lista de strings
    },
    'email': {
        'enabled':        False,  # Alertas de monitoreo habilitadas
        'alerts_enabled': False,
        'smtp_host':      '',
        'smtp_port':      587,
        'smtp_user':      '',
        'smtp_pass':      '',   # se omite al devolver al frontend
        'from_email':     '',
        'to_emails':      [],   # lista de strings para alertas
        'use_tls':        True,
    }
}

def get_channel_config(channel: str) -> dict:
    """Retorna la config de un canal (telegram | email). Nunca devuelve None."""
    raw = get_config(f'channel_{channel}')
    default = dict(_CHANNEL_DEFAULTS.get(channel, {}))
    if raw and isinstance(raw, dict):
        default.update(raw)
    return default

def set_channel_config(channel: str, data: dict):
    """Guarda la config de un canal. Hace merge con los defaults y protege credenciales."""
    current = get_channel_config(channel)
    to_save = dict(data)
    if channel == 'email':
        if to_save.get('smtp_pass') in ('●●●●●●', '', None) and current.get('smtp_pass'):
            to_save['smtp_pass'] = current['smtp_pass']
        if 'enabled' in to_save and 'alerts_enabled' not in to_save:
            to_save['alerts_enabled'] = to_save['enabled']
        elif 'alerts_enabled' in to_save and 'enabled' not in to_save:
            to_save['enabled'] = to_save['alerts_enabled']
    current.update(to_save)
    set_config(f'channel_{channel}', current)

def get_channel_config_safe(channel: str) -> dict:
    """Igual que get_channel_config pero oculta smtp_pass para el frontend."""
    cfg = dict(get_channel_config(channel))
    if 'smtp_pass' in cfg:
        cfg['smtp_pass'] = '●●●●●●' if cfg['smtp_pass'] else ''
    return cfg

def get_smtp_config() -> dict:
    """Retorna la configuración de transporte del servidor SMTP."""
    cfg = get_channel_config('email')
    return {
        'smtp_host':  cfg.get('smtp_host', ''),
        'smtp_port':  int(cfg.get('smtp_port') or 587),
        'smtp_user':  cfg.get('smtp_user', ''),
        'smtp_pass':  cfg.get('smtp_pass', ''),
        'from_email': cfg.get('from_email', ''),
        'use_tls':    cfg.get('use_tls', True) if cfg.get('use_tls') is not None else True,
        'configured': bool(cfg.get('smtp_host'))
    }

def get_smtp_config_safe() -> dict:
    """Retorna la configuración del servidor SMTP ocultando la contraseña."""
    c = get_smtp_config()
    c['smtp_pass'] = '●●●●●●' if c.get('smtp_pass') else ''
    return c

def set_smtp_config(data: dict) -> dict:
    """Actualiza la configuración del servidor SMTP respetando contraseñas previas."""
    set_channel_config('email', data)
    return get_smtp_config_safe()

def get_alert_email_config() -> dict:
    """Retorna la configuración del módulo de alertas de monitoreo por correo."""
    cfg = get_channel_config('email')
    en = cfg.get('alerts_enabled')
    if en is None:
        en = cfg.get('enabled', False)
    return {
        'enabled': bool(en),
        'to_emails': cfg.get('to_emails', [])
    }

def set_alert_email_config(data: dict) -> dict:
    """Actualiza la activación y destinatarios de alertas de monitoreo por correo."""
    current = get_channel_config('email')
    if 'enabled' in data:
        current['enabled'] = bool(data['enabled'])
        current['alerts_enabled'] = bool(data['enabled'])
    if 'to_emails' in data:
        current['to_emails'] = data['to_emails']
    set_channel_config('email', current)
    return get_alert_email_config()

# ─────────────────────── Destinos Multi-Canal y Reglas ────────────────────

def _migrate_legacy_destinations(conn):
    """
    Migra configuraciones preexistentes de Telegram y Email a notification_destinations
    solo si la tabla está actualmente vacía.
    """
    try:
        count = conn.execute("SELECT COUNT(*) FROM notification_destinations").fetchone()[0]
        if count > 0:
            return

        now_iso = datetime.now(timezone.utc).isoformat()
        import notification_catalog as catalog
        all_sevs = json.dumps([s['key'] for s in catalog.SEVERITIES])

        # 1. Migrar Telegram
        raw_tg = None
        row = conn.execute("SELECT value FROM dashboard_config WHERE key='channel_telegram'").fetchone()
        if row:
            try:
                raw_tg = json.loads(row['value'])
            except Exception:
                pass

        tg_chats = []
        tg_token = ''
        tg_enabled = 1
        if isinstance(raw_tg, dict):
            tg_chats = raw_tg.get('chat_ids') or []
            tg_token = raw_tg.get('bot_token') or ''
            tg_enabled = 1 if raw_tg.get('enabled', True) else 0

        # Fallback a variables de entorno si no había en DB
        if not tg_chats:
            env_chats = [c.strip() for c in os.getenv('TELEGRAM_CHAT_ID', '').split(',') if c.strip()]
            if env_chats:
                tg_chats = env_chats
                tg_token = os.getenv('TELEGRAM_BOT_TOKEN', '')

        for idx, cid in enumerate(tg_chats, 1):
            cfg_obj = {'chat_id': cid, 'bot_token': tg_token}
            conn.execute("""
                INSERT INTO notification_destinations
                    (name, channel_type, enabled, config, severities, alert_types, tenant_ids, created_at, updated_at)
                VALUES (?, 'telegram', ?, ?, ?, '[]', '[]', ?, ?)
            """, (f"Canal Telegram #{idx} ({cid})", tg_enabled, json.dumps(cfg_obj), all_sevs, now_iso, now_iso))

        # 2. Migrar Email
        raw_em = None
        row_em = conn.execute("SELECT value FROM dashboard_config WHERE key='channel_email'").fetchone()
        if row_em:
            try:
                raw_em = json.loads(row_em['value'])
            except Exception:
                pass

        em_to = []
        em_en = 0
        if isinstance(raw_em, dict):
            em_to = raw_em.get('to_emails') or []
            em_en = 1 if (raw_em.get('alerts_enabled') or raw_em.get('enabled')) else 0

        if not em_to:
            env_to = [e.strip() for e in os.getenv('TO_EMAILS', '').split(',') if e.strip()]
            if env_to:
                em_to = env_to
                em_en = 1

        if em_to:
            cfg_obj = {'to_emails': em_to}
            conn.execute("""
                INSERT INTO notification_destinations
                    (name, channel_type, enabled, config, severities, alert_types, tenant_ids, created_at, updated_at)
                VALUES (?, 'email', ?, ?, ?, '[]', '[]', ?, ?)
            """, ("Email Alertas NOC", em_en, json.dumps(cfg_obj), all_sevs, now_iso, now_iso))

    except Exception as e:
        print(f"[DB MIGRATION WARN] Error migrando destinos legacy: {e}")


def _row_to_destination(row) -> dict:
    d = dict(row)
    for field in ('config', 'severities', 'alert_types', 'tenant_ids'):
        val = d.get(field)
        if isinstance(val, str):
            try:
                d[field] = json.loads(val)
            except Exception:
                d[field] = [] if field != 'config' else {}
        elif val is None:
            d[field] = [] if field != 'config' else {}
    return d


def list_destinations(enabled_only: bool = False) -> List[dict]:
    """Retorna la lista de destinos de notificación configurados."""
    with get_conn() as conn:
        q = "SELECT * FROM notification_destinations"
        if enabled_only:
            q += " WHERE enabled = 1"
        q += " ORDER BY id ASC"
        rows = conn.execute(q).fetchall()
        return [_row_to_destination(r) for r in rows]


def get_destination(dest_id: int) -> Optional[dict]:
    """Retorna un destino por ID."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM notification_destinations WHERE id = ?", (dest_id,)).fetchone()
        return _row_to_destination(row) if row else None


def create_destination(data: dict) -> dict:
    """Crea un nuevo destino de notificación."""
    import notification_catalog as catalog
    now_iso = datetime.now(timezone.utc).isoformat()
    name = (data.get('name') or 'Nuevo Destino').strip()
    ch_type = (data.get('channel_type') or 'telegram').strip().lower()
    enabled = 1 if data.get('enabled', True) else 0

    cfg = data.get('config') or {}
    if not isinstance(cfg, dict):
        cfg = {}

    severities = data.get('severities')
    if not isinstance(severities, list) or not severities:
        severities = [s['key'] for s in catalog.SEVERITIES]

    alert_types = data.get('alert_types')
    if not isinstance(alert_types, list):
        alert_types = []

    tenant_ids = data.get('tenant_ids')
    if not isinstance(tenant_ids, list):
        tenant_ids = []

    with get_conn() as conn:
        cursor = conn.execute("""
            INSERT INTO notification_destinations
                (name, channel_type, enabled, config, severities, alert_types, tenant_ids, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            name, ch_type, enabled,
            json.dumps(cfg),
            json.dumps(severities),
            json.dumps(alert_types),
            json.dumps(tenant_ids),
            now_iso, now_iso
        ))
        new_id = cursor.lastrowid
    return get_destination(new_id)


def update_destination(dest_id: int, data: dict) -> Optional[dict]:
    """Actualiza un destino existente."""
    current = get_destination(dest_id)
    if not current:
        return None

    now_iso = datetime.now(timezone.utc).isoformat()
    name = (data.get('name') if 'name' in data else current['name']).strip()
    ch_type = (data.get('channel_type') if 'channel_type' in data else current['channel_type']).strip().lower()
    enabled = 1 if (data.get('enabled') if 'enabled' in data else current['enabled']) else 0

    cfg = data.get('config') if 'config' in data else current['config']
    if not isinstance(cfg, dict):
        cfg = current['config']

    severities = data.get('severities') if 'severities' in data else current['severities']
    if not isinstance(severities, list):
        severities = current['severities']

    alert_types = data.get('alert_types') if 'alert_types' in data else current['alert_types']
    if not isinstance(alert_types, list):
        alert_types = current['alert_types']

    tenant_ids = data.get('tenant_ids') if 'tenant_ids' in data else current['tenant_ids']
    if not isinstance(tenant_ids, list):
        tenant_ids = current['tenant_ids']

    with get_conn() as conn:
        conn.execute("""
            UPDATE notification_destinations
            SET name=?, channel_type=?, enabled=?, config=?, severities=?,
                alert_types=?, tenant_ids=?, updated_at=?
            WHERE id=?
        """, (
            name, ch_type, enabled,
            json.dumps(cfg),
            json.dumps(severities),
            json.dumps(alert_types),
            json.dumps(tenant_ids),
            now_iso, dest_id
        ))
    return get_destination(dest_id)


def delete_destination(dest_id: int) -> bool:
    """Elimina un destino por ID."""
    with get_conn() as conn:
        r = conn.execute("DELETE FROM notification_destinations WHERE id = ?", (dest_id,))
        return r.rowcount > 0


def get_alert_rules() -> dict:
    """Retorna las reglas globales activas para cada tipo de alerta."""
    import notification_catalog as catalog
    stored = get_config('alert_rules', None)
    return catalog.merge_rules(stored)


def set_alert_rules(rules: dict) -> dict:
    """Guarda las reglas globales activas."""
    import notification_catalog as catalog
    cleaned = catalog.merge_rules(rules)
    set_config('alert_rules', cleaned)
    return cleaned


def log_delivery(notification_id: Optional[int], destination_id: int, destination_name: str,
                 channel_type: str, alert_type: str, severity: str,
                 recipient: str, ok: bool, error: str = None) -> int:
    """Registra en auditoría el intento de envío hacia un destino."""
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with get_conn() as conn:
            cursor = conn.execute("""
                INSERT INTO notification_deliveries
                    (notification_id, destination_id, destination_name, channel_type,
                     alert_type, severity, recipient, ok, error, sent_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                notification_id, destination_id, destination_name, channel_type,
                alert_type, severity, recipient, 1 if ok else 0, error, now_iso
            ))
            return cursor.lastrowid
    except Exception as e:
        print(f"[DELIVERY LOG ERROR] {e}")
        return 0


def get_deliveries(limit: int = 50) -> List[dict]:
    """Retorna los últimos registros de entrega de notificaciones."""
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM notification_deliveries
            ORDER BY id DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]

# ─────────────────────── Notificaciones (anti-spam) ───────────────────────

def get_active_notification(vm_id: str, alert_type: str) -> Optional[dict]:
    """Busca una notificación activa (no resuelta) para esta VM + tipo de alerta."""
    with get_conn() as conn:
        row = conn.execute(
            """SELECT * FROM notifications_sent
               WHERE vm_id=? AND alert_type=? AND resolved_at IS NULL""",
            (vm_id, alert_type)
        ).fetchone()
        return dict(row) if row else None


def upsert_notification(vm_id: str, vm_name: str, tenant_name: str,
                        alert_type: str, severity: str, now: str,
                        extra_data: dict = None) -> dict:
    """
    Crea o actualiza una notificación activa.
    - Si no existe: la crea (first_sent=now, send_count=1).
    - Si existe y resolved_at IS NULL: incrementa send_count y last_sent.
    Devuelve {'action': 'created'|'updated', 'send_count': N, 'first_sent': ISO}.
    """
    extra_json = json.dumps(extra_data or {})
    existing = get_active_notification(vm_id, alert_type)

    with get_conn() as conn:
        if existing:
            conn.execute("""
                UPDATE notifications_sent
                SET last_sent=?, send_count=send_count+1, severity=?,
                    vm_name=?, tenant_name=?, extra_data=?
                WHERE id=?
            """, (now, severity, vm_name, tenant_name, extra_json, existing['id']))
            return {
                'action':      'updated',
                'send_count':  existing['send_count'] + 1,
                'first_sent':  existing['first_sent'],
                'id':          existing['id']
            }
        else:
            cursor = conn.execute("""
                INSERT INTO notifications_sent
                    (vm_id, vm_name, tenant_name, alert_type, severity,
                     first_sent, last_sent, send_count, extra_data)
                VALUES (?,?,?,?,?,?,?,1,?)
            """, (vm_id, vm_name, tenant_name, alert_type, severity,
                  now, now, extra_json))
            return {
                'action':      'created',
                'send_count':  1,
                'first_sent':  now,
                'id':          cursor.lastrowid
            }


def resolve_notification(vm_id: str, alert_type: str, now: str) -> bool:
    """
    Marca como resuelta una notificación activa.
    Devuelve True si había una activa para resolver.
    """
    existing = get_active_notification(vm_id, alert_type)
    if not existing:
        return False
    with get_conn() as conn:
        conn.execute(
            "UPDATE notifications_sent SET resolved_at=? WHERE id=?",
            (now, existing['id'])
        )
    return True


def get_active_notifications(severity: str = None) -> List[dict]:
    """Lista todas las notificaciones activas (no resueltas, no acknowledged)."""
    with get_conn() as conn:
        q = """SELECT n.*, m.protection_status, m.cyberfit_score
               FROM notifications_sent n
               LEFT JOIN machines m ON n.vm_id = m.vm_id
               WHERE n.resolved_at IS NULL AND n.acknowledged = 0"""
        params = []
        if severity:
            q += " AND n.severity = ?"
            params.append(severity)
        q += " ORDER BY n.last_sent DESC"
        rows = conn.execute(q, params).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['extra_data'] = json.loads(d.get('extra_data') or '{}')
            result.append(d)
        return result


def acknowledge_notification(notif_id: int) -> bool:
    """Marca una notificación como atendida (acknowledged) desde el dashboard."""
    with get_conn() as conn:
        r = conn.execute(
            "UPDATE notifications_sent SET acknowledged=1 WHERE id=?", (notif_id,)
        )
        return r.rowcount > 0


def get_notifications_summary() -> dict:
    """Resumen de notificaciones activas para el dashboard."""
    with get_conn() as conn:
        active = conn.execute(
            "SELECT COUNT(*) FROM notifications_sent WHERE resolved_at IS NULL"
        ).fetchone()[0]
        critical = conn.execute(
            "SELECT COUNT(*) FROM notifications_sent WHERE resolved_at IS NULL AND severity='critical'"
        ).fetchone()[0]
        warning = conn.execute(
            "SELECT COUNT(*) FROM notifications_sent WHERE resolved_at IS NULL AND severity='warning'"
        ).fetchone()[0]
        resolved_24h = conn.execute(
            """SELECT COUNT(*) FROM notifications_sent
               WHERE resolved_at > datetime('now', '-1 day')"""
        ).fetchone()[0]
        return {
            'active': active, 'critical': critical,
            'warning': warning, 'resolved_24h': resolved_24h
        }


# ─────────────────────── Histórico de Ejecuciones (Activities) ─────────────

def insert_backup_execution(data: dict) -> bool:
    """
    Inserta o actualiza una ejecución de backup desde Task Manager API / Activities.
    Deduplica por activity_id y actualiza métricas finales si ya existía.
    """
    with get_conn() as conn:
        cursor = conn.execute("""
            INSERT INTO backup_executions (
                activity_id, vm_id, vm_name, tenant_id, tenant_name,
                plan_name, start_time, end_time, duration_seconds,
                result, error_message, size_bytes, storage_target,
                bytes_processed, bytes_saved, speed_bps,
                bottleneck_source, bottleneck_dest, bottleneck_label,
                run_mode, initiator, task_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(activity_id) DO UPDATE SET
                end_time = excluded.end_time,
                duration_seconds = excluded.duration_seconds,
                result = excluded.result,
                error_message = excluded.error_message,
                size_bytes = excluded.size_bytes,
                storage_target = excluded.storage_target,
                bytes_processed = excluded.bytes_processed,
                bytes_saved = excluded.bytes_saved,
                speed_bps = excluded.speed_bps,
                bottleneck_source = excluded.bottleneck_source,
                bottleneck_dest = excluded.bottleneck_dest,
                bottleneck_label = excluded.bottleneck_label,
                run_mode = excluded.run_mode,
                initiator = excluded.initiator,
                task_id = excluded.task_id
        """, (
            data.get('activity_id'),
            str(data.get('vm_id')).lower() if data.get('vm_id') else None,
            data.get('vm_name'),
            data.get('tenant_id'),
            data.get('tenant_name'),
            data.get('plan_name'),
            data.get('start_time'),
            data.get('end_time'),
            data.get('duration_seconds', 0),
            data.get('result', 'success'),
            data.get('error_message'),
            data.get('size_bytes', 0),
            data.get('storage_target', 'cloud_acronis'),
            data.get('bytes_processed', 0),
            data.get('bytes_saved', 0),
            data.get('speed_bps', 0.0),
            data.get('bottleneck_source', 0),
            data.get('bottleneck_dest', 0),
            data.get('bottleneck_label'),
            data.get('run_mode', 'Scheduled'),
            data.get('initiator'),
            data.get('task_id'),
            data.get('created_at', datetime.now(timezone.utc).isoformat())
        ))
        return cursor.rowcount > 0


def has_recent_backup_execution(vm_id: str, timestamp_iso: str, window_minutes: int = 30) -> bool:
    """
    Verifica si ya existe una ejecución real de Task Manager (activity_id sin prefijo 'base_')
    para la máquina dentro de una ventana de ±window_minutes respecto a timestamp_iso.
    """
    if not vm_id or not timestamp_iso:
        return False
    try:
        ts = datetime.fromisoformat(timestamp_iso.replace('Z', '+00:00'))
        start_w = (ts - timedelta(minutes=window_minutes)).isoformat()
        end_w = (ts + timedelta(minutes=window_minutes)).isoformat()
    except Exception:
        return False

    with get_conn() as conn:
        row = conn.execute("""
            SELECT 1 FROM backup_executions
            WHERE LOWER(vm_id) = LOWER(?)
              AND activity_id NOT LIKE 'base_%'
              AND COALESCE(end_time, start_time, created_at) BETWEEN ? AND ?
            LIMIT 1
        """, (vm_id, start_w, end_w)).fetchone()
        return row is not None


def get_machine_by_id_or_name(identifier: str) -> Optional[dict]:
    """
    Busca una máquina por su vm_id o nombre (insensible a mayúsculas/minúsculas).
    """
    if not identifier:
        return None
    with get_conn() as conn:
        row = conn.execute("""
            SELECT * FROM machines 
            WHERE LOWER(vm_id) = LOWER(?) OR LOWER(name) = LOWER(?)
            LIMIT 1
        """, (identifier, identifier)).fetchone()
        if not row:
            row = conn.execute("""
                SELECT * FROM machines 
                WHERE LOWER(name) LIKE LOWER(?)
                LIMIT 1
            """, (f"{identifier}%",)).fetchone()
        return dict(row) if row else None


def get_activity_details(identifier: str) -> Optional[dict]:
    """
    Busca los detalles completos de una ejecución de respaldo por activity_id, id o task_id.
    """
    if not identifier:
        return None
    with get_conn() as conn:
        row = conn.execute("""
            SELECT * FROM backup_executions 
            WHERE activity_id = ? OR task_id = ? OR id = ?
               OR LOWER(activity_id) = LOWER(?) OR LOWER(task_id) = LOWER(?)
            ORDER BY created_at DESC LIMIT 1
        """, (identifier, identifier, identifier, identifier, identifier)).fetchone()
        return dict(row) if row else None


def get_latest_activity_for_vm(vm_id_or_name: str) -> Optional[dict]:
    """
    Obtiene la última actividad registrada para una máquina virtual (prioriza actividades reales de Acronis).
    Resuelve el ID y Nombre de la máquina para búsquedas case-insensitive y enriquece métricas vacías.
    """
    if not vm_id_or_name:
        return None

    with get_conn() as conn:
        # 1. Resolver información de la máquina desde la tabla 'machines'
        mach_row = conn.execute("""
            SELECT vm_id, name, backup_size_gb, protection_plan, tenant_id, tenant_name, last_backup_success 
            FROM machines 
            WHERE LOWER(vm_id) = LOWER(?) OR LOWER(name) = LOWER(?)
            LIMIT 1
        """, (vm_id_or_name, vm_id_or_name)).fetchone()

        mach = dict(mach_row) if mach_row else None
        m_id = mach.get('vm_id') if mach else vm_id_or_name
        m_name = mach.get('name') if mach else vm_id_or_name

        # 2. Buscar primero actividades reales de Acronis (excluyendo 'base_%')
        row = conn.execute("""
            SELECT * FROM backup_executions 
            WHERE (
                LOWER(vm_id) = LOWER(?) OR LOWER(vm_id) = LOWER(?)
                OR LOWER(vm_name) = LOWER(?) OR LOWER(vm_name) = LOWER(?)
            ) AND activity_id NOT LIKE 'base_%'
            ORDER BY created_at DESC LIMIT 1
        """, (vm_id_or_name, m_id, vm_id_or_name, m_name)).fetchone()

        if not row and m_name:
            row = conn.execute("""
                SELECT * FROM backup_executions 
                WHERE LOWER(vm_name) LIKE LOWER(?) AND activity_id NOT LIKE 'base_%'
                ORDER BY created_at DESC LIMIT 1
            """, (f"{m_name}%",)).fetchone()

        # 3. Si no hay actividad real registrada, buscar registro base
        if not row:
            row = conn.execute("""
                SELECT * FROM backup_executions 
                WHERE (
                    LOWER(vm_id) = LOWER(?) OR LOWER(vm_id) = LOWER(?)
                    OR LOWER(vm_name) = LOWER(?) OR LOWER(vm_name) = LOWER(?)
                )
                ORDER BY created_at DESC LIMIT 1
            """, (vm_id_or_name, m_id, vm_id_or_name, m_name)).fetchone()

        if row:
            rec = dict(row)
            # Enriquecer métricas si vienen en 0 y la máquina tiene tamaño conocido
            if mach and (not rec.get('bytes_saved') or rec['bytes_saved'] == 0):
                size_gb = mach['backup_size_gb'] or 0
                if size_gb > 0:
                    rec['bytes_saved'] = int(size_gb * (1024**3))
                    if not rec.get('bytes_processed') or rec['bytes_processed'] == 0:
                        rec['bytes_processed'] = rec['bytes_saved']
            return rec

        # 4. Si no hay fila en backup_executions pero existe la máquina en 'machines'
        if mach and mach.get('last_backup_success'):
            size_b = int((mach.get('backup_size_gb') or 0) * (1024**3))
            p_lower = (mach.get('protection_plan') or '').lower()
            st_target = 'local_ntfs' if any(k in p_lower for k in ('[local]', 'local', 'ntfs', 'smb')) else 'cloud_acronis'
            return {
                'activity_id': f"synth_{mach['vm_id']}",
                'task_id': None,
                'vm_id': mach['vm_id'],
                'vm_name': mach['name'],
                'tenant_id': mach['tenant_id'],
                'tenant_name': mach['tenant_name'],
                'plan_name': mach['protection_plan'],
                'start_time': mach['last_backup_success'],
                'end_time': mach['last_backup_success'],
                'duration_seconds': 0,
                'result': 'success',
                'size_bytes': size_b,
                'bytes_processed': size_b,
                'bytes_saved': size_b,
                'speed_bps': 0.0,
                'storage_target': st_target,
                'created_at': mach['last_backup_success']
            }

        return None


def insert_storage_snapshot(data: dict) -> int:
    """
    Registra una muestra de capacidad de almacenamiento (NTFS o Cloud).
    """
    with get_conn() as conn:
        cursor = conn.execute("""
            INSERT INTO storage_history (
                tenant_id, tenant_name, storage_name, storage_type,
                total_bytes, used_bytes, free_bytes, usage_percent, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data.get('tenant_id'),
            data.get('tenant_name'),
            data.get('storage_name'),
            data.get('storage_type', 'local_ntfs'),
            data.get('total_bytes', 0),
            data.get('used_bytes', 0),
            data.get('free_bytes', 0),
            data.get('usage_percent', 0.0),
            data.get('timestamp', datetime.now(timezone.utc).isoformat())
        ))
        return cursor.lastrowid


def get_latest_storage_metrics() -> List[dict]:
    """
    Retorna la medición más reciente para cada almacenamiento registrado.
    """
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT s.*
            FROM storage_history s
            INNER JOIN (
                SELECT storage_name, MAX(timestamp) as max_ts
                FROM storage_history
                GROUP BY storage_name
            ) latest ON s.storage_name = latest.storage_name AND s.timestamp = latest.max_ts
            ORDER BY s.storage_type ASC, s.storage_name ASC
        """).fetchall()
        return [dict(r) for r in rows]


def get_backup_metrics(start_iso: str, end_iso: str, tenant_id: str = None, vm_ids: list = None) -> dict:
    """
    Calcula métricas agregadas de respaldos entre dos fechas (ISO) para el reporte,
    con soporte para filtrar por lista de máquinas seleccionadas (vm_ids).
    """
    where_clauses = ["created_at >= ?", "created_at <= ?"]
    params = [start_iso, end_iso]

    if tenant_id:
        where_clauses.append("tenant_id = ?")
        params.append(tenant_id)

    if vm_ids and len(vm_ids) > 0:
        placeholders = ','.join('?' for _ in vm_ids)
        where_clauses.append(f"vm_id IN ({placeholders})")
        params.extend(vm_ids)

    where_sql = " AND ".join(where_clauses)

    with get_conn() as conn:
        # 1. Conteo de ejecuciones y métricas de volumen/duración
        counts = conn.execute(f"""
            SELECT 
                COUNT(*) as total,
                SUM(CASE WHEN result = 'success' THEN 1 ELSE 0 END) as success,
                SUM(CASE WHEN result = 'warning' THEN 1 ELSE 0 END) as warning,
                SUM(CASE WHEN result = 'failed' THEN 1 ELSE 0 END) as failed,
                SUM(size_bytes) as total_size_bytes,
                AVG(duration_seconds) as avg_duration_seconds,
                SUM(duration_seconds) as total_duration_seconds
            FROM backup_executions
            WHERE {where_sql}
        """, params).fetchone()

        total = counts['total'] or 0
        success = counts['success'] or 0
        warning = counts['warning'] or 0
        failed = counts['failed'] or 0
        rate = round((success / total * 100.0), 1) if total > 0 else 100.0

        total_bytes = counts['total_size_bytes'] or 0
        avg_duration = round(counts['avg_duration_seconds'] or 0)
        total_duration = round(counts['total_duration_seconds'] or 0)

        # 2. Máquinas con problemas en el período
        affected_rows = conn.execute(f"""
            SELECT vm_id, vm_name, tenant_name, plan_name, result, error_message, end_time, created_at
            FROM backup_executions
            WHERE {where_sql} AND result IN ('failed', 'warning')
            ORDER BY created_at DESC
        """, params).fetchall()

        affected = [dict(r) for r in affected_rows]

        # 3. Equipos seleccionados y sus estados
        if vm_ids and len(vm_ids) > 0:
            m_placeholders = ','.join('?' for _ in vm_ids)
            m_query = f"SELECT * FROM machines WHERE vm_id IN ({m_placeholders})"
            m_params = list(vm_ids)
            if tenant_id:
                m_query += " AND tenant_id = ?"
                m_params.append(tenant_id)
            m_query += " ORDER BY name ASC"
        else:
            m_query = "SELECT * FROM machines WHERE visible=1"
            m_params = []
            if tenant_id:
                m_query += " AND tenant_id = ?"
                m_params.append(tenant_id)
            m_query += " ORDER BY name ASC"

        machines_rows = conn.execute(m_query, m_params).fetchall()
        machines = []
        for r in machines_rows:
            m = dict(r)

            # Conteo de respaldos realizados por esta máquina en el período
            exec_stats = conn.execute(f"""
                SELECT 
                    COUNT(*) as total_backups,
                    SUM(CASE WHEN result = 'success' THEN 1 ELSE 0 END) as success_runs,
                    SUM(CASE WHEN result = 'warning' THEN 1 ELSE 0 END) as warning_runs,
                    SUM(CASE WHEN result = 'failed' THEN 1 ELSE 0 END) as failed_runs
                FROM backup_executions
                WHERE (vm_id = ? OR vm_name = ?) AND created_at >= ? AND created_at <= ?
            """, (m['vm_id'], m['name'], start_iso, end_iso)).fetchone()

            tot_b = exec_stats['total_backups'] or 0
            succ_b = exec_stats['success_runs'] or 0
            warn_b = exec_stats['warning_runs'] or 0
            fail_b = exec_stats['failed_runs'] or 0

            # Si no hay ejecuciones registradas en la tabla pero tiene last_backup_success en el período
            if tot_b == 0 and m.get('last_backup_success'):
                lb = m.get('last_backup_success')
                if start_iso <= lb <= end_iso:
                    tot_b = 1
                    if m.get('protection_status') == 'critical':
                        fail_b = 1
                    elif m.get('protection_status') == 'warning':
                        warn_b = 1
                    else:
                        succ_b = 1

            m['backup_count'] = tot_b
            m['backup_count_success'] = succ_b
            m['backup_count_warning'] = warn_b
            m['backup_count_failed'] = fail_b

            if tot_b > 0:
                parts = []
                if succ_b > 0: parts.append(f"{succ_b} ✅")
                if warn_b > 0: parts.append(f"{warn_b} ⚠️")
                if fail_b > 0: parts.append(f"{fail_b} 🔴")
                m['backup_count_str'] = f"{tot_b} ({', '.join(parts)})"
            else:
                m['backup_count_str'] = "0"

            # Buscar última ejecución registrada para enriquecer con duración, tamaño y destino
            latest_exec = conn.execute("""
                SELECT activity_id, duration_seconds, size_bytes, result, error_message, end_time, storage_target,
                       bytes_processed, bytes_saved, speed_bps, bottleneck_source, bottleneck_dest, bottleneck_label,
                       run_mode, initiator, task_id
                FROM backup_executions
                WHERE (LOWER(vm_id) = LOWER(?) OR LOWER(vm_name) = LOWER(?)) AND activity_id NOT LIKE 'base_%'
                ORDER BY created_at DESC LIMIT 1
            """, (m['vm_id'], m['name'])).fetchone()
            if not latest_exec:
                latest_exec = conn.execute("""
                    SELECT activity_id, duration_seconds, size_bytes, result, error_message, end_time, storage_target,
                           bytes_processed, bytes_saved, speed_bps, bottleneck_source, bottleneck_dest, bottleneck_label,
                           run_mode, initiator, task_id
                    FROM backup_executions
                    WHERE LOWER(vm_id) = LOWER(?) OR LOWER(vm_name) = LOWER(?)
                    ORDER BY created_at DESC LIMIT 1
                """, (m['vm_id'], m['name'])).fetchone()

            plan_str = (m.get('protection_plan') or '').lower()
            policy_targets = get_config('policy_storage_targets', {}) or {}
            mapped_target = policy_targets.get(plan_str.strip())
            has_local_plan = (mapped_target == 'local_ntfs') or any(k in plan_str for k in ('[local]', 'local', 'ntfs', 'smb', 'disco local', 'carpeta local'))
            has_cloud_plan = (mapped_target == 'cloud_acronis') or any(k in plan_str for k in ('cloud', 'acronis')) or (';' in plan_str and has_local_plan) or (not has_local_plan)

            exec_target = latest_exec['storage_target'] if latest_exec and latest_exec['storage_target'] else None
            if exec_target == 'local_ntfs':
                has_local_plan = True

            # Detectar si el último intento programado falló (last_run > last_success_run)
            lr_iso = m.get('last_backup_run')
            ls_iso = m.get('last_backup_success')
            last_run_failed = False
            if lr_iso and (m.get('protection_status') or '').lower() not in ('in_progress', 'running'):
                try:
                    lr_dt = datetime.fromisoformat(lr_iso.replace('Z', '+00:00'))
                    ls_dt = datetime.fromisoformat(ls_iso.replace('Z', '+00:00')) if ls_iso else None
                    if ls_dt is None or lr_dt > ls_dt:
                        last_run_failed = True
                except Exception:
                    pass
            m['last_run_failed'] = last_run_failed

            if tot_b == 0 and not m.get('last_backup_success'):
                raw_sz = 0
            else:
                raw_sz = latest_exec['size_bytes'] if latest_exec and latest_exec['size_bytes'] else int((m.get('backup_size_gb') or 0) * (1024**3))

            m['latest_activity_id'] = latest_exec['activity_id'] if latest_exec else None
            m['latest_task_id'] = latest_exec['task_id'] if latest_exec else None
            m['latest_duration_seconds'] = latest_exec['duration_seconds'] if latest_exec else 0
            m['latest_size_bytes'] = raw_sz
            m['latest_bytes_processed'] = latest_exec['bytes_processed'] if latest_exec and latest_exec['bytes_processed'] else 0
            m['latest_bytes_saved'] = latest_exec['bytes_saved'] if latest_exec and latest_exec['bytes_saved'] else 0
            m['latest_speed_bps'] = latest_exec['speed_bps'] if latest_exec and latest_exec['speed_bps'] else 0.0
            m['latest_bottleneck_source'] = latest_exec['bottleneck_source'] if latest_exec and latest_exec['bottleneck_source'] else 0
            m['latest_bottleneck_dest'] = latest_exec['bottleneck_dest'] if latest_exec and latest_exec['bottleneck_dest'] else 0
            m['latest_bottleneck_label'] = latest_exec['bottleneck_label'] if latest_exec else None
            m['latest_run_mode'] = latest_exec['run_mode'] if latest_exec else 'Scheduled'
            m['latest_initiator'] = latest_exec['initiator'] if latest_exec else None
            m['latest_result'] = latest_exec['result'] if latest_exec else ('success' if m.get('protection_status') != 'critical' else 'warning')
            m['latest_error'] = latest_exec['error_message'] if latest_exec else None

            if has_local_plan and has_cloud_plan:
                m['storage_target'] = 'hybrid'
                m['latest_local_bytes'] = raw_sz
                m['latest_cloud_bytes'] = raw_sz
            elif has_local_plan:
                m['storage_target'] = 'local_ntfs'
                m['latest_local_bytes'] = raw_sz
                m['latest_cloud_bytes'] = 0
            else:
                m['storage_target'] = 'cloud_acronis'
                m['latest_cloud_bytes'] = raw_sz
                m['latest_local_bytes'] = 0

            machines.append(m)

        # Si no hubo ejecuciones directas en backup_executions para total_bytes, sumar desde machines
        if total_bytes == 0 and len(machines) > 0:
            total_bytes = sum(m.get('latest_size_bytes', 0) for m in machines)

        # Distribución de planes
        plans_dist = {}
        for m in machines:
            p = m.get('protection_plan') or 'Sin Plan'
            plans_dist[p] = plans_dist.get(p, 0) + 1

        return {
            'total_executions': total,
            'success_count': success,
            'warning_count': warning,
            'failed_count': failed,
            'success_rate': rate,
            'total_size_bytes': total_bytes,
            'avg_duration_seconds': avg_duration,
            'total_duration_seconds': total_duration,
            'affected_machines': affected,
            'total_machines': len(machines),
            'plans_distribution': plans_dist,
            'machines': machines
        }


# ─────────────────────── Configuración del Reporte ─────────────────────────

_REPORT_DEFAULTS = {
    'enabled': True,
    'day_of_week': 'mon',              # mon, tue, wed, thu, fri, sat, sun
    'time_utc4': '08:00',              # HH:MM en hora de Chile
    'emails': ['francisco@minio.cl', 'pablo@minio.cl'],
    'selected_vm_ids': [],             # Lista de IDs específicos (vacío = máquinas visibles en dashboard)
    'local_warn_pct': 85,
    'cloud_warn_pct': 90,
    'last_sent_date': ''               # YYYY-MM-DD para evitar duplicar envío
}

def get_report_config() -> dict:
    raw = get_config('weekly_report_config')
    cfg = dict(_REPORT_DEFAULTS)
    if raw and isinstance(raw, dict):
        cfg.update(raw)
    return cfg

def set_report_config(data: dict) -> dict:
    current = get_report_config()
    current.update(data)
    set_config('weekly_report_config', current)
    return current


# ────────────────── Almacenamiento & Cuotas por Tenant ──────────────────────

def upsert_tenant_storage(record: dict) -> bool:
    """Inserta o actualiza el registro de almacenamiento, cuota y licencias de un tenant/cliente."""
    now_iso = datetime.now(timezone.utc).isoformat()
    lic_json = json.dumps(record.get('licenses_json') or {}, ensure_ascii=False) if not isinstance(record.get('licenses_json'), str) else record.get('licenses_json')
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO tenant_storage (
                tenant_id, tenant_name, kind, total_bytes, local_bytes, cloud_bytes,
                vm_bytes, server_bytes, workstation_bytes, m365_bytes,
                quota_bytes, usage_percent, tenant_status, licenses_used, licenses_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET
                tenant_name = excluded.tenant_name,
                kind = excluded.kind,
                total_bytes = excluded.total_bytes,
                local_bytes = excluded.local_bytes,
                cloud_bytes = excluded.cloud_bytes,
                vm_bytes = excluded.vm_bytes,
                server_bytes = excluded.server_bytes,
                workstation_bytes = excluded.workstation_bytes,
                m365_bytes = excluded.m365_bytes,
                quota_bytes = excluded.quota_bytes,
                usage_percent = excluded.usage_percent,
                tenant_status = excluded.tenant_status,
                licenses_used = excluded.licenses_used,
                licenses_json = excluded.licenses_json,
                updated_at = excluded.updated_at
        """, (
            record.get('tenant_id'),
            record.get('tenant_name', 'Cliente Desconocido'),
            record.get('kind', 'customer'),
            int(record.get('total_bytes') or 0),
            int(record.get('local_bytes') or 0),
            int(record.get('cloud_bytes') or 0),
            int(record.get('vm_bytes') or 0),
            int(record.get('server_bytes') or 0),
            int(record.get('workstation_bytes') or 0),
            int(record.get('m365_bytes') or 0),
            int(record.get('quota_bytes')) if record.get('quota_bytes') is not None else None,
            float(record.get('usage_percent') or 0.0),
            record.get('tenant_status', 'active'),
            int(record.get('licenses_used') or 0),
            lic_json,
            record.get('updated_at') or now_iso
        ))
        return True


def update_machine_vault_metrics(entries: list) -> int:
    """Actualiza puntos de recuperación y tamaño de archivo en vault por máquina."""
    if not entries:
        return 0
    updated = 0
    with get_conn() as conn:
        for e in entries:
            rid = str(e.get('resource_id') or '').strip().lower()
            rname = str(e.get('resource_name') or '').strip()
            cnt = int(e.get('recovery_points_count') or 0)
            sz = int(e.get('archive_size_bytes') or 0)
            oldest = e.get('oldest_recovery_point')
            latest = e.get('latest_recovery_point')
            if rid:
                cur = conn.execute("""
                    UPDATE machines SET
                        recovery_points_count = ?,
                        archive_size_bytes = ?,
                        oldest_recovery_point = COALESCE(?, oldest_recovery_point),
                        latest_recovery_point = COALESCE(?, latest_recovery_point)
                    WHERE LOWER(vm_id) = ?
                """, (cnt, sz, oldest, latest, rid))
                if cur.rowcount > 0:
                    updated += cur.rowcount
                    continue
            if rname:
                cur = conn.execute("""
                    UPDATE machines SET
                        recovery_points_count = ?,
                        archive_size_bytes = ?,
                        oldest_recovery_point = COALESCE(?, oldest_recovery_point),
                        latest_recovery_point = COALESCE(?, latest_recovery_point)
                    WHERE LOWER(name) = LOWER(?)
                """, (cnt, sz, oldest, latest, rname))
                updated += cur.rowcount
    return updated


def update_machine_patch_status(entries: list) -> int:
    """Actualiza estado de parches/vulnerabilidades por máquina."""
    if not entries:
        return 0
    updated = 0
    with get_conn() as conn:
        for e in entries:
            rid = str(e.get('resource_id') or '').strip().lower()
            pstat = e.get('patch_status')
            if rid and pstat:
                cur = conn.execute(
                    "UPDATE machines SET patch_status = ? WHERE LOWER(vm_id) = ?",
                    (pstat, rid)
                )
                updated += cur.rowcount
    return updated


def get_all_tenant_storages() -> list[dict]:
    """Retorna todos los tenants con sus métricas de almacenamiento y cuota."""
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM tenant_storage
            ORDER BY total_bytes DESC, tenant_name ASC
        """).fetchall()
        return [dict(r) for r in rows]


def get_global_storage_summary() -> dict:
    """Calcula totales acumulados de almacenamiento de todos los clientes."""
    with get_conn() as conn:
        totals = conn.execute("""
            SELECT 
                COUNT(*) as total_tenants,
                SUM(total_bytes) as total_storage_bytes,
                SUM(local_bytes) as total_local_bytes,
                SUM(cloud_bytes) as total_cloud_bytes,
                SUM(vm_bytes) as total_vm_bytes,
                SUM(server_bytes) as total_server_bytes,
                SUM(workstation_bytes) as total_workstation_bytes,
                SUM(m365_bytes) as total_m365_bytes,
                SUM(CASE WHEN quota_bytes IS NOT NULL THEN quota_bytes ELSE 0 END) as total_quota_bytes
            FROM tenant_storage
        """).fetchone()

        return {
            'total_tenants': totals['total_tenants'] or 0,
            'total_storage_bytes': totals['total_storage_bytes'] or 0,
            'total_local_bytes': totals['total_local_bytes'] or 0,
            'total_cloud_bytes': totals['total_cloud_bytes'] or 0,
            'total_vm_bytes': totals['total_vm_bytes'] or 0,
            'total_server_bytes': totals['total_server_bytes'] or 0,
            'total_workstation_bytes': totals['total_workstation_bytes'] or 0,
            'total_m365_bytes': totals['total_m365_bytes'] or 0,
            'total_quota_bytes': totals['total_quota_bytes'] or 0
        }


# ─────────────────────── Módulo de Seguridad & Amenazas ──────────────────────

def upsert_security_alert(alert_data: dict) -> dict:
    """
    Inserta o actualiza una alerta de seguridad (ransomware, malware, etc.).
    Si ya existía y estaba resuelta, pero vuelve a reportarse activa, la reactiva.
    """
    now_iso = alert_data.get('last_seen') or datetime.now(timezone.utc).isoformat()
    first_seen = alert_data.get('first_seen') or now_iso
    alert_id = str(alert_data.get('alert_id'))
    atype = alert_data.get('type', 'security.alert')
    category = alert_data.get('category', 'other')
    severity = alert_data.get('severity', 'warning').lower()
    if severity not in ('critical', 'warning', 'info'):
        severity = 'critical' if severity in ('high', 'danger') else 'warning'

    tenant_id = alert_data.get('tenant_id') or ''
    tenant_name = alert_data.get('tenant_name') or ''
    resource_id = alert_data.get('resource_id') or ''
    resource_name = alert_data.get('resource_name') or ''
    title = alert_data.get('title') or atype
    details = alert_data.get('details') or ''
    raw_json = json.dumps(alert_data.get('raw_json') or {})
    status = alert_data.get('status', 'active')

    with get_conn() as conn:
        existing = conn.execute("SELECT * FROM security_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        if existing:
            new_status = 'active' if status == 'active' else existing['status']
            res_at = None if new_status == 'active' else existing['resolved_at']
            conn.execute("""
                UPDATE security_alerts
                SET severity = ?, tenant_id = ?, tenant_name = ?,
                    resource_id = ?, resource_name = ?, title = ?,
                    details = ?, raw_json = ?, status = ?,
                    last_seen = ?, resolved_at = ?
                WHERE alert_id = ?
            """, (
                severity, tenant_id, tenant_name,
                resource_id, resource_name, title,
                details, raw_json, new_status,
                now_iso, res_at, alert_id
            ))
            return {'id': existing['id'], 'alert_id': alert_id, 'is_new': False}
        else:
            cur = conn.execute("""
                INSERT INTO security_alerts (
                    alert_id, type, category, severity,
                    tenant_id, tenant_name, resource_id, resource_name,
                    title, details, raw_json, status,
                    first_seen, last_seen, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_id, atype, category, severity,
                tenant_id, tenant_name, resource_id, resource_name,
                title, details, raw_json, status,
                first_seen, now_iso, (now_iso if status == 'resolved' else None)
            ))
            return {'id': cur.lastrowid, 'alert_id': alert_id, 'is_new': True}


def get_security_alerts(status: str = None, category: str = None, severity: str = None,
                        tenant_id: str = None, search: str = None, limit: int = 150) -> List[dict]:
    """Lista incidentes de seguridad con filtros opcionales."""
    with get_conn() as conn:
        q = "SELECT * FROM security_alerts WHERE 1=1"
        params = []

        if status:
            if status == 'active':
                q += " AND status IN ('active', 'acknowledged')"
            else:
                q += " AND status = ?"
                params.append(status)

        if category and category != 'all':
            q += " AND category = ?"
            params.append(category)
        else:
            q += " AND category != 'backup'"

        if severity and severity != 'all':
            q += " AND severity = ?"
            params.append(severity)

        if tenant_id and tenant_id != 'all':
            q += " AND tenant_id = ?"
            params.append(tenant_id)

        if search:
            like = f"%{search.strip().lower()}%"
            q += " AND (LOWER(resource_name) LIKE ? OR LOWER(title) LIKE ? OR LOWER(details) LIKE ? OR LOWER(tenant_name) LIKE ?)"
            params.extend([like, like, like, like])

        q += " ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, " \
             "CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, " \
             "last_seen DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(q, params).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            try:
                d['raw_json'] = json.loads(d.get('raw_json') or '{}')
            except Exception:
                d['raw_json'] = {}
            result.append(d)
        return result


def get_active_backup_alerts_by_resource() -> tuple:
    """
    Devuelve (by_id, by_name) con alertas nativas activas de categoría 'backup' o 'system'
    para enriquecer las tarjetas de equipos con el motivo exacto devuelto por Acronis.
    """
    by_id = {}
    by_name = {}
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT alert_id, type, category, severity, resource_id, resource_name,
                   title, details, first_seen, last_seen
            FROM security_alerts
            WHERE status IN ('active', 'acknowledged')
              AND category IN ('backup', 'system')
            ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END, last_seen DESC
        """).fetchall()
        for r in rows:
            item = {
                'alert_id': r['alert_id'],
                'type': r['type'],
                'category': r['category'],
                'severity': r['severity'],
                'title': r['title'],
                'details': r['details'],
                'first_seen': r['first_seen'],
                'last_seen': r['last_seen'],
            }
            rid = str(r['resource_id'] or '').strip().lower()
            rname = str(r['resource_name'] or '').strip().lower()
            if rid and rid != 'n/a':
                by_id.setdefault(rid, []).append(item)
            if rname and rname != 'n/a':
                by_name.setdefault(rname, []).append(item)
    return by_id, by_name


def get_security_summary() -> dict:
    """Calcula KPIs agregados para el panel de seguridad."""
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT category, severity, status, COUNT(*) as cnt
            FROM security_alerts
            WHERE status != 'resolved' AND category != 'backup'
            GROUP BY category, severity, status
        """).fetchall()

        total_active = 0
        ransomware_count = 0
        malware_count = 0
        web_threats_count = 0
        cyberfit_low_count = 0
        vulnerabilities_count = 0
        critical_count = 0
        warning_count = 0

        for r in rows:
            cnt = r['cnt']
            total_active += cnt
            cat = r['category']
            sev = r['severity']
            if cat == 'ransomware':
                ransomware_count += cnt
            elif cat == 'malware':
                malware_count += cnt
            elif cat == 'web_threat':
                web_threats_count += cnt
            elif cat == 'cyberfit':
                cyberfit_low_count += cnt
            elif cat == 'vulnerability':
                vulnerabilities_count += cnt

            if sev == 'critical':
                critical_count += cnt
            elif sev == 'warning':
                warning_count += cnt

        resolved_24h = conn.execute("""
            SELECT COUNT(*) FROM security_alerts
            WHERE status = 'resolved' AND resolved_at > datetime('now', '-1 day')
        """).fetchone()[0]

        return {
            'total_active': total_active,
            'ransomware_count': ransomware_count,
            'malware_count': malware_count,
            'web_threats_count': web_threats_count,
            'cyberfit_low_count': cyberfit_low_count,
            'vulnerabilities_count': vulnerabilities_count,
            'critical_count': critical_count,
            'warning_count': warning_count,
            'resolved_24h': resolved_24h
        }


def acknowledge_security_alert(alert_id: str) -> bool:
    """Marca un incidente de seguridad como atendido por el operador."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        r = conn.execute(
            "UPDATE security_alerts SET status='acknowledged', acknowledged_at=? WHERE alert_id=?",
            (now_iso, alert_id)
        )
        return r.rowcount > 0


def resolve_security_alert(alert_id: str, now_iso: str = None) -> bool:
    """Marca un incidente de seguridad como resuelto."""
    now_iso = now_iso or datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        r = conn.execute(
            "UPDATE security_alerts SET status='resolved', resolved_at=? WHERE alert_id=?",
            (now_iso, alert_id)
        )
        return r.rowcount > 0


def resolve_security_alerts_not_in(active_alert_ids: List[str], now_iso: str = None, category_filter: str = None) -> int:
    """Resuelve alertas nativas que ya no están activas en Acronis."""
    now_iso = now_iso or datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        q = "UPDATE security_alerts SET status='resolved', resolved_at=? WHERE status != 'resolved'"
        params = [now_iso]
        if category_filter:
            q += " AND category = ?"
            params.append(category_filter)
        else:
            # Por defecto no resolver alertas generadas internamente por CyberFit
            q += " AND category != 'cyberfit'"
        if active_alert_ids:
            placeholders = ','.join('?' for _ in active_alert_ids)
            q += f" AND alert_id NOT IN ({placeholders})"
            params.extend(active_alert_ids)
        r = conn.execute(q, params)
        return r.rowcount


def get_security_config() -> dict:
    """Obtiene la configuración de canales para notificaciones de seguridad."""
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM dashboard_config WHERE key='security_notify_config'").fetchone()
        if row:
            try:
                return json.loads(row['value'])
            except Exception:
                pass
        return {
            'notify_telegram': True,
            'notify_email': True,
            'ransomware_immediate': True,
            'notify_antimalware': True,
            'notify_web_threats': True,
            'notify_cyberfit': True,
            'notify_vulnerabilities': False
        }


def set_security_config(cfg: dict) -> dict:
    """Guarda la configuración de canales para notificaciones de seguridad."""
    current = get_security_config()
    current.update(cfg)
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO dashboard_config (key, value) VALUES ('security_notify_config', ?)",
            (json.dumps(current),)
        )
    return current


# ─────────────────────── Modo TV / Centro de Monitoreo ─────────────────────────

def get_tv_config() -> dict:
    """Obtiene la configuración del modo TV."""
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM dashboard_config WHERE key='tv_monitor_config'").fetchone()
        if row:
            try:
                return json.loads(row['value'])
            except Exception:
                pass
    return {
        'screen_name': 'NOC Central - Philco ATV20',
        'rotation_interval': 15,          # segundos por página
        'only_incidents': False,          # True: solo advertencias y críticos
        'min_interrupt_severity': 'critical', # 'critical' o 'warning' para interrumpir rotación
        'takeover_duration': 12,          # segundos que dura la pantalla de incidente
        'audio_enabled': False,           # sonido desactivado por defecto
        'grid_columns': 3,                # columnas de cuadrícula (2 a 6)
        'grid_rows': 2,                   # filas de cuadrícula (1 a 4)
        'grid_density': 'auto',           # auto | compact | comfortable
        'cards_per_page': 6,              # tarjetas por página (grid_columns * grid_rows)
        'tenant_filter': '',              # filtro por cliente opcional
        'theme': 'dark-backupcode',
        'auto_refresh_seconds': 10        # frecuencia de consulta al backend
    }


def set_tv_config(cfg: dict) -> dict:
    """Guarda la configuración del modo TV."""
    current = get_tv_config()
    current.update(cfg)
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO dashboard_config (key, value) VALUES ('tv_monitor_config', ?)",
            (json.dumps(current),)
        )
    return current


def get_tv_machines_selection(tenant_id: str = None) -> list:
    """Devuelve el inventario completo de equipos con su estado de selección para Modo TV."""
    with get_conn() as conn:
        q = """
            SELECT vm_id, name, tenant_id, tenant_name, protection_plan, 
                   protection_status, cyberfit_score, last_backup_success, tv_visible
            FROM machines
        """
        params = []
        if tenant_id:
            q += " WHERE tenant_id = ?"
            params.append(tenant_id)
        q += " ORDER BY tenant_name ASC, name ASC"
        rows = conn.execute(q, params).fetchall()
        return [dict(r) for r in rows]


def set_machine_tv_visibility(vm_id: str, tv_visible: bool) -> bool:
    """Actualiza la visibilidad de una máquina específica para el Modo TV."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE machines SET tv_visible = ? WHERE vm_id = ?",
            (1 if tv_visible else 0, vm_id)
        )
        return True


def set_bulk_tv_visibility(tv_visible: bool, tenant_id: str = None, vm_ids: list = None) -> int:
    """Actualiza masivamente la visibilidad de equipos en el Modo TV."""
    with get_conn() as conn:
        if vm_ids and isinstance(vm_ids, list):
            placeholders = ','.join(['?'] * len(vm_ids))
            conn.execute(
                f"UPDATE machines SET tv_visible = ? WHERE vm_id IN ({placeholders})",
                [1 if tv_visible else 0] + vm_ids
            )
            return len(vm_ids)
        elif tenant_id:
            cur = conn.execute(
                "UPDATE machines SET tv_visible = ? WHERE tenant_id = ?",
                (1 if tv_visible else 0, tenant_id)
            )
            return cur.rowcount
        else:
            cur = conn.execute(
                "UPDATE machines SET tv_visible = ?",
                (1 if tv_visible else 0,)
            )
            return cur.rowcount


def get_tv_data(tenant_id: str = None, only_incidents: bool = False, filter_tv_selected: bool = True) -> dict:
    """
    Genera el payload optimizado para la pantalla TV (Philco ATV20).
    Calcula severidades operativas, incidentes, duración y estado de frescura sin sobrecargar el cliente.
    Por defecto solo incluye equipos seleccionados con tv_visible = 1.
    """
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    with get_conn() as conn:
        # 1. Incidentes de seguridad activos
        sec_rows = conn.execute("""
            SELECT * FROM security_alerts 
            WHERE status='active'
            ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END,
                     last_seen DESC
        """).fetchall()

        security_alerts_by_resource = {}
        critical_security_events = []
        ransomware_active = 0
        malware_active = 0

        for r in sec_rows:
            d = dict(r)
            res_id = d.get('resource_id')
            if res_id and res_id not in security_alerts_by_resource:
                security_alerts_by_resource[res_id] = d

            cat = (d.get('category') or '').lower()
            sev = (d.get('severity') or '').lower()
            if cat == 'ransomware':
                ransomware_active += 1
            elif cat == 'antimalware':
                malware_active += 1

            if sev == 'critical' or cat == 'ransomware':
                critical_security_events.append({
                    'id': f"sec_{d['id']}",
                    'source': 'security_alert',
                    'category': cat,
                    'title': d.get('title') or 'Amenaza de Seguridad Detectada',
                    'machine_id': d.get('resource_id'),
                    'machine_name': d.get('resource_name') or 'Dispositivo',
                    'tenant_name': d.get('tenant_name') or 'Cliente',
                    'severity': 'critical',
                    'timestamp': d.get('last_seen') or d.get('first_seen'),
                    'details': d.get('details') or ''
                })

        # 2. Notificaciones activas para obtener tiempos de inicio de incidentes
        notif_rows = conn.execute("""
            SELECT vm_id, alert_type, severity, first_sent 
            FROM notifications_sent 
            WHERE resolved_at IS NULL
        """).fetchall()
        active_notifs = {}
        for nr in notif_rows:
            vid = nr['vm_id']
            if vid not in active_notifs:
                active_notifs[vid] = []
            active_notifs[vid].append(dict(nr))

        # 3. Recuperaciones recientes (últimos 45 minutos)
        recovery_cutoff = (now - timedelta(minutes=45)).isoformat()
        rec_rows = conn.execute("""
            SELECT vm_id, vm_name, tenant_name, alert_type, severity, resolved_at 
            FROM notifications_sent 
            WHERE resolved_at IS NOT NULL AND resolved_at >= ?
            ORDER BY resolved_at DESC LIMIT 10
        """, (recovery_cutoff,)).fetchall()
        recent_recoveries = [dict(r) for r in rec_rows]

        # 4. Consulta de máquinas (con filtro tv_visible si está habilitado)
        conditions = []
        params = []
        if filter_tv_selected:
            conditions.append("tv_visible = 1")
        if tenant_id:
            conditions.append("tenant_id = ?")
            params.append(tenant_id)

        where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT * FROM machines{where_clause} ORDER BY pinned DESC, dashboard_order ASC, name ASC"

        mach_rows = conn.execute(query, params).fetchall()

    # Procesamiento y cálculo de prioridades operativas
    processed_machines = []
    stat_total = len(mach_rows)
    stat_crit = 0
    stat_warn = 0
    stat_ok = 0
    stat_unprotected = 0
    stat_backup_failed = 0
    latest_update = None
    critical_machine_events = []

    for row in mach_rows:
        m = dict(row)
        m_id = m.get('vm_id')
        m_name = m.get('name') or m_id
        t_name = m.get('tenant_name') or 'Cliente'
        plan = m.get('protection_plan') or 'Sin Plan'
        pstatus = (m.get('protection_status') or 'unknown').lower()
        last_b_iso = m.get('last_backup_success')
        last_seen_iso = m.get('last_seen') or m.get('last_changed')

        if last_seen_iso and (not latest_update or last_seen_iso > latest_update):
            latest_update = last_seen_iso

        hours_since_backup = None
        if last_b_iso:
            try:
                clean_iso = last_b_iso.replace('Z', '+00:00')
                dt_b = datetime.fromisoformat(clean_iso)
                if dt_b.tzinfo is None:
                    dt_b = dt_b.replace(tzinfo=timezone.utc)
                hours_since_backup = max(0.0, (now - dt_b).total_seconds() / 3600.0)
            except Exception:
                pass

        plan_lower = plan.lower()
        has_plan = plan_lower not in ('sin plan', 'no plan', '', 'none')
        plan_has_backup = any(k in plan_lower for k in ('backup', 'respaldo', 'complete', 'sql', 'pst', 'archivos', 'entire', 'prospecto', 'servidor')) or bool(m.get('backup_size_gb')) or bool(last_b_iso)

        # Severidad original de la plataforma Acronis
        platform_severity = pstatus if pstatus in ('critical', 'warning', 'ok') else ('warning' if not has_plan else 'unknown')

        # Prioridad operativa para pantalla TV
        sec_alert = security_alerts_by_resource.get(m_id)
        operational_priority = 'ok'
        issue_title = "Protegido"
        issue_description = "Políticas y respaldos al día"

        if sec_alert and (sec_alert.get('severity') == 'critical' or sec_alert.get('category') == 'ransomware'):
            operational_priority = 'critical'
            issue_title = sec_alert.get('title') or "Amenaza Crítica Detectada"
            issue_description = sec_alert.get('details') or "Incidente de seguridad activo en el endpoint"
        elif pstatus == 'critical':
            operational_priority = 'critical'
            issue_title = "Protección Crítica"
            issue_description = "Acronis reporta estado crítico en las políticas del equipo"
        elif plan_has_backup and hours_since_backup is not None and hours_since_backup >= 48:
            operational_priority = 'critical'
            stat_backup_failed += 1
            issue_title = f"Respaldo Crítico ({int(hours_since_backup)}h)"
            issue_description = f"Sin respaldo exitoso desde hace {int(hours_since_backup)} horas (>48h)"
        elif sec_alert:
            operational_priority = 'warning'
            issue_title = sec_alert.get('title') or "Advertencia de Seguridad"
            issue_description = sec_alert.get('details') or "Alerta de seguridad activa"
        elif pstatus == 'warning':
            operational_priority = 'warning'
            issue_title = "Advertencia de Protección"
            issue_description = "Acronis reporta advertencia en estado o tareas"
        elif plan_has_backup and hours_since_backup is not None and hours_since_backup >= 25:
            operational_priority = 'warning'
            stat_backup_failed += 1
            issue_title = f"Respaldo Atrasado ({int(hours_since_backup)}h)"
            issue_description = f"Último respaldo hace {int(hours_since_backup)} horas (>25h)"
        elif not has_plan:
            operational_priority = 'warning'
            stat_unprotected += 1
            issue_title = "Sin Plan de Protección"
            issue_description = "Equipo sin directiva ni plan asignado en la consola"
        elif m.get('cyberfit_score', 0) > 0 and m.get('cyberfit_score', 0) < 600:
            operational_priority = 'warning'
            issue_title = f"CyberFit Bajo ({m.get('cyberfit_score')}/600)"
            issue_description = "Puntaje de postura de seguridad bajo el umbral recomendado"
        else:
            operational_priority = 'ok'

        if operational_priority == 'critical':
            stat_crit += 1
        elif operational_priority == 'warning':
            stat_warn += 1
        else:
            stat_ok += 1

        incident_duration_str = None
        incident_start_iso = None
        if operational_priority in ('critical', 'warning'):
            m_notifs = active_notifs.get(m_id, [])
            if m_notifs:
                incident_start_iso = m_notifs[0].get('first_sent')
            elif sec_alert and sec_alert.get('first_seen'):
                incident_start_iso = sec_alert.get('first_seen')
            elif hours_since_backup and hours_since_backup >= 25:
                overdue_h = int(hours_since_backup - 24)
                incident_duration_str = f"{overdue_h}h vencido"

            if incident_start_iso and not incident_duration_str:
                try:
                    dt_inc = datetime.fromisoformat(incident_start_iso.replace('Z', '+00:00'))
                    if dt_inc.tzinfo is None:
                        dt_inc = dt_inc.replace(tzinfo=timezone.utc)
                    sec_diff = max(0, int((now - dt_inc).total_seconds()))
                    if sec_diff < 3600:
                        incident_duration_str = f"{sec_diff // 60}m"
                    elif sec_diff < 86400:
                        h = sec_diff // 3600
                        m_rem = (sec_diff % 3600) // 60
                        incident_duration_str = f"{h}h {m_rem}m"
                    else:
                        d = sec_diff // 86400
                        h_rem = (sec_diff % 86400) // 3600
                        incident_duration_str = f"{d}d {h_rem}h"
                except Exception:
                    pass

        last_b_formatted = "Sin registro"
        if hours_since_backup is not None:
            if hours_since_backup < 1:
                last_b_formatted = f"Hace {int(hours_since_backup * 60)} min"
            elif hours_since_backup < 24:
                last_b_formatted = f"Hace {int(hours_since_backup)}h"
            elif hours_since_backup < 48:
                last_b_formatted = f"Ayer ({int(hours_since_backup)}h)"
            else:
                last_b_formatted = f"Hace {int(hours_since_backup // 24)}d ({int(hours_since_backup)}h)"

        if operational_priority == 'critical':
            critical_machine_events.append({
                'id': f"mach_{m_id}",
                'source': 'machine_critical',
                'category': 'critical_protection',
                'title': issue_title,
                'machine_id': m_id,
                'machine_name': m_name,
                'tenant_name': t_name,
                'severity': 'critical',
                'timestamp': incident_start_iso or now_iso,
                'details': issue_description
            })

        processed_machines.append({
            'vm_id': m_id,
            'name': m_name,
            'tenant_id': m.get('tenant_id'),
            'tenant_name': t_name,
            'protection_plan': plan,
            'platform_severity': platform_severity,
            'operational_priority': operational_priority,
            'issue_title': issue_title,
            'issue_description': issue_description,
            'last_backup_iso': last_b_iso,
            'last_backup_formatted': last_b_formatted,
            'hours_since_backup': round(hours_since_backup, 1) if hours_since_backup is not None else None,
            'incident_duration': incident_duration_str or 'Activo',
            'cyberfit_score': m.get('cyberfit_score', 0),
            'agent_version': m.get('agent_version') or 'N/A',
            'pinned': bool(m.get('pinned'))
        })

    if only_incidents:
        display_machines = [m for m in processed_machines if m['operational_priority'] in ('critical', 'warning')]
    else:
        prio_order = {'critical': 0, 'warning': 1, 'ok': 2}
        display_machines = sorted(
            processed_machines,
            key=lambda x: (0 if x['pinned'] else 1, prio_order.get(x['operational_priority'], 3), x['name'].lower())
        )

    data_age_sec = 0
    if latest_update:
        try:
            dt_up = datetime.fromisoformat(latest_update.replace('Z', '+00:00'))
            if dt_up.tzinfo is None:
                dt_up = dt_up.replace(tzinfo=timezone.utc)
            data_age_sec = max(0, int((now - dt_up).total_seconds()))
        except Exception:
            pass

    all_critical_events = critical_security_events + critical_machine_events

    return {
        'stats': {
            'total_machines': stat_total,
            'critical_count': stat_crit,
            'warning_count': stat_warn,
            'ok_count': stat_ok,
            'unprotected_count': stat_unprotected,
            'backup_failed_count': stat_backup_failed,
            'ransomware_count': ransomware_active,
            'malware_count': malware_active,
            'security_alerts_count': len(sec_rows)
        },
        'machines': display_machines,
        'critical_events': all_critical_events,
        'recent_recoveries': recent_recoveries,
        'server_time': now_iso,
        'last_sync': latest_update or now_iso,
        'data_age_seconds': data_age_sec,
        'is_stale': data_age_sec > 180
    }


def prune_old_records(retention_days: int = 90) -> dict:
    """
    Elimina registros históricos antiguos (history, storage_history, notification_deliveries)
    mayores a retention_days y ejecuta WAL checkpoint para compactar el archivo WAL.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(retention_days)))).isoformat()
    deleted = {'history': 0, 'storage_history': 0, 'notification_deliveries': 0}
    with get_conn() as conn:
        deleted['history'] = conn.execute(
            "DELETE FROM history WHERE timestamp < ?", (cutoff,)
        ).rowcount
        deleted['storage_history'] = conn.execute(
            "DELETE FROM storage_history WHERE timestamp < ?", (cutoff,)
        ).rowcount
        deleted['notification_deliveries'] = conn.execute(
            "DELETE FROM notification_deliveries WHERE sent_at < ?", (cutoff,)
        ).rowcount
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return deleted



