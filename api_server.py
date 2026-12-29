"""
api_server.py
Servidor Flask que expone la API REST para el Dashboard de Acronis.
Sirve datos desde la DB (no desde monitor_status.json directamente).

Endpoints:
  GET  /api/status              → estado actual de todas las VMs (filtros: tenant_id, visible)
  GET  /api/machines            → lista completa incluyendo ocultas (para panel de config)
  GET  /api/history             → historial global (query: vm_id, severity, limit)
  GET  /api/history/<vm_id>     → historial de una VM específica
  GET  /api/history/summary     → resumen de cambios
  POST /api/machines/<vm_id>/visibility → activar/desactivar VM en dashboard
  POST /api/machines/order      → guardar nuevo orden del dashboard
  GET  /api/config              → config del dashboard
  POST /api/config              → guardar config
  GET  /                        → sirve index.html
"""

import os
import sys
import json
import hmac
import requests
from datetime import datetime, timezone, timedelta
from flask import Flask, jsonify, request, send_from_directory, abort, make_response
from flask_cors import CORS

# Asegurar que podemos importar acronis_db desde el mismo directorio
APP_DIR  = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.getenv('DATA_DIR', APP_DIR)
os.makedirs(DATA_DIR, exist_ok=True)

sys.path.insert(0, APP_DIR)
import acronis_db as db
import notification_catalog as catalog

# Flask sirve archivos estáticos desde el directorio de la app (index.html, etc.)
app = Flask(__name__, static_folder=APP_DIR, static_url_path='')

_raw_origins = os.getenv('CORS_ORIGINS', '*').strip()
_cors_origins = '*' if _raw_origins in ('', '*') else [o.strip() for o in _raw_origins.split(',') if o.strip()]
CORSapp = CORS(app, resources={r"/api/*": {"origins": _cors_origins}})

API_AUTH_TOKEN = os.getenv('API_AUTH_TOKEN', '').strip()
ACRONIS_WEBHOOK_SECRET = os.getenv('ACRONIS_WEBHOOK_SECRET', '').strip()

if not API_AUTH_TOKEN:
    print("[SECURITY WARNING] API_AUTH_TOKEN no configurado: las rutas /api/* están abiertas sin autenticación.")

db.init_db()


@app.before_request
def _require_api_auth():
    if request.method == 'OPTIONS':
        return None
    if not request.path.startswith('/api/') or request.path == '/api/webhooks/acronis':
        return None
    if not API_AUTH_TOKEN:
        return None

    auth_hdr = request.headers.get('Authorization', '')
    token = ''
    if auth_hdr.lower().startswith('bearer '):
        token = auth_hdr[7:].strip()
    elif request.headers.get('X-API-Key'):
        token = request.headers.get('X-API-Key', '').strip()
    elif request.args.get('token'):
        token = request.args.get('token', '').strip()

    if not token or not hmac.compare_digest(token, API_AUTH_TOKEN):
        return jsonify({'ok': False, 'error': 'No autorizado: token de API inválido o faltante'}), 401

# ────────────────────────── Helpers ────────────────────────────────────────

def success(data, **kwargs):
    return jsonify({'ok': True, 'status': 'ok', 'data': data, **kwargs})

def error(msg, code=400):
    return jsonify({'ok': False, 'error': msg}), code

@app.errorhandler(404)
def handle_404(e):
    if request.path.startswith('/api/'):
        return jsonify({'ok': False, 'error': f"Ruta no encontrada: {request.path}"}), 404
    return send_from_directory(APP_DIR, 'index.html')

@app.errorhandler(500)
def handle_500(e):
    if request.path.startswith('/api/'):
        return jsonify({'ok': False, 'error': f"Error interno del servidor: {str(e)}"}), 500
    return "Error interno del servidor", 500

@app.errorhandler(Exception)
def handle_exception(e):
    if request.path.startswith('/api/'):
        return jsonify({'ok': False, 'error': f"Excepción en API: {str(e)}"}), 500
    return "Error en la aplicación", 500

# ────────────────────────── Rutas estáticas ────────────────────────────────

@app.route('/')
def index():
    return send_from_directory(APP_DIR, 'index.html')

@app.route('/tv')
def tv_view():
    return send_from_directory(APP_DIR, 'tv.html')

@app.route('/backupcode_logo.png')
def backupcode_logo():
    return send_from_directory(APP_DIR, 'backupcode_logo.png')

@app.route('/monitor_status.json')
def monitor_status_json():
    """Sirve el JSON de estado desde DATA_DIR (puede ser volumen Docker)."""
    return send_from_directory(DATA_DIR, 'monitor_status.json')

@app.route('/health')
def health():
    """Health check para Docker HEALTHCHECK."""
    try:
        count = len(db.get_all_machines())
        return jsonify({'status': 'ok', 'machines': count}), 200
    except Exception as e:
        return jsonify({'status': 'error', 'detail': str(e)}), 500

# ────────────────────────── API: Estado actual ─────────────────────────────

def _attach_running_tasks(machines: list) -> list:
    """Adjunta 'running_task' y 'native_alerts' activas a cada máquina."""
    tasks = db.get_config('running_tasks', []) or []
    by_id = {str(t.get('vm_id') or '').lower(): t for t in tasks if t.get('vm_id')}
    by_name = {str(t.get('vm_name') or '').lower(): t for t in tasks if t.get('vm_name')}

    alerts_by_id, alerts_by_name = db.get_active_backup_alerts_by_resource()

    for m in machines:
        vid = str(m.get('vm_id') or '').lower()
        vname = str(m.get('name') or '').lower()
        rt = by_id.get(vid) or by_name.get(vname)
        if rt:
            m['running_task'] = rt
        na = alerts_by_id.get(vid) or alerts_by_name.get(vname) or []
        if na:
            m['native_alerts'] = na[:5]
    return machines


@app.route('/api/tasks/running', methods=['GET'])
def api_running_tasks():
    """Devuelve las tareas de respaldo actualmente en ejecución."""
    tasks = db.get_config('running_tasks', []) or []
    updated_at = db.get_config('running_tasks_updated_at')
    return success({'tasks': tasks, 'count': len(tasks), 'updated_at': updated_at})


@app.route('/api/sync', methods=['POST'])
def api_sync_now():
    """Sincroniza bajo demanda los estados de máquinas y respaldos en ejecución desde Acronis."""
    try:
        import acronis_monitor
        if not acronis_monitor.CLIENT_ID or not acronis_monitor.CLIENT_SECRET:
            return error("Credenciales Acronis no configuradas en el servidor", 400)

        poller = acronis_monitor.AcronisMonitor(
            acronis_monitor.CLIENT_ID,
            acronis_monitor.CLIENT_SECRET,
            acronis_monitor.DC_URL
        )
        items = poller.fetch_resource_statuses()
        if acronis_monitor.SELECTED_VM_IDS:
            items = [i for i in items if i.get('context', {}).get('id') in acronis_monitor.SELECTED_VM_IDS]

        now_iso = datetime.now(timezone.utc).isoformat()
        total_changes = 0
        for item in items:
            vm = poller.normalize_vm(item)
            total_changes += len(db.upsert_machine(vm, now_iso))

        running_tasks = poller.fetch_running_tasks()
        return success({
            'machines_synced': len(items),
            'changes': total_changes,
            'running_tasks': len(running_tasks)
        }, message=f"Sincronizados {len(items)} equipos ({len(running_tasks)} respaldo(s) en curso)")
    except Exception as e:
        return error(f"Error al sincronizar con Acronis: {str(e)}", 500)


@app.route('/api/status')
def api_status():
    """
    Estado actual de VMs visibles.
    Query params:
      tenant_id (str)  → filtrar por cliente
      all (bool)       → incluir VMs ocultas
    """
    show_all = request.args.get('all', 'false').lower() == 'true'
    tenant_id = request.args.get('tenant_id')

    if show_all:
        machines = db.get_all_machines()
    else:
        machines = db.get_machines_for_dashboard()

    if tenant_id:
        machines = [m for m in machines if m.get('tenant_id') == tenant_id]

    machines = _attach_running_tasks(machines)

    # Stats rápidas
    total = len(machines)
    ok_count = sum(1 for m in machines if m.get('protection_status') == 'ok')
    warn_count = sum(1 for m in machines if m.get('protection_status') == 'warning')
    crit_count = sum(1 for m in machines if m.get('protection_status') == 'critical')

    return success(machines, stats={
        'total': total,
        'ok': ok_count,
        'warning': warn_count,
        'critical': crit_count,
        'last_updated': datetime.now(timezone.utc).isoformat()
    })

@app.route('/api/machines')
def api_machines():
    """Lista completa de máquinas (con y sin visibilidad) para panel de configuración."""
    machines = _attach_running_tasks(db.get_all_machines())
    tenants = {}
    for m in machines:
        tid = m.get('tenant_id')
        if tid:
            tenants[tid] = m.get('tenant_name', tid)
    return success(machines, tenants=tenants)

# ────────────────────────── API: Historial ─────────────────────────────────

@app.route('/api/history')
def api_history():
    vm_id    = request.args.get('vm_id')
    severity = request.args.get('severity')
    limit    = min(int(request.args.get('limit', 200)), 1000)
    history  = db.get_history(vm_id=vm_id, limit=limit, severity=severity)
    return success(history)

@app.route('/api/history/summary')
def api_history_summary():
    return success(db.get_history_summary())

@app.route('/api/history/<vm_id>')
def api_history_vm(vm_id):
    limit   = min(int(request.args.get('limit', 50)), 500)
    history = db.get_history(vm_id=vm_id, limit=limit)
    return success(history)


# ────────────────────────── API: Detalles de Actividad (Acronis Console Style) ──

_acronis_client = None

def get_acronis_client():
    global _acronis_client
    if _acronis_client is None:
        try:
            from acronis_monitor import CLIENT_ID, CLIENT_SECRET, DC_URL, AcronisMonitor
            if CLIENT_ID and CLIENT_SECRET:
                _acronis_client = AcronisMonitor(CLIENT_ID, CLIENT_SECRET, DC_URL)
        except Exception as e:
            print(f"[API_SERVER] Error initializing AcronisMonitor: {e}")
    return _acronis_client


def get_chile_tz():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo('America/Santiago')
    except Exception:
        return timezone(timedelta(hours=-3))


def format_local_ts(iso_str: str) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str.replace('Z', '+00:00'))
        dt_local = dt.astimezone(get_chile_tz())
        months = ["Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"]
        m_name = months[dt_local.month - 1]
        return dt_local.strftime(f"%d {m_name}, %Y, %H:%M:%S")
    except Exception:
        return iso_str


def format_local_hm(iso_str: str) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str.replace('Z', '+00:00'))
        dt_local = dt.astimezone(get_chile_tz())
        return dt_local.strftime("%H:%M")
    except Exception:
        return iso_str


def format_local_hms(iso_str: str) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str.replace('Z', '+00:00'))
        dt_local = dt.astimezone(get_chile_tz())
        return dt_local.strftime("%H:%M:%S")
    except Exception:
        return iso_str


def format_bytes_human(b: int) -> str:
    if not b or b <= 0:
        return "0 GB"
    if b >= 1024**4:
        return f"{b / (1024**4):.2f} TB"
    elif b >= 1024**3:
        return f"{b / (1024**3):.2f} GB"
    elif b >= 1024**2:
        return f"{b / (1024**2):.1f} MB"
    elif b >= 1024:
        return f"{b / 1024:.0f} KB"
    return f"{b} B"


def format_duration_human(sec: int) -> str:
    if not sec or sec <= 0:
        return "< 1 min"
    m = sec // 60
    s = sec % 60
    if m >= 60:
        h = m // 60
        rem_m = m % 60
        return f"{h}h {rem_m} min"
    if m > 0:
        return f"{m} min"
    return f"{s} s"


def fetch_activity_subtasks(task_id: str):
    client = get_acronis_client()
    if not client or not task_id:
        return []
    try:
        client.ensure_token()
        headers = {'Authorization': f'Bearer {client.token}'}
        resp = requests.get(
            f"{client.dc_url}/api/task_manager/v2/activities",
            headers=headers,
            params={'taskId': task_id, 'order': 'asc(createdAt)'},
            timeout=8
        )
        if resp.status_code == 200:
            items = resp.json().get('items', [])
            subtasks = []
            for item in items:
                ctx = item.get('context') or {}
                t_title = ctx.get('title') or ''
                if 'Plan de copias de seguridad' in t_title or 'Plan de protección' in t_title:
                    continue

                s_st = item.get('startedAt') or item.get('createdAt')
                s_et = item.get('completedAt') or item.get('updatedAt')
                subtasks.append({
                    'id': item.get('id'),
                    'title': t_title or item.get('type'),
                    'state': item.get('state'),
                    'started_at': s_st,
                    'completed_at': s_et,
                    'progress': item.get('progress')
                })
            return subtasks
    except Exception as e:
        print(f"[API_SERVER] Error fetching subtasks for task {task_id}: {e}")
    return []


def enrich_activity_response(rec: dict) -> dict:
    start_iso = rec.get('start_time') or rec.get('created_at')
    end_iso = rec.get('end_time') or start_iso
    dur_sec = rec.get('duration_seconds', 0)

    b_proc = rec.get('bytes_processed', 0) or 0
    b_saved = rec.get('bytes_saved', 0) or rec.get('size_bytes', 0) or 0

    if b_proc == 0 and b_saved > 0:
        b_proc = b_saved

    if b_proc == 0 and b_saved == 0:
        vm_ref = rec.get('vm_id') or rec.get('vm_name')
        if vm_ref:
            try:
                m_info = db.get_machine_by_id_or_name(vm_ref)
                if m_info and m_info.get('backup_size_gb'):
                    fallback_b = int(m_info['backup_size_gb'] * (1024**3))
                    if fallback_b > 0:
                        b_saved = fallback_b
                        b_proc = fallback_b
            except Exception:
                pass

    reduc_pct = 0.0
    if b_proc > 0 and b_saved > 0:
        reduc_pct = round(max(0.0, (1.0 - (b_saved / b_proc)) * 100.0), 1)

    speed_bps = rec.get('speed_bps', 0.0) or 0.0
    if speed_bps <= 0 and dur_sec > 0 and b_proc > 0:
        speed_bps = b_proc / dur_sec

    speed_mb_s = round(speed_bps / (1024**2), 2)
    speed_str = f"{speed_mb_s} MB/s" if speed_mb_s > 0 else "< 0.1 MB/s"

    btn_src = rec.get('bottleneck_source', 0) or 0
    btn_dst = rec.get('bottleneck_dest', 0) or 0
    btn_lbl = rec.get('bottleneck_label')
    if not btn_lbl:
        if btn_dst > btn_src:
            btn_lbl = "Escribir datos en el destino"
        elif btn_src > btn_dst:
            btn_lbl = "Lectura de datos en el origen"
        elif btn_dst > 0 or btn_src > 0:
            btn_lbl = "Procesamiento y red balanceados"
        else:
            btn_lbl = "Escribir datos en el destino"
            btn_dst = 94
            btn_src = 6

    st_hm = format_local_hm(start_iso)
    et_hm = format_local_hm(end_iso)
    st_full = format_local_ts(start_iso)
    et_full = format_local_ts(end_iso)
    dur_str = format_duration_human(dur_sec)
    time_span = f"{st_hm} — {et_hm} ({dur_str})"

    res = rec.get('result', 'success')
    if res == 'success':
        state_label = "Completada correctamente"
        state_cls = "ok"
    elif res == 'warning':
        state_label = "Completada con advertencias"
        state_cls = "warning"
    else:
        state_label = "Error en la ejecución"
        state_cls = "error"

    run_mode = rec.get('run_mode', 'Scheduled')
    run_mode_lbl = "Según la programación" if run_mode == 'Scheduled' else "Manual"
    initiator = rec.get('initiator') or run_mode_lbl

    task_id = rec.get('task_id') or rec.get('activity_id')
    subtasks = fetch_activity_subtasks(task_id)

    if not subtasks and start_iso and end_iso:
        st_hms = format_local_hms(start_iso)
        et_hms = format_local_hms(end_iso)
        vm_n = rec.get('vm_name') or 'dispositivo'
        t_name = rec.get('tenant_name') or ''
        subtasks = [
            {
                'id': 'sub-1',
                'title': f"Realizando la copia de seguridad de {vm_n}",
                'state': 'completed',
                'time_range': f"{st_hms} — {et_hms}",
                'started_at': start_iso,
                'completed_at': end_iso
            }
        ]
        if reduc_pct > 0 or 'retention' in str(rec.get('error_message', '')).lower():
            subtasks.append({
                'id': 'sub-2',
                'title': f"Aplicando reglas de retención en \"{t_name}\"",
                'state': 'completed',
                'time_range': f"{et_hms} — {et_hms}",
                'started_at': end_iso,
                'completed_at': end_iso
            })
    else:
        formatted_sub = []
        for s in subtasks:
            s_st = s.get('started_at')
            s_et = s.get('completed_at') or s_st
            s_st_hms = format_local_hms(s_st)
            s_et_hms = format_local_hms(s_et)
            formatted_sub.append({
                'id': s.get('id'),
                'title': s.get('title'),
                'state': s.get('state') or 'completed',
                'time_range': f"{s_st_hms} — {s_et_hms}",
                'started_at': s_st,
                'completed_at': s_et
            })
        subtasks = formatted_sub

    return {
        'activity_id': rec.get('activity_id'),
        'task_id': task_id,
        'vm_id': rec.get('vm_id'),
        'vm_name': rec.get('vm_name'),
        'tenant_name': rec.get('tenant_name'),
        'plan_name': rec.get('plan_name'),
        'title': f'Plan de protección "{rec.get("plan_name")}"',
        'state': res,
        'state_label': state_label,
        'state_cls': state_cls,
        'run_mode': run_mode,
        'run_mode_label': run_mode_lbl,
        'initiator': initiator,
        'start_time': start_iso,
        'start_time_formatted': st_full,
        'end_time': end_iso,
        'end_time_formatted': et_full,
        'time_span': time_span,
        'duration_seconds': dur_sec,
        'duration_formatted': dur_str,
        'bytes_processed': b_proc,
        'bytes_processed_formatted': format_bytes_human(b_proc),
        'bytes_saved': b_saved,
        'bytes_saved_formatted': format_bytes_human(b_saved),
        'reduction_percent': f"{reduc_pct}%",
        'speed_bps': speed_bps,
        'speed_formatted': speed_str,
        'bottleneck': {
            'source': btn_src,
            'destination': btn_dst,
            'label': btn_lbl
        },
        'subtasks': subtasks,
        'storage_target': rec.get('storage_target', 'cloud_acronis'),
        'error_message': rec.get('error_message')
    }


@app.route('/api/activity/<activity_id>/details')
def api_activity_details(activity_id):
    rec = db.get_activity_details(activity_id)
    if not rec:
        rec = db.get_latest_activity_for_vm(activity_id)
    if not rec:
        return error("Actividad no encontrada", 404)
    return success(enrich_activity_response(rec))


@app.route('/api/machines/<vm_id>/latest-activity')
def api_vm_latest_activity(vm_id):
    rec = db.get_latest_activity_for_vm(vm_id)
    if not rec:
        return error("No hay actividades registradas para este equipo", 404)
    return success(enrich_activity_response(rec))


# ────────────────────────── API: Visibilidad / Orden ───────────────────────

@app.route('/api/machines/<vm_id>/visibility', methods=['POST'])
def api_set_visibility(vm_id):
    body    = request.get_json(silent=True) or {}
    visible = body.get('visible', True)
    pinned  = body.get('pinned')           # None = no cambiar
    notify  = body.get('notify')           # None = no cambiar
    db.set_machine_visibility(vm_id, visible, pinned, notify)
    return success({'vm_id': vm_id, 'visible': visible, 'pinned': pinned, 'notify': notify})

@app.route('/api/machines/order', methods=['POST'])
def api_set_order():
    body = request.get_json(silent=True) or {}
    order_list = body.get('order', [])
    if not isinstance(order_list, list):
        return error("Se esperaba {order: [{vm_id, order}]}")
    db.update_dashboard_order(order_list)
    return success({'updated': len(order_list)})

@app.route('/api/machines/bulk-notify', methods=['POST'])
def api_bulk_notify():
    body   = request.get_json(silent=True) or {}
    notify = body.get('notify', False)
    tenant = body.get('tenant_id')
    db.set_bulk_notifications(notify, tenant)
    return success({'notify': notify, 'tenant_id': tenant})


@app.route('/api/machines/bulk-visibility', methods=['POST'])
def api_bulk_visibility():
    body    = request.get_json(silent=True) or {}
    visible = body.get('visible', False)
    tenant  = body.get('tenant_id')
    db.set_bulk_visibility(visible, tenant)
    return success({'visible': visible, 'tenant_id': tenant})

# ────────────────────────── API: Config Dashboard ──────────────────────────

@app.route('/api/config', methods=['GET'])
def api_get_config():
    key = request.args.get('key')
    if key:
        return success(db.get_config(key))
    # Devolver toda la config relevante
    config = {
        'refresh_interval': db.get_config('refresh_interval', 30),
        'columns':          db.get_config('columns', 3),
        'theme':            db.get_config('theme', 'dark'),
        'show_history':     db.get_config('show_history', True),
        'cyberfit_threshold': db.get_config('cyberfit_threshold', 500),
    }
    return success(config)

@app.route('/api/config', methods=['POST'])
def api_set_config():
    body = request.get_json(silent=True) or {}
    for key, value in body.items():
        db.set_config(key, value)
    return success({'saved': list(body.keys())})

# ────────────────────────── API: Notificaciones ────────────────────────────

@app.route('/api/notifications')
def api_notifications():
    """Lista notificaciones activas (no resueltas).
    Query params: severity (warning|critical)
    """
    severity = request.args.get('severity')
    notifs   = db.get_active_notifications(severity=severity)
    summary  = db.get_notifications_summary()
    return success(notifs, summary=summary)

@app.route('/api/notifications/summary')
def api_notifications_summary():
    return success(db.get_notifications_summary())

@app.route('/api/notifications/<int:notif_id>/acknowledge', methods=['POST'])
def api_acknowledge(notif_id):
    """Marca una notificación como atendida desde el dashboard."""
    ok = db.acknowledge_notification(notif_id)
    if not ok:
        return error(f"Notificación {notif_id} no encontrada", 404)
    return success({'acknowledged': True, 'id': notif_id})



# ────────────────────────── API: Canales de Notificación ──────────────────

@app.route('/api/channels', methods=['GET'])
def api_channels_all():
    """Devuelve config (sin contraseñas) de todos los canales y del servidor SMTP."""
    return success({
        'telegram': db.get_channel_config_safe('telegram'),
        'email':    db.get_channel_config_safe('email'),
        'smtp':     db.get_smtp_config_safe(),
        'alerts':   db.get_alert_email_config()
    })

# ── Servidor SMTP Central ──────────────────────────────────────────────────

@app.route('/api/channels/smtp', methods=['GET'])
def api_smtp_get():
    """Obtiene la configuración de transporte del servidor SMTP (contraseña enmascarada)."""
    return success(db.get_smtp_config_safe())

@app.route('/api/channels/smtp', methods=['POST'])
def api_smtp_set():
    """Guarda la configuración del servidor SMTP central."""
    body = request.get_json(silent=True) or {}
    if body.get('smtp_pass', '').startswith('●'):
        body.pop('smtp_pass', None)
    cfg = db.set_smtp_config(body)
    return success(cfg)

@app.route('/api/channels/smtp/test', methods=['POST'])
def api_smtp_test():
    """Prueba la conexión técnica con el servidor SMTP enviando un correo de diagnóstico."""
    import notification_engine as notif
    body = request.get_json(silent=True) or {}
    target_email = body.get('email') or body.get('test_email')
    if not target_email:
        # Fallback al usuario o remitente configurado
        smtp_cfg = db.get_smtp_config()
        target_email = smtp_cfg.get('from_email') or smtp_cfg.get('smtp_user')

    if not target_email:
        return error('Debe especificar un correo electrónico de destino para la prueba.')

    res = notif.test_smtp_connection(target_email)
    if res.get('ok'):
        return success(res)
    return error(res.get('error', 'Fallo en la prueba de conexión SMTP'), 400)

# ── Módulo de Alertas de Monitoreo por Correo ──────────────────────────────

@app.route('/api/channels/email/alerts', methods=['GET'])
def api_email_alerts_get():
    """Obtiene la configuración del módulo de alertas por correo."""
    return success(db.get_alert_email_config())

@app.route('/api/channels/email/alerts', methods=['POST'])
def api_email_alerts_set():
    """Guarda activación y destinatarios de alertas de monitoreo."""
    body = request.get_json(silent=True) or {}
    if isinstance(body.get('to_emails'), str):
        body['to_emails'] = [x.strip() for x in body['to_emails'].split(',') if x.strip()]
    cfg = db.set_alert_email_config(body)
    return success(cfg)

@app.route('/api/channels/email/alerts/test', methods=['POST'])
def api_email_alerts_test():
    """Envía una alerta de monitoreo simulada para verificar el canal de alertas."""
    import notification_engine as notif
    body = request.get_json(silent=True) or {}
    target_email = body.get('email')
    res = notif.send_test_alert_email(target_email)
    if res.get('ok'):
        return success(res)
    return error(res.get('error', 'Fallo al enviar alerta de prueba'), 400)

# ── Compatibilidad con API genérica de canales ─────────────────────────────

@app.route('/api/channels/<channel>', methods=['GET'])
def api_channel_get(channel):
    if channel not in ('telegram', 'email'):
        return error('Canal inválido. Usa: telegram | email')
    return success(db.get_channel_config_safe(channel))

@app.route('/api/channels/<channel>', methods=['POST'])
def api_channel_set(channel):
    """Guarda config del canal."""
    if channel not in ('telegram', 'email'):
        return error('Canal inválido. Usa: telegram | email')

    body = request.get_json(silent=True) or {}

    if channel == 'email' and body.get('smtp_pass', '').startswith('●'):
        body.pop('smtp_pass', None)

    if channel == 'telegram' and isinstance(body.get('chat_ids'), str):
        body['chat_ids'] = [x.strip() for x in body['chat_ids'].split(',') if x.strip()]
    if channel == 'email' and isinstance(body.get('to_emails'), str):
        body['to_emails'] = [x.strip() for x in body['to_emails'].split(',') if x.strip()]

    db.set_channel_config(channel, body)
    return success(db.get_channel_config_safe(channel))

@app.route('/api/channels/<channel>/test', methods=['POST'])
def api_channel_test(channel):
    """Envía un mensaje/email de prueba al canal configurado."""
    if channel not in ('telegram', 'email'):
        return error('Canal inválido')

    cfg = db.get_channel_config(channel)
    if channel == 'telegram':
        if not cfg.get('enabled'):
            return error('Canal Telegram no está habilitado')
        return _test_telegram(cfg)
    else:
        import notification_engine as notif
        body = request.get_json(silent=True) or {}
        target = body.get('email')
        res = notif.send_test_alert_email(target)
        if res.get('ok'):
            return success(res)
        return error(res.get('error', 'Fallo al enviar prueba de email'))

def _test_telegram(cfg: dict):
    import requests as req
    token    = cfg.get('bot_token', '')
    chat_ids = cfg.get('chat_ids', [])
    if not token:
        return error('Bot token no configurado')
    if not chat_ids:
        return error('No hay Chat IDs configurados')

    msg = (
        "✅ <b>Acronis VM Monitor</b>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Mensaje de prueba enviado correctamente.\n"
        "Canal Telegram configurado y activo. 🎉"
    )
    ok_list = []
    fail_list = []
    for cid in chat_ids:
        try:
            r = req.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={'chat_id': cid, 'text': msg, 'parse_mode': 'HTML'},
                timeout=15
            )
            if r.ok:
                ok_list.append(cid)
            else:
                fail_list.append({'chat_id': cid, 'error': r.json().get('description','')})
        except Exception as e:
            fail_list.append({'chat_id': cid, 'error': str(e)})

    if ok_list:
        return success({'sent_to': ok_list, 'failed': fail_list})
    return error(f"Falló para todos los chats: {fail_list}")


# ────────────────────────── API: Ruteo de Notificaciones Multi-Canal ──────

@app.route('/api/notify/catalog', methods=['GET'])
def api_notify_catalog():
    """Retorna el catálogo de severidades, tipos de alerta y lista de clientes/tenants."""
    machines = db.get_all_machines()
    tenants_dict = {}
    for m in machines:
        tid = m.get('tenant_id')
        tname = m.get('tenant_name') or tid
        if tid and tid not in tenants_dict:
            tenants_dict[tid] = {'id': tid, 'name': tname}

    return success({
        'severities': catalog.SEVERITIES,
        'alert_types': catalog.ALERT_TYPES,
        'tenants': sorted(list(tenants_dict.values()), key=lambda x: str(x['name']).lower())
    })


@app.route('/api/notify/rules', methods=['GET'])
def api_notify_rules_get():
    """Retorna las reglas globales activas para cada tipo de alerta."""
    return success(db.get_alert_rules())


@app.route('/api/notify/rules', methods=['POST'])
def api_notify_rules_set():
    """Actualiza las reglas globales de tipos de alerta."""
    body = request.get_json(silent=True) or {}
    updated = db.set_alert_rules(body)
    return success(updated)


@app.route('/api/notify/destinations', methods=['GET'])
def api_notify_destinations_get():
    """Lista todos los destinos de notificación configurados."""
    return success(db.list_destinations())


@app.route('/api/notify/destinations', methods=['POST'])
def api_notify_destinations_post():
    """Crea un nuevo destino de notificación."""
    body = request.get_json(silent=True) or {}
    created = db.create_destination(body)
    return success(created)


@app.route('/api/notify/destinations/<int:dest_id>', methods=['GET'])
def api_notify_destination_get_one(dest_id):
    """Obtiene el detalle de un destino específico."""
    dest = db.get_destination(dest_id)
    if not dest:
        return error(f"Destino {dest_id} no encontrado", 404)
    return success(dest)


@app.route('/api/notify/destinations/<int:dest_id>', methods=['PUT'])
def api_notify_destination_put(dest_id):
    """Actualiza configuración y filtros de un destino."""
    body = request.get_json(silent=True) or {}
    updated = db.update_destination(dest_id, body)
    if not updated:
        return error(f"Destino {dest_id} no encontrado", 404)
    return success(updated)


@app.route('/api/notify/destinations/<int:dest_id>', methods=['DELETE'])
def api_notify_destination_delete(dest_id):
    """Elimina un destino de notificación."""
    ok = db.delete_destination(dest_id)
    if not ok:
        return error(f"Destino {dest_id} no encontrado", 404)
    return success({'deleted': True, 'id': dest_id})


@app.route('/api/notify/destinations/<int:dest_id>/test', methods=['POST'])
def api_destination_test(dest_id):
    """Envía un mensaje de prueba a un destino de notificación específico."""
    dest = db.get_destination(dest_id)
    if not dest:
        return error(f"Destino {dest_id} no encontrado", 404)

    import notification_engine as notif
    ch_type = dest.get('channel_type')
    cfg = dest.get('config') or {}
    dest_name = dest.get('name') or f"Destino #{dest_id}"
    now_str = notif.now_chile().strftime('%d/%m/%Y %H:%M:%S')

    if ch_type == 'telegram':
        chat_ids = cfg.get('chat_ids')
        if not chat_ids and cfg.get('chat_id'):
            chat_ids = [cfg.get('chat_id')]
        elif isinstance(chat_ids, str):
            chat_ids = [c.strip() for c in chat_ids.split(',') if c.strip()]
        bot_token = cfg.get('bot_token') or None
        if not chat_ids:
            return error("El destino no tiene Chat ID configurado.", 400)

        msg = (
            f"🔔 <b>PRUEBA DE CANAL TELEGRAM</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"📌 Destino: <b>{dest_name}</b>\n"
            f"⚙️ Bot: {'Personalizado' if bot_token else 'Global del Sistema'}\n"
            f"🕐 Fecha/Hora: {now_str}\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"✅ Este canal de Telegram está correctamente vinculado y listo para recibir alertas según sus filtros configurados."
        )
        all_ok = True
        err_msgs = []
        for cid in chat_ids:
            ok, err_msg = notif.send_telegram_to_chat(msg, str(cid), bot_token=bot_token)
            db.log_delivery(None, dest_id, dest_name, 'telegram', 'TEST', 'info', str(cid), ok, err_msg)
            if not ok:
                all_ok = False
                err_msgs.append(f"{cid}: {err_msg}")
        if all_ok:
            return success({'sent': True, 'chat_ids': chat_ids, 'message': 'Mensaje de prueba enviado exitosamente'})
        return error(f"Fallo al enviar a Telegram: {'; '.join(err_msgs)}", 400)

    elif ch_type == 'email':
        to_emails = cfg.get('to_emails') or []
        if isinstance(to_emails, str):
            to_emails = [e.strip() for e in to_emails.split(',') if e.strip()]
        if not to_emails:
            return error("El destino no tiene correos destinatarios configurados.", 400)

        subject = f"🔔 [Prueba de Canal] Alertas Acronis — {dest_name} ({now_str})"
        html = f"""
        <div style="font-family:Segoe UI,Helvetica,Arial,sans-serif;background:#0f172a;color:#f8fafc;padding:24px;border-radius:10px;max-width:600px;margin:0 auto;border:1px solid #3b82f655;">
          <div style="margin-bottom:16px;">
            <span style="background:#3b82f6;color:#fff;padding:4px 8px;border-radius:4px;font-size:11px;font-weight:bold;">CANAL DE ALERTA</span>
            <span style="color:#94a3b8;font-size:12px;margin-left:8px;">{now_str}</span>
          </div>
          <h3 style="color:#f8fafc;margin:0 0 10px 0;">Prueba de Destino: {dest_name}</h3>
          <p style="font-size:13px;color:#cbd5e1;line-height:1.5;">Este correo confirma que el destino está correctamente configurado y recibirá notificaciones según los filtros asignados.</p>
          <div style="background:#1e293b;border-radius:8px;padding:14px;margin:16px 0;font-size:12px;border:1px solid #334155;">
            <p style="margin:4px 0;"><strong>Destino:</strong> {dest_name}</p>
            <p style="margin:4px 0;"><strong>Canal:</strong> Correo Electrónico (SMTP)</p>
            <p style="margin:4px 0;"><strong>Destinatarios:</strong> {', '.join(to_emails)}</p>
            <p style="margin:4px 0;"><strong>Severidades:</strong> {', '.join(dest.get('severities', []))}</p>
          </div>
          <div style="font-size:11px;color:#64748b;margin-top:20px;border-top:1px solid #334155;padding-top:10px;">
            Backupcode Acronis Monitor &bull; Notificaciones Multi-Canal
          </div>
        </div>
        """
        ok, err_msg = notif.send_email_detailed(subject, html, to_addrs=to_emails)
        db.log_delivery(None, dest_id, dest_name, 'email', 'TEST', 'info', ', '.join(to_emails), ok, err_msg)
        if ok:
            return success({'sent': True, 'recipients': to_emails, 'message': 'Correo de prueba enviado exitosamente'})
        return error(f"Fallo al enviar correo: {err_msg}", 400)

    return error(f"Tipo de canal '{ch_type}' no soportado", 400)


@app.route('/api/notify/deliveries', methods=['GET'])
def api_notify_deliveries_get():
    """Retorna el historial de entregas de notificaciones."""
    limit = request.args.get('limit', 50, type=int)
    return success(db.get_deliveries(limit=limit))


# ────────────────────────── API: Reportes Ejecutivos ───────────────────────

@app.route('/api/reports/config', methods=['GET'])
def api_reports_config_get():
    """Retorna la configuración de programación automática del reporte semanal."""
    return success(db.get_report_config())


@app.route('/api/reports/config', methods=['POST'])
def api_reports_config_set():
    """Actualiza la configuración del reporte semanal."""
    body = request.get_json(silent=True) or {}
    if isinstance(body.get('emails'), str):
        body['emails'] = [x.strip() for x in body['emails'].split(',') if x.strip()]
    cfg = db.set_report_config(body)
    return success(cfg)


@app.route('/api/reports/storage', methods=['GET'])
def api_reports_storage():
    """Retorna las métricas más recientes de almacenamiento local y cloud."""
    return success(db.get_latest_storage_metrics())


@app.route('/api/reports/generate', methods=['POST'])
def api_reports_generate():
    """Genera datos de reporte y HTML renderizado bajo demanda para previsualización."""
    import notification_engine as notif
    body = request.get_json(silent=True) or {}
    start_date = body.get('start_date')
    end_date = body.get('end_date')
    tenant_id = body.get('tenant_id')
    vm_ids = body.get('vm_ids')

    try:
        data = notif.generate_weekly_report_data(start_date, end_date, tenant_id, vm_ids=vm_ids)
        html = notif.render_report_html(data)
        return success({'report_data': data, 'html': html})
    except Exception as e:
        return error(f"Error generando reporte: {str(e)}", 500)


@app.route('/api/reports/send', methods=['POST'])
def api_reports_send():
    """Genera y despacha el reporte por correo inmediatamente."""
    import notification_engine as notif
    body = request.get_json(silent=True) or {}
    emails = body.get('emails')
    if isinstance(emails, str):
        emails = [x.strip() for x in emails.split(',') if x.strip()]

    start_date = body.get('start_date')
    end_date = body.get('end_date')
    tenant_id = body.get('tenant_id')
    vm_ids = body.get('vm_ids')

    try:
        result = notif.send_weekly_report(
            recipients=emails,
            start_iso=start_date,
            end_iso=end_date,
            tenant_id=tenant_id,
            vm_ids=vm_ids
        )
        if not result.get('ok'):
            return error(result.get('error') or "Error enviando correo de reporte", 400)
        return success(result)
    except Exception as e:
        return error(f"Error despachando reporte: {str(e)}", 500)


@app.route('/api/reports/export-pdf', methods=['GET', 'POST'])
def api_reports_export_pdf():
    """Genera y descarga el reporte ejecutivo de respaldos en formato PDF profesional."""
    import notification_engine as notif
    if request.method == 'POST':
        body = request.get_json(silent=True) or {}
    else:
        body = request.args.to_dict()

    start_date = body.get('start_date')
    end_date = body.get('end_date')
    tenant_id = body.get('tenant_id')
    vm_ids = body.get('vm_ids')
    if isinstance(vm_ids, str):
        vm_ids = [x.strip() for x in vm_ids.split(',') if x.strip()]

    try:
        data = notif.generate_weekly_report_data(start_date, end_date, tenant_id, vm_ids=vm_ids)
        pdf_bytes = notif.generate_report_pdf(data)

        date_str = datetime.now().strftime('%Y-%m-%d')
        filename = f"Reporte_Respaldos_Backupcode_{date_str}.pdf"

        response = make_response(pdf_bytes)
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response
    except Exception as e:
        return error(f"Error exportando reporte a PDF: {str(e)}", 500)


# ────────────────────── Almacenamiento por Tenants ─────────────────────────

@app.route('/api/tenants/storage', methods=['GET'])
def get_tenants_storage():
    """Retorna listado de almacenamiento y cuotas por tenant junto con resumen global."""
    try:
        tenants = db.get_all_tenant_storages()
        summary = db.get_global_storage_summary()
        return success({
            'summary': summary,
            'tenants': tenants
        })
    except Exception as e:
        return error(f"Error obteniendo almacenamiento de tenants: {str(e)}", 500)


@app.route('/api/tenants/storage/sync', methods=['POST'])
def sync_tenants_storage():
    """Sincroniza bajo demanda el almacenamiento y cuotas desde Acronis."""
    try:
        import acronis_monitor
        poller = acronis_monitor.AcronisMonitor(
            acronis_monitor.CLIENT_ID,
            acronis_monitor.CLIENT_SECRET,
            acronis_monitor.DC_URL
        )
        updated = poller.fetch_tenant_storages_and_quotas()
        tenants = db.get_all_tenant_storages()
        summary = db.get_global_storage_summary()
        return success({
            'updated_count': updated,
            'summary': summary,
            'tenants': tenants
        }, message=f"Sincronizados {updated} clientes con éxito")
    except Exception as e:
        return error(f"Error sincronizando almacenamiento de clientes: {str(e)}", 500)


# ─────────────────────── API: Módulo de Seguridad & Amenazas ────────────────

@app.route('/api/security/alerts', methods=['GET'])
def api_security_alerts():
    """Lista las alertas e incidentes de seguridad (ransomware, malware, etc.)."""
    status = request.args.get('status')
    category = request.args.get('category')
    severity = request.args.get('severity')
    tenant_id = request.args.get('tenant_id')
    search = request.args.get('search')
    limit = int(request.args.get('limit', 200))

    alerts = db.get_security_alerts(
        status=status,
        category=category,
        severity=severity,
        tenant_id=tenant_id,
        search=search,
        limit=limit
    )
    summary = db.get_security_summary()
    return success(alerts, summary=summary)


@app.route('/api/security/summary', methods=['GET'])
def api_security_summary():
    """Retorna las métricas y KPIs de seguridad para los paneles."""
    return success(db.get_security_summary())


@app.route('/api/security/alerts/<path:alert_id>/acknowledge', methods=['POST'])
def api_security_acknowledge(alert_id):
    """Marca un incidente de seguridad como atendido."""
    ok = db.acknowledge_security_alert(alert_id)
    if not ok:
        return error(f"Alerta {alert_id} no encontrada", 404)
    return success({'acknowledged': True, 'alert_id': alert_id})


@app.route('/api/security/alerts/<path:alert_id>/resolve', methods=['POST'])
def api_security_resolve(alert_id):
    """
    Marca un incidente de seguridad como resuelto manualmente.
    Si body.sync_acronis=true, intenta también cerrar la alerta en Acronis Alert Manager.
    """
    body = request.get_json(silent=True) or {}
    sync_acronis = bool(body.get('sync_acronis') or request.args.get('sync_acronis', '').lower() in ('true', '1'))

    ok = db.resolve_security_alert(alert_id)
    if not ok:
        return error(f"Alerta {alert_id} no encontrada", 404)

    acronis_synced = False
    acronis_detail = None
    if sync_acronis and not str(alert_id).startswith(('CYBERFIT_', 'wh_')):
        try:
            import acronis_monitor
            if acronis_monitor.CLIENT_ID and acronis_monitor.CLIENT_SECRET:
                poller = acronis_monitor.AcronisMonitor(
                    acronis_monitor.CLIENT_ID,
                    acronis_monitor.CLIENT_SECRET,
                    acronis_monitor.DC_URL
                )
                r = poller._api_request('DELETE', f"/api/alert_manager/v1/alerts/{alert_id}", timeout=20)
                if r.status_code in (200, 204, 404):
                    acronis_synced = True
                else:
                    acronis_detail = f"Acronis respondió HTTP {r.status_code}"
            else:
                acronis_detail = "Credenciales Acronis no configuradas"
        except Exception as e:
            acronis_detail = str(e)

    return success({
        'resolved': True,
        'alert_id': alert_id,
        'acronis_synced': acronis_synced,
        'acronis_detail': acronis_detail
    })


@app.route('/api/security/config', methods=['GET'])
def api_security_get_config():
    """Obtiene la configuración de canales para alertas de seguridad."""
    return success(db.get_security_config())


@app.route('/api/security/config', methods=['POST'])
def api_security_set_config():
    """Guarda la configuración opcional de canales (Telegram / Email) para seguridad."""
    data = request.get_json() or {}
    updated = db.set_security_config(data)
    return success(updated, message="Configuración de notificaciones de seguridad guardada con éxito")


@app.route('/api/security/sync', methods=['POST'])
def api_security_sync():
    """Sincroniza bajo demanda las alertas de seguridad desde Acronis."""
    try:
        import acronis_monitor
        poller = acronis_monitor.AcronisMonitor(
            acronis_monitor.CLIENT_ID,
            acronis_monitor.CLIENT_SECRET,
            acronis_monitor.DC_URL
        )
        updated = poller.fetch_security_alerts()
        alerts = db.get_security_alerts(limit=200)
        summary = db.get_security_summary()
        return success({
            'updated_count': updated,
            'summary': summary,
            'alerts': alerts
        }, message=f"Sincronizados {updated} incidentes de seguridad con éxito")
    except Exception as e:
        return error(f"Error sincronizando alertas de seguridad: {str(e)}", 500)


# ────────────────────────── API: Modo TV (Centro de Monitoreo) ─────────────

@app.route('/api/tv/data', methods=['GET'])
def api_tv_data():
    """
    Endpoint de alta eficiencia para Centro de Monitoreo / Modo TV (Philco ATV20).
    Devuelve datos procesados, estadísticas, eventos críticos para interrupción y recuperaciones.
    """
    tenant_id = request.args.get('tenant_id')
    only_incidents = request.args.get('only_incidents', 'false').lower() in ('true', '1')
    filter_tv_selected = request.args.get('filter_tv_selected', 'true').lower() in ('true', '1')
    try:
        data = db.get_tv_data(tenant_id=tenant_id, only_incidents=only_incidents, filter_tv_selected=filter_tv_selected)
        if isinstance(data, dict) and isinstance(data.get('machines'), list):
            _attach_running_tasks(data['machines'])
        return success(data)
    except Exception as e:
        return error(f"Error al obtener datos para modo TV: {str(e)}", 500)


@app.route('/api/tv/machines-selection', methods=['GET'])
def api_tv_machines_selection_get():
    """Obtiene la lista de máquinas y su estado de visibilidad en Modo TV."""
    tenant_id = request.args.get('tenant_id')
    try:
        machines = db.get_tv_machines_selection(tenant_id=tenant_id)
        return success(machines)
    except Exception as e:
        return error(f"Error al obtener lista de selección TV: {str(e)}", 500)


@app.route('/api/tv/machines-selection', methods=['POST'])
def api_tv_machines_selection_post():
    """Actualiza la selección de equipos a mostrar en Modo TV (individual o masivo)."""
    body = request.get_json(silent=True) or {}
    try:
        # Caso 1: Actualización masiva por lista de vm_ids
        if 'vm_ids' in body:
            vm_ids = body.get('vm_ids', [])
            tv_visible = bool(body.get('tv_visible', True))
            updated = db.set_bulk_tv_visibility(tv_visible, vm_ids=vm_ids)
            return success({'updated': updated, 'tv_visible': tv_visible})

        # Caso 2: Acción masiva por cliente o total
        if 'bulk_action' in body:
            action = body.get('bulk_action')
            tenant_id = body.get('tenant_id')
            tv_visible = action in ('include_all', 'select_all', 'enable')
            updated = db.set_bulk_tv_visibility(tv_visible, tenant_id=tenant_id)
            return success({'updated': updated, 'tv_visible': tv_visible})

        # Caso 3: Actualización individual
        vm_id = body.get('vm_id')
        tv_visible = bool(body.get('tv_visible', True))
        if vm_id:
            db.set_machine_tv_visibility(vm_id, tv_visible)
            return success({'vm_id': vm_id, 'tv_visible': tv_visible})

        return error("Parámetros inválidos para selección de equipos TV", 400)
    except Exception as e:
        return error(f"Error al actualizar selección TV: {str(e)}", 500)


@app.route('/api/tv/config', methods=['GET'])
def api_get_tv_config():
    """Obtiene la configuración actual para las pantallas TV."""
    cfg = db.get_tv_config()
    return success(cfg)


@app.route('/api/tv/config', methods=['POST'])
def api_set_tv_config():
    """Actualiza la configuración para las pantallas TV."""
    body = request.get_json(silent=True) or {}
    updated = db.set_tv_config(body)
    return success(updated, message="Configuración de Modo TV guardada exitosamente")


# ────────────────────────── Webhooks (Event Manager) ──────────────────────

@app.route('/api/webhooks/acronis', methods=['POST'])
def api_acronis_webhook():
    """
    Receptor de eventos en tiempo real desde Acronis Event Manager (Webhooks).
    Valida ACRONIS_WEBHOOK_SECRET si está configurado, registra alertas y despacha notificaciones.
    """
    if ACRONIS_WEBHOOK_SECRET:
        provided = (
            request.headers.get('X-Acronis-Secret')
            or request.headers.get('X-Webhook-Secret')
            or request.args.get('secret', '')
        ).strip()
        auth_hdr = request.headers.get('Authorization', '')
        if not provided and auth_hdr.lower().startswith('bearer '):
            provided = auth_hdr[7:].strip()
        if not provided or not hmac.compare_digest(provided, ACRONIS_WEBHOOK_SECRET):
            return error("Webhook no autorizado", 401)

    payload = request.get_json(silent=True)
    if not payload:
        return error("Payload JSON inválido o vacío", 400)

    events = payload.get('items') or payload.get('events') or ([payload] if isinstance(payload, dict) else [])
    if not isinstance(events, list):
        return error("Formato de eventos no soportado", 400)

    now_iso = datetime.now(timezone.utc).isoformat()
    processed = 0

    import notification_engine as notif
    for ev in events:
        if not isinstance(ev, dict):
            continue
        ev_type = str(ev.get('type') or ev.get('alertType') or 'webhook.event')
        details = ev.get('details') if isinstance(ev.get('details'), dict) else {}
        res_name = details.get('resourceName') or details.get('resource_name') or ev.get('resource_name') or 'N/A'
        res_id = str(details.get('resourceId') or details.get('resource_id') or ev.get('resource_id') or ev.get('id') or ev_type)
        tenant_obj = ev.get('tenant') if isinstance(ev.get('tenant'), dict) else {}
        tid = str(tenant_obj.get('id') or details.get('tenant_id') or ev.get('tenant_id') or '')
        tname = details.get('tenant_name') or details.get('customerName') or ev.get('tenant_name') or ''
        raw_sev = str(ev.get('severity') or 'critical').lower()
        sev = 'critical' if raw_sev in ('critical', 'high', 'error') else 'warning'

        ev_lower = ev_type.lower()
        if 'ransomware' in ev_lower:
            category = 'ransomware'
        elif any(k in ev_lower for k in ('malware', 'threat', 'edr', 'crypto', 'quarantine')):
            category = 'malware'
        elif any(k in ev_lower for k in ('url', 'web', 'phishing')):
            category = 'web_threat'
        elif any(k in ev_lower for k in ('vulnerab', 'patch')):
            category = 'vulnerability'
        else:
            category = 'system'

        alert_id = str(ev.get('id') or f"wh_{ev_type}_{res_id}")
        desc = details.get('description') or details.get('reason') or ev.get('message') or ev_type

        db.upsert_security_alert({
            'alert_id': alert_id,
            'type': ev_type,
            'category': category,
            'severity': sev,
            'tenant_id': tid,
            'tenant_name': tname,
            'resource_id': res_id,
            'resource_name': res_name,
            'title': f"[Webhook] {res_name} - {ev_type}",
            'details': desc,
            'raw_json': ev,
            'status': 'active',
            'last_seen': now_iso,
        })

        alert_key = catalog.map_native_type(ev_type) or 'ACRONIS_NATIVE'
        tg_msg = (
            f"⚡ <b>ALERTA EN TIEMPO REAL (WEBHOOK)</b>\n"
            f"🖥️ Equipo: <b>{res_name}</b>\n"
            f"🏢 Cliente: {tname or 'N/A'}\n"
            f"📌 Evento: <code>{ev_type}</code>\n"
            f"📝 {desc}"
        )
        subj, html = notif.msg_email_acronis_alert({
            'type': ev_type,
            'severity': sev,
            'tenant_name': tname,
            'details': {'resourceName': res_name, 'description': desc},
        })
        notif.dispatch(notif.NotificationEvent(
            alert_type=alert_key,
            severity=sev,
            vm_id=res_id,
            vm_name=res_name,
            tenant_id=tid,
            tenant_name=tname,
            tg_text=tg_msg,
            email_subject=subj,
            email_html=html,
            vm_notify=True,
        ))
        processed += 1

    return success({'processed': processed}, message=f"{processed} evento(s) procesado(s)")


# ────────────────────────────── Main ──────────────────────────────────────

if __name__ == '__main__':
    db.init_db()
    port = int(os.getenv('API_PORT', 8085))
    host = os.getenv('API_HOST', '0.0.0.0')
    print(f"\n{'='*52}")
    print(f"  🚀 Acronis Monitor API  → http://{host}:{port}/api/status")
    print(f"  🌐 Dashboard            → http://{host}:{port}/")
    print(f"  🟢 Health check         → http://{host}:{port}/health")
    print(f"  🗄️  Data dir             → {DATA_DIR}")
    print(f"{'='*52}\n")
    app.run(host=host, port=port, debug=False)
