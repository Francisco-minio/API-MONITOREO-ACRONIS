"""
acronis_monitor.py  (v2 - con SQLite + detección de cambios)

Flujo de trabajo:
  1. Cada POLLING_INTERVAL segundos consulta la API de Acronis.
  2. Normaliza cada VM y la pasa a acronis_db.upsert_machine().
  3. upsert_machine() detecta los cambios y los guarda en la tabla history.
  4. Si hay cambios críticos se puede enviar notification (extensible).
  5. El api_server.py sirve los datos al Dashboard directamente desde la DB.
"""

import requests
import json
import time
import os
import sys
from datetime import datetime, timezone, timedelta
from base64 import b64encode, b64decode
from dotenv import load_dotenv

# Importar capa de DB y normalización
sys.path.insert(0, os.path.dirname(__file__))
import acronis_db as db
import acronis_normalizer as normalizer

load_dotenv()

# ─────────────── Configuración ─────────────────────────────────────────────
CLIENT_ID          = os.getenv('ACRONIS_CLIENT_ID')
CLIENT_SECRET      = os.getenv('ACRONIS_CLIENT_SECRET')
DC_URL             = os.getenv('ACRONIS_DC_URL', 'https://us5-cloud.acronis.com').rstrip('/')
INTERVAL           = int(os.getenv('POLLING_INTERVAL_SECONDS', 300))
CYBERFIT_THRESHOLD = int(os.getenv('CYBERFIT_THRESHOLD', 500))
# Directorio de datos compartido (útil en Docker con volumen montado)
DATA_DIR           = os.getenv('DATA_DIR', os.path.dirname(os.path.abspath(__file__)))
os.makedirs(DATA_DIR, exist_ok=True)
MONITOR_JSON       = os.path.join(DATA_DIR, 'monitor_status.json')
# IDs opcionales para monitorear solo ciertos equipos (vacío = todos)
SELECTED_VM_IDS    = [x.strip() for x in os.getenv('SELECTED_VM_IDS', '').split(',') if x.strip()]


# ─────────────── Clase principal ───────────────────────────────────────────

class AcronisMonitor:
    def __init__(self, client_id, client_secret, dc_url):
        self.client_id     = client_id
        self.client_secret = client_secret
        self.dc_url        = dc_url
        self.token         = None
        self.token_expires = 0   # timestamp UNIX

    # ── Autenticación ──────────────────────────────────────────────────────

    def get_token(self):
        print("[AUTH] Autenticando con Acronis...")
        auth_str     = f"{self.client_id}:{self.client_secret}"
        encoded_auth = b64encode(auth_str.encode()).decode()

        headers = {
            'Content-Type':  'application/x-www-form-urlencoded',
            'Authorization': f'Basic {encoded_auth}'
        }
        response = requests.post(
            f"{self.dc_url}/api/2/idp/token",
            headers=headers,
            data={'grant_type': 'client_credentials'},
            timeout=30
        )
        response.raise_for_status()
        payload          = response.json()
        self.token       = payload.get('access_token')
        # Renovar 60 seg antes del vencimiento
        self.token_expires = time.time() + payload.get('expires_in', 3600) - 60
        print("[AUTH] Autenticación exitosa.")

    def ensure_token(self):
        if not self.token or time.time() >= self.token_expires:
            self.get_token()

    def get_headers(self):
        self.ensure_token()
        return {'Authorization': f'Bearer {self.token}'}

    def _api_request(self, method: str, path: str, params: dict = None, timeout: int = 45, max_retries: int = 3) -> requests.Response:
        """
        Wrapper HTTP centralizado para la API de Acronis:
          - Renueva token automáticamente ante 401.
          - Respeta Retry-After ante 429 Too Many Requests.
          - Reintenta con backoff exponencial ante errores 502/503/504 o fallos transitorios de red.
        """
        url = path if path.startswith('http') else f"{self.dc_url}{path}"
        refreshed_401 = False

        for attempt in range(max_retries + 1):
            headers = self.get_headers()
            try:
                resp = requests.request(method, url, headers=headers, params=params, timeout=timeout)
            except requests.exceptions.RequestException:
                if attempt >= max_retries:
                    raise
                time.sleep(min(2 ** attempt, 15))
                continue

            if resp.status_code == 401 and not refreshed_401:
                refreshed_401 = True
                self.get_token()
                continue

            if resp.status_code == 429 and attempt < max_retries:
                retry_after = resp.headers.get('Retry-After', '5')
                try:
                    wait_s = min(max(int(retry_after), 1), 30)
                except ValueError:
                    wait_s = 5
                print(f"  [RATE LIMIT 429] Esperando {wait_s}s antes de reintentar {path}...")
                time.sleep(wait_s)
                continue

            if resp.status_code in (502, 503, 504) and attempt < max_retries:
                wait_s = min(2 ** (attempt + 1), 16)
                print(f"  [API {resp.status_code}] Reintentando {path} en {wait_s}s...")
                time.sleep(wait_s)
                continue

            return resp

        return resp

    # ── Fetch API ──────────────────────────────────────────────────────────

    def fetch_resource_statuses(self) -> list:
        all_items = []
        cursor    = None
        page      = 0

        while True:
            params = {
                'include_attributes': 'true',
                'limit':              100
            }
            if cursor:
                params['after'] = cursor

            response = self._api_request(
                'GET',
                '/api/resource_management/v4/resource_statuses',
                params=params,
                timeout=60
            )
            response.raise_for_status()
            data  = response.json()
            items = data.get('items', [])
            all_items.extend(items)
            page += 1

            paging = data.get('paging', {})
            cursor = paging.get('cursors', {}).get('after')
            if not cursor or not items:
                break

            print(f"  [API] Página {page} → {len(all_items)} recursos hasta ahora...")

        return all_items

    # ── Task Manager / Activities (Histórico de respaldos) ─────────────────

    def fetch_activities(self) -> int:
        """Consulta Task Manager API v2 para obtener actividades recientes de backup."""
        inserted = 0
        try:
            items = []
            cursor = None
            watermark = db.get_config('last_activity_completed_at')
            since_iso = None
            if watermark:
                wm_dt = self.parse_iso(watermark)
                if wm_dt:
                    since_iso = (wm_dt - timedelta(minutes=10)).isoformat().replace('+00:00', 'Z')

            max_pages = 5 if since_iso else 3
            for _ in range(max_pages):
                params = {
                    'limit': 500 if since_iso else 1000,
                    'order': 'desc(createdAt)'
                }
                if since_iso:
                    params['completedAt'] = f'ge({since_iso})'
                if cursor:
                    params['after'] = cursor

                response = self._api_request(
                    'GET',
                    '/api/task_manager/v2/activities',
                    params=params,
                    timeout=45
                )

                if response.status_code == 200:
                    data = response.json()
                    page_items = data.get('items', [])
                    if not page_items:
                        break
                    items.extend(page_items)
                    cursor = data.get('paging', {}).get('cursors', {}).get('after')
                    if not cursor:
                        break
                else:
                    break

            max_completed_at = watermark
            for item in items:
                pol = item.get('policy') or {}
                ctx = item.get('context') or {}
                res = item.get('resource') or {}
                prog = item.get('progress') or {}
                runtime = ctx.get('_runtime') or {}

                is_backup = (
                    pol.get('type') == 'backup' or
                    'BackupPlanName' in ctx or
                    'backup' in str(ctx.get('title', '')).lower() or
                    'copia' in str(ctx.get('title', '')).lower() or
                    'respaldo' in str(ctx.get('title', '')).lower() or
                    'backup' in str(item.get('type', '')).lower()
                )
                if not is_backup:
                    continue

                state = (item.get('state') or item.get('status') or '').lower()
                result_obj = item.get('result') or {}
                result_code = (result_obj.get('code', '') if isinstance(result_obj, dict) else '').lower()

                res_val = normalizer.classify_activity_result(state, result_code)
                if res_val is None:
                    continue

                err_msg = None
                if res_val in ('failed', 'warning'):
                    if isinstance(result_obj, dict):
                        err_info = result_obj.get('error', {})
                        if isinstance(err_info, dict):
                            err_msg = err_info.get('details', {}).get('info') or err_info.get('message')
                        elif isinstance(err_info, str):
                            err_msg = err_info
                    if not err_msg:
                        err_msg = str(result_obj.get('payload') or state)

                start_t = item.get('startedAt') or item.get('createdAt') or item.get('started_at')
                end_t = item.get('completedAt') or item.get('completed_at') or start_t

                dur = 0
                if start_t and end_t:
                    try:
                        t0 = datetime.fromisoformat(start_t.replace('Z', '+00:00'))
                        t1 = datetime.fromisoformat(end_t.replace('Z', '+00:00'))
                        dur = max(0, int((t1 - t0).total_seconds()))
                    except Exception:
                        dur = item.get('duration') or 0

                plan_name = pol.get('name') or ctx.get('BackupPlanName')
                if not plan_name and ctx.get('title'):
                    t = str(ctx['title'])
                    if '"' in t:
                        plan_name = t.split('"')[1]
                    else:
                        plan_name = t
                if not plan_name:
                    plan_name = 'Copia de seguridad'

                st_target = self.resolve_storage_target(plan_name)

                bytes_proc = prog.get('bytesProcessed') or runtime.get('bytesProcessed') or 0
                bytes_saved = prog.get('bytesSaved') or runtime.get('bytesSaved') or 0
                speed_bps = prog.get('processingSpeed') or runtime.get('processingSpeed') or 0.0

                details = item.get('details') or {}
                if not bytes_proc:
                    bytes_proc = details.get('bytesProcessed') or details.get('transferredBytes') or result_obj.get('bytesProcessed') or result_obj.get('transferredBytes') or 0
                if not bytes_saved:
                    bytes_saved = details.get('bytesSaved') or details.get('dataSize') or result_obj.get('bytesSaved') or 0
                if not speed_bps:
                    speed_bps = details.get('processingSpeed') or details.get('speed') or result_obj.get('processingSpeed') or 0.0

                bottleneck = prog.get('bottleneck') or runtime.get('bottleneck') or {}
                btn_source = bottleneck.get('source', 0) if isinstance(bottleneck, dict) else 0
                btn_dest = bottleneck.get('destination', 0) if isinstance(bottleneck, dict) else 0
                btn_label = None
                if btn_dest > btn_source:
                    btn_label = "Escribir datos en el destino"
                elif btn_source > btn_dest:
                    btn_label = "Lectura de datos en el origen"
                elif btn_dest > 0 or btn_source > 0:
                    btn_label = "Procesamiento y red balanceados"

                run_mode = ctx.get('runMode') or 'Scheduled'
                initiator = ctx.get('UserName') or ('Según la programación' if run_mode == 'Scheduled' else 'Manual')
                task_id = str(item.get('taskId') or item.get('id') or '')

                size_b = bytes_saved if bytes_saved > 0 else (bytes_proc if bytes_proc > 0 else 0)

                vm_id = res.get('id') or ctx.get('resource_id') or ctx.get('id')
                vm_name = res.get('name') or ctx.get('MachineName') or ctx.get('resource_name')
                if vm_id:
                    vm_id = str(vm_id).lower()
                elif vm_name:
                    mach_row = db.get_machine_by_id_or_name(vm_name)
                    if mach_row and mach_row.get('vm_id'):
                        vm_id = str(mach_row['vm_id']).lower()
                tenant = item.get('tenant') or {}
                tenant_id = tenant.get('id') or item.get('tenant_id') or ctx.get('tenant_id')
                tenant_name = tenant.get('name') or ctx.get('tenant_name')

                rec = {
                    'activity_id': str(item.get('uuid') or item.get('id')),
                    'vm_id': vm_id,
                    'vm_name': vm_name,
                    'tenant_id': tenant_id,
                    'tenant_name': tenant_name,
                    'plan_name': plan_name,
                    'start_time': start_t,
                    'end_time': end_t,
                    'duration_seconds': int(dur),
                    'result': res_val,
                    'error_message': str(err_msg) if err_msg else None,
                    'size_bytes': int(size_b),
                    'storage_target': st_target,
                    'bytes_processed': int(bytes_proc),
                    'bytes_saved': int(bytes_saved),
                    'speed_bps': float(speed_bps),
                    'bottleneck_source': int(btn_source),
                    'bottleneck_dest': int(btn_dest),
                    'bottleneck_label': btn_label,
                    'run_mode': run_mode,
                    'initiator': initiator,
                    'task_id': task_id,
                    'created_at': end_t or datetime.now(timezone.utc).isoformat()
                }
                if db.insert_backup_execution(rec):
                    inserted += 1

                comp_at = item.get('completedAt') or end_t
                if comp_at and (not max_completed_at or comp_at > max_completed_at):
                    max_completed_at = comp_at

                # Si obtuvimos un tamaño mayor a 0, actualizar máquinas si coincide el nombre
                if size_b > 0 and vm_name:
                    size_gb = round(size_b / (1024**3), 2)
                    with db.get_conn() as conn:
                        conn.execute(
                            "UPDATE machines SET backup_size_gb = ? WHERE (name = ? OR name LIKE ?) AND (backup_size_gb IS NULL OR backup_size_gb = 0)",
                            (size_gb, vm_name, f"{vm_name}%")
                        )

            if max_completed_at and max_completed_at != watermark:
                db.set_config('last_activity_completed_at', max_completed_at)
        except Exception as e:
            print(f"  [ACTIVITIES ERROR] {e}")

        return inserted

    # ── Agent Versions ─────────────────────────────────────────────────────

    def fetch_agent_versions(self) -> int:
        """Consulta Agent Manager API v2 (con paginación completa) para actualizar versiones reales de agente."""
        self.ensure_token()
        headers = {'Authorization': f'Bearer {self.token}'}
        updated = 0
        cursor = None
        try:
            with db.get_conn() as conn:
                while True:
                    params = {'limit': 100}
                    if cursor:
                        params['after'] = cursor
                    resp = self._api_request('GET', '/api/agent_manager/v2/agents', params=params, timeout=45)
                    if resp.status_code != 200:
                        break
                    data = resp.json()
                    agents = data.get('items', [])
                    if not agents:
                        break
                    for ag in agents:
                        h = ag.get('hostname')
                        if not h:
                            continue
                        ver_obj = ag.get('installer_version', {}).get('current', {}) or ag.get('core_version', {}).get('current', {})
                        rel = ver_obj.get('release_id')
                        build = ver_obj.get('build')
                        ver_str = (f"v{rel} ({build})" if build else f"v{rel}") if rel else None
                        online_val = 1 if ag.get('online') is True else (0 if ag.get('online') is False else None)
                        plat = ag.get('platform') or {}
                        os_name = plat.get('family') or plat.get('name') or (ag.get('os') or {}).get('name')
                        last_seen_ag = ag.get('last_connected_at') or ag.get('updated_at')

                        cur = conn.execute(
                            """UPDATE machines SET
                                agent_version = COALESCE(?, agent_version),
                                agent_online = ?,
                                agent_os = COALESCE(?, agent_os),
                                agent_last_seen = COALESCE(?, agent_last_seen)
                               WHERE name = ? OR name LIKE ?""",
                            (ver_str, online_val, os_name, last_seen_ag, h, f"{h}%")
                        )
                        updated += cur.rowcount
                    cursor = data.get('paging', {}).get('cursors', {}).get('after')
                    if not cursor:
                        break
        except Exception as e:
            print(f"  [AGENT VERSION ERROR] {e}")
        return updated

    # ── Almacenamiento Local (NTFS/Vaults) & Cloud ──────────────────────────

    def fetch_storage_and_usages(self) -> int:
        """Consulta capacidades de almacenamiento local (Vaults/NTFS) y Cloud."""
        self.ensure_token()
        headers = {'Authorization': f'Bearer {self.token}'}
        recorded = 0
        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Consultar Vaults locales / NTFS (/api/vault_manager/v1/vaults)
        try:
            r = requests.get(f"{self.dc_url}/api/vault_manager/v1/vaults", headers=headers, timeout=30)
            if r.status_code == 200:
                vaults = r.json().get('items', [])
                for v in vaults:
                    v_name = v.get('name') or v.get('id', 'Almacenamiento Local NTFS')
                    v_type = 'local_ntfs' if v.get('type') in ('local', 'smb', 'nfs', 'directory') else 'cloud_acronis'
                    total = v.get('total_space', 0) or 0
                    free = v.get('free_space', 0) or 0
                    used = max(0, total - free) if total > 0 else (v.get('used_space', 0) or 0)
                    pct = round((used / total * 100.0), 1) if total > 0 else 0.0

                    db.insert_storage_snapshot({
                        'tenant_id': v.get('tenant_id'),
                        'tenant_name': v.get('tenant_name') or 'Infraestructura Local',
                        'storage_name': v_name,
                        'storage_type': v_type,
                        'total_bytes': total,
                        'used_bytes': used,
                        'free_bytes': free,
                        'usage_percent': pct,
                        'timestamp': now_iso
                    })
                    recorded += 1
        except Exception:
            pass

        # 2. Consultar Usages de Tenants (/api/2/tenants/usages) para Cloud Storage
        try:
            r_use = requests.get(f"{self.dc_url}/api/2/tenants/usages", headers=headers, timeout=30)
            if r_use.status_code == 200:
                usage_items = r_use.json().get('items', [])
                for u in usage_items:
                    name = u.get('name', '')
                    if 'cloud_storage' in name or 'storage' in name:
                        used = u.get('usage', 0) or 0
                        quota = u.get('quota', {}).get('value') if isinstance(u.get('quota'), dict) else 0
                        quota = quota or 0
                        free = max(0, quota - used) if quota > 0 else 0
                        pct = round((used / quota * 100.0), 1) if quota > 0 else 0.0

                        db.insert_storage_snapshot({
                            'tenant_id': u.get('tenant_id'),
                            'tenant_name': u.get('tenant_name') or f"Cliente {u.get('tenant_id')}",
                            'storage_name': f"Acronis Cloud Storage",
                            'storage_type': 'cloud_acronis',
                            'total_bytes': quota,
                            'used_bytes': used,
                            'free_bytes': free,
                            'usage_percent': pct,
                            'timestamp': now_iso
                        })
                        recorded += 1
        except Exception:
            pass

        return recorded

    # ── Almacenamiento & Cuotas por Tenant/Cliente ──────────────────────────

    def fetch_tenant_storages_and_quotas(self) -> int:
        """Consulta almacenamiento y cuotas de cada cliente/tenant en Acronis."""
        self.ensure_token()
        headers = {'Authorization': f'Bearer {self.token}'}
        updated = 0
        try:
            parts = self.token.split('.')
            if len(parts) < 2:
                return 0
            payload = json.loads(b64decode(parts[1] + '==').decode('utf-8'))
            owner_tuid = payload.get('owner_tuid')
            if not owner_tuid:
                return 0

            tenants = []
            cursor = None
            while True:
                params = {'subtree_root_id': owner_tuid, 'limit': 100}
                if cursor:
                    params['after'] = cursor
                r = requests.get(
                    f"{self.dc_url}/api/2/tenants",
                    headers=headers,
                    params=params,
                    timeout=45
                )
                if r.status_code != 200:
                    break
                data = r.json()
                page_tenants = data.get('items', [])
                if not page_tenants:
                    break
                tenants.extend(page_tenants)
                cursor = data.get('paging', {}).get('cursors', {}).get('after')
                if not cursor:
                    break

            if not tenants:
                return 0

            now_iso = datetime.now(timezone.utc).isoformat()

            for t in tenants:
                tid = t.get('id')
                tname = t.get('name')
                kind = t.get('kind', 'customer')
                t_enabled = t.get('enabled', True)
                t_pricing = (t.get('pricing_mode') or '').lower()
                tenant_status = 'disabled' if not t_enabled else ('trial' if 'trial' in t_pricing else 'active')

                # 1. Usages (Almacenamiento + Licencias)
                r_u = self._api_request('GET', f"/api/2/tenants/{tid}/usages", timeout=20)
                tot = 0
                loc = 0
                vm = 0
                srv = 0
                ws = 0
                m365 = 0
                licenses_map = {}

                if r_u.status_code == 200:
                    for u in r_u.json().get('items', []):
                        name = u.get('name', '')
                        val = u.get('value', 0) or 0
                        if name in ('total_storage', 'storage_total'):
                            tot = max(tot, val)
                        elif name == 'local_storage':
                            loc = val
                        elif name == 'vm_storage':
                            vm = val
                        elif name == 'server_storage':
                            srv = val
                        elif name == 'workstation_storage':
                            ws = val
                        elif name in ('onedrive_storage', 'o365_teams_storage'):
                            m365 += val
                        elif name in ('vms', 'servers', 'workstations', 'o365_mailboxes', 'o365_onedrive', 'o365_sharepoint', 'hosting_servers') and val > 0:
                            licenses_map[name] = int(val)

                # 2. Offering items para cuota
                r_off = self._api_request('GET', f"/api/2/tenants/{tid}/offering_items", timeout=20)
                quota = None
                if r_off.status_code == 200:
                    for it in r_off.json().get('items', []):
                        if it.get('name') in ('total_storage', 'storage_total') and isinstance(it.get('quota'), dict):
                            q_val = it.get('quota', {}).get('value')
                            if q_val:
                                quota = q_val

                cld = max(0, tot - loc)
                pct = round((tot / quota * 100.0), 1) if quota else 0.0

                record = {
                    'tenant_id': tid,
                    'tenant_name': tname,
                    'kind': kind,
                    'total_bytes': tot,
                    'local_bytes': loc,
                    'cloud_bytes': cld,
                    'vm_bytes': vm,
                    'server_bytes': srv,
                    'workstation_bytes': ws,
                    'm365_bytes': m365,
                    'quota_bytes': quota,
                    'usage_percent': pct,
                    'tenant_status': tenant_status,
                    'licenses_used': sum(licenses_map.values()),
                    'licenses_json': licenses_map,
                    'updated_at': now_iso
                }
                if db.upsert_tenant_storage(record):
                    updated += 1

        except Exception as e:
            print(f"  [TENANT STORAGE ERROR] {e}")

        return updated

    def fetch_vault_archives(self) -> int:
        """Consulta Vault Manager API (/archives) para obtener puntos de recuperación reales por máquina."""
        agg = {}
        cursor = None
        try:
            for _ in range(20):
                params = {'limit': 100}
                if cursor:
                    params['after'] = cursor
                resp = self._api_request('GET', '/api/vault_manager/v1/archives', params=params, timeout=30)
                if resp.status_code in (404, 403):
                    break
                if resp.status_code != 200:
                    break
                data = resp.json()
                items = data.get('items', [])
                if not items:
                    break
                for ar in items:
                    res = ar.get('resource') or {}
                    rid = str(res.get('id') or ar.get('resource_id') or '').strip().lower()
                    rname = str(res.get('name') or ar.get('resource_name') or ar.get('name') or '').strip()
                    key = rid or rname.lower()
                    if not key:
                        continue
                    pts = int(ar.get('backups_count') or ar.get('recovery_points_count') or ar.get('items_count') or 0)
                    sz = int(ar.get('size') or ar.get('total_size') or ar.get('size_bytes') or 0)
                    oldest = ar.get('oldest_backup_at') or ar.get('created_at')
                    latest = ar.get('newest_backup_at') or ar.get('last_backup_at') or ar.get('updated_at')

                    cur = agg.setdefault(key, {
                        'resource_id': rid,
                        'resource_name': rname,
                        'recovery_points_count': 0,
                        'archive_size_bytes': 0,
                        'oldest_recovery_point': oldest,
                        'latest_recovery_point': latest,
                    })
                    cur['recovery_points_count'] += pts
                    cur['archive_size_bytes'] += sz
                    if oldest and (not cur['oldest_recovery_point'] or oldest < cur['oldest_recovery_point']):
                        cur['oldest_recovery_point'] = oldest
                    if latest and (not cur['latest_recovery_point'] or latest > cur['latest_recovery_point']):
                        cur['latest_recovery_point'] = latest

                cursor = data.get('paging', {}).get('cursors', {}).get('after')
                if not cursor:
                    break

            return db.update_machine_vault_metrics(list(agg.values()))
        except Exception as e:
            print(f"  [VAULT ARCHIVES ERROR] {e}")
            return 0

    def fetch_policy_statuses(self) -> int:
        """Consulta Policy Management v4 (/policy_statuses) para extraer estado de parches por recurso."""
        updates = []
        cursor = None
        try:
            for _ in range(15):
                params = {'limit': 100}
                if cursor:
                    params['after'] = cursor
                resp = self._api_request('GET', '/api/policy_management/v4/policy_statuses', params=params, timeout=30)
                if resp.status_code != 200:
                    break
                data = resp.json()
                items = data.get('items', [])
                if not items:
                    break
                for st in items:
                    ptype = str(st.get('type') or st.get('policy_type') or '').lower()
                    if 'patch' not in ptype:
                        continue
                    ctx = st.get('context') or {}
                    rid = str(ctx.get('id') or st.get('resource_id') or '').strip().lower()
                    pstat = st.get('state') or st.get('status') or (st.get('aggregate') or {}).get('status')
                    if rid and pstat:
                        updates.append({'resource_id': rid, 'patch_status': str(pstat).lower()})
                cursor = data.get('paging', {}).get('cursors', {}).get('after')
                if not cursor:
                    break
            return db.update_machine_patch_status(updates)
        except Exception as e:
            print(f"  [POLICY STATUSES ERROR] {e}")
            return 0

    def fetch_security_alerts(self) -> int:
        """
        Consulta las alertas nativas desde la API de Acronis (/api/alert_manager/v1/alerts)
        y sincroniza el módulo de Seguridad & Amenazas (Ransomware, Malware, CyberFit, Amenazas Web/URL, etc.).
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        params = {'limit': 100, 'order': 'desc(createdAt)'}
        all_alerts = []
        cursor = None
        max_pages = 30  # Hasta 3000 alertas más recientes

        page_count = 0
        while page_count < max_pages:
            if cursor:
                params['after'] = cursor
            try:
                r = self._api_request('GET', '/api/alert_manager/v1/alerts', params=params, timeout=30)
                if r.status_code == 404:
                    print("  [SECURITY ALERTS] Endpoint no disponible o no soportado en este tenant.")
                    break
                r.raise_for_status()
                data = r.json()
                items = data.get('items', [])
                all_alerts.extend(items)
                cursor = data.get('paging', {}).get('cursors', {}).get('after')
                page_count += 1
                if not cursor or not items:
                    break
            except Exception as e:
                print(f"  [SECURITY ALERTS ERROR] {e}")
                break

        updated = 0
        active_native_ids = []

        # Mapa de máquinas y tenants para enriquecimiento
        machine_map = {}
        try:
            for m in db.get_all_machines():
                vid = (m.get('vm_id') or '').lower()
                name_key = (m.get('name') or '').lower()
                if vid:
                    machine_map[vid] = m
                if name_key:
                    machine_map[name_key] = m
        except Exception:
            pass

        tenant_map = {}
        try:
            for ts in db.get_all_tenant_storages():
                tid = str(ts.get('tenant_id') or '')
                if tid:
                    tenant_map[tid] = ts.get('tenant_name') or ''
        except Exception:
            pass

        for alert in all_alerts:
            atype = alert.get('type', '')
            alert_id = str(alert.get('id', atype))
            active_native_ids.append(alert_id)

            details_obj = alert.get('details', {})
            acronis_category = (alert.get('category') or '').lower()
            atype_lower = atype.lower()

            # Extracción del nombre de recurso (camelCase o snake_case)
            rname = details_obj.get('resourceName') or details_obj.get('resource_name') or 'N/A'
            resource_id = details_obj.get('resourceId') or details_obj.get('resource_id') or details_obj.get('context_id') or alert_id

            # Extracción de tenant
            tenant_obj = alert.get('tenant') or {}
            tid = str(tenant_obj.get('id') or details_obj.get('tenant_id') or alert.get('tenant_id') or '')
            tname = details_obj.get('tenant_name') or details_obj.get('customerName') or tenant_map.get(tid) or ''

            # Enriquecer con datos de máquinas registradas si falta tenant o nombre
            mach = machine_map.get(str(resource_id).lower()) or machine_map.get(str(rname).lower())
            if mach:
                if not tname:
                    tname = mach.get('tenant_name', '')
                if not tid:
                    tid = str(mach.get('tenant_id', ''))
                if rname == 'N/A':
                    rname = mach.get('name', 'N/A')

            raw_sev = (alert.get('severity') or 'warning').lower()
            severity = 'critical' if raw_sev in ('critical', 'high', 'error') else 'warning'

            # Categorización y formateo detallado
            if atype == 'TotalProtectDeniedCategoryURLDetected' or 'url' in acronis_category or any(k in atype_lower for k in ('url', 'web', 'phishing')):
                category = 'web_threat'
                url = details_obj.get('url') or 'URL no especificada'
                threat_cat = details_obj.get('threatCategories') or details_obj.get('category') or 'Sitio no seguro'
                proc = details_obj.get('processFullPath', '').split('\\')[-1] or details_obj.get('processFullPath', '')
                title = f"{rname} - URL Denegada: {url}"
                desc = f"Acceso bloqueado a '{url}' | Categoría: {threat_cat}"
                if proc:
                    desc += f" | Proceso: {proc}"

            elif atype == 'EDRIncidentDetected' or 'detection' in acronis_category or 'edr' in atype_lower:
                trigger = details_obj.get('incidentTrigger') or details_obj.get('incidentId') or 'Incidente detectado'
                inc_cat = details_obj.get('incidentCategories') or 'Actividad Sospechosa'
                verdict = details_obj.get('verdict') or 'Alerta EDR'
                if any(r in str(details_obj).lower() for r in ('ransomware', 'crypto')):
                    category = 'ransomware'
                    severity = 'critical'
                else:
                    category = 'malware'
                    severity = 'critical'
                title = f"{rname} - Incidente EDR: {verdict}"
                desc = f"{verdict} ({trigger}) | Categoría: {inc_cat}"

            elif 'ransomware' in atype_lower:
                category = 'ransomware'
                severity = 'critical'
                desc = details_obj.get('description') or details_obj.get('reason') or 'Detección de comportamiento ransomware'
                title = f"{rname} - Detección de Ransomware"

            elif any(k in atype_lower for k in ('threat', 'malware', 'crypto', 'quarantine')):
                category = 'malware'
                severity = 'critical'
                threat_name = details_obj.get('threat_name') or details_obj.get('threatName') or details_obj.get('reason') or atype
                desc = details_obj.get('description') or f"Amenaza detectada: {threat_name}"
                title = f"{rname} - Malware / Amenaza: {threat_name}"

            elif any(k in atype_lower for k in ('vulnerab', 'patch')):
                category = 'vulnerability'
                severity = 'warning'
                desc = details_obj.get('description') or details_obj.get('reason') or atype
                title = f"{rname} - Vulnerabilidad Detectada"

            elif any(k in atype_lower for k in ('offline', 'agent', 'hardware')):
                category = 'system'
                severity = 'warning'
                desc = details_obj.get('description') or details_obj.get('reason') or atype
                title = f"{rname} - {atype}"

            elif 'protectionservicenotworking' in atype_lower:
                category = 'system'
                severity = 'critical'
                desc = details_obj.get('description') or 'El servicio de protección no está funcionando en este endpoint'
                title = f"{rname} - Servicio de Protección Detenido"

            elif any(b in atype_lower for b in ('backup', 'activity')) or acronis_category == 'backup':
                category = 'backup'
                plan_name = details_obj.get('planName') or ''
                err_obj = details_obj.get('errorMessage')
                err_txt = ''
                if isinstance(err_obj, dict):
                    kb = err_obj.get('kbLink') or {}
                    ctx_msg = err_obj.get('context') if isinstance(err_obj.get('context'), str) else ''
                    err_txt = (
                        err_obj.get('reason')
                        or err_obj.get('message')
                        or ctx_msg
                        or kb.get('serCode')
                        or ''
                    )
                elif isinstance(err_obj, str):
                    err_txt = err_obj
                if not err_txt:
                    err_txt = details_obj.get('description') or details_obj.get('reason') or atype
                err_txt = normalizer.format_acronis_error_code(err_txt)
                title = f"{rname} - {atype}"
                desc = f"[{plan_name}] {err_txt}" if plan_name else err_txt

            else:
                category = 'other'
                desc = details_obj.get('description') or details_obj.get('reason') or atype
                title = f"{rname} - {atype}"

            db.upsert_security_alert({
                'alert_id': alert_id,
                'type': atype,
                'category': category,
                'severity': severity,
                'tenant_id': tid,
                'tenant_name': tname,
                'resource_id': str(resource_id),
                'resource_name': rname,
                'title': title,
                'details': desc,
                'raw_json': alert,
                'status': 'active',
                'last_seen': now_iso
            })
            updated += 1

        # Resolver las nativas que ya no están activas en Acronis
        db.resolve_security_alerts_not_in(active_native_ids, now_iso=now_iso)

        # Sincronizar alertas internas por CyberFit Score de máquinas
        try:
            machines = db.get_all_machines()
            for m in machines:
                cf = m.get('cyberfit_score')
                vid = m.get('vm_id')
                if cf is not None and isinstance(cf, (int, float)):
                    cf_id = f"CYBERFIT_{vid}"
                    if cf > 0 and cf < CYBERFIT_THRESHOLD:
                        db.upsert_security_alert({
                            'alert_id': cf_id,
                            'type': 'cyberfit_low',
                            'category': 'cyberfit',
                            'severity': 'warning',
                            'tenant_id': m.get('tenant_id'),
                            'tenant_name': m.get('tenant_name'),
                            'resource_id': vid,
                            'resource_name': m.get('name'),
                            'title': f"CyberFit Score Bajo ({cf}/{CYBERFIT_THRESHOLD})",
                            'details': f"El equipo {m.get('name')} presenta un puntaje CyberFit de {cf}/{CYBERFIT_THRESHOLD}. Requiere atención en parches y configuración de protección.",
                            'raw_json': {'score': cf, 'threshold': CYBERFIT_THRESHOLD},
                            'status': 'active',
                            'last_seen': now_iso
                        })
                        updated += 1
                    else:
                        db.resolve_security_alert(cf_id, now_iso=now_iso)
        except Exception as e:
            print(f"  [CYBERFIT ALERTS ERROR] {e}")

        return updated

    def resolve_storage_target(self, plan_name: str) -> str:
        """Resuelve si el plan apunta a almacenamiento local o cloud usando Policy Management v4 o heurística."""
        targets = getattr(self, '_policy_targets', None)
        if targets is None:
            targets = db.get_config('policy_storage_targets', {}) or {}
            self._policy_targets = targets

        key = (plan_name or '').strip().lower()
        if key in targets:
            return targets[key]

        if any(k in key for k in ('[local]', 'local', 'ntfs', 'smb', 'disco local', 'carpeta local')):
            return 'local_ntfs'
        return 'cloud_acronis'

    def fetch_running_tasks(self) -> list:
        """Consulta Task Manager API v2 (/tasks?state=running) para respaldos activos en tiempo real."""
        running_list = []
        try:
            resp = self._api_request(
                'GET',
                '/api/task_manager/v2/tasks',
                params={'state': 'running', 'limit': 200},
                timeout=30
            )
            if resp.status_code == 200:
                items = resp.json().get('items', [])
                for t in items:
                    pol = t.get('policy') or {}
                    ctx = t.get('context') or {}
                    res = t.get('resource') or {}
                    prog = t.get('progress') or {}
                    is_backup = (
                        pol.get('type') == 'backup'
                        or 'BackupPlanName' in ctx
                        or 'backup' in str(t.get('type', '')).lower()
                        or 'backup' in str(ctx.get('title', '')).lower()
                        or 'copia' in str(ctx.get('title', '')).lower()
                    )
                    if not is_backup:
                        continue
                    vm_id = res.get('id') or ctx.get('resource_id') or ctx.get('id')
                    vm_name = res.get('name') or ctx.get('MachineName') or ctx.get('resource_name')
                    total_p = prog.get('total') or 0
                    cur_p = prog.get('current') or 0
                    pct = prog.get('percentage')
                    if pct is None and total_p > 0:
                        pct = round((cur_p / total_p) * 100, 1)
                    running_list.append({
                        'task_id': str(t.get('id') or ''),
                        'vm_id': str(vm_id).lower() if vm_id else None,
                        'vm_name': vm_name,
                        'plan_name': pol.get('name') or ctx.get('BackupPlanName') or 'Respaldo',
                        'progress_percent': pct if pct is not None else 0,
                        'started_at': t.get('startedAt') or t.get('createdAt'),
                        'tenant_name': (t.get('tenant') or {}).get('name') or ctx.get('tenant_name'),
                    })
                db.set_config('running_tasks', running_list)
                db.set_config('running_tasks_updated_at', datetime.now(timezone.utc).isoformat())
        except Exception as e:
            print(f"  [RUNNING TASKS ERROR] {e}")
        return running_list

    def fetch_policy_targets(self) -> int:
        """Consulta Policy Management API v4 para mapear planes a destino local_ntfs vs cloud_acronis."""
        targets_map = {}
        cursor = None
        try:
            for _ in range(10):
                params = {'limit': 100}
                if cursor:
                    params['after'] = cursor
                resp = self._api_request('GET', '/api/policy_management/v4/policies', params=params, timeout=30)
                if resp.status_code != 200:
                    break
                data = resp.json()
                policies = data.get('items', [])
                if not policies:
                    break
                for p in policies:
                    ptype = str(p.get('type') or '').lower()
                    if 'backup' not in ptype:
                        continue
                    pname = (p.get('name') or '').strip().lower()
                    if not pname:
                        continue
                    raw_str = json.dumps(p.get('settings') or {}, ensure_ascii=False).lower()
                    if any(k in raw_str for k in ('"local"', '"smb"', '"nfs"', '"ntfs"', '"network_folder"', '"local_folder"')):
                        targets_map[pname] = 'local_ntfs'
                    elif any(k in raw_str for k in ('"cloud"', '"acronis_cloud"', '"storage_node"')):
                        targets_map[pname] = 'cloud_acronis'
                cursor = data.get('paging', {}).get('cursors', {}).get('after')
                if not cursor:
                    break
            if targets_map:
                self._policy_targets = targets_map
                db.set_config('policy_storage_targets', targets_map)
        except Exception as e:
            print(f"  [POLICY TARGETS ERROR] {e}")
        return len(targets_map)

    # ── Normalización ──────────────────────────────────────────────────────

    @staticmethod
    def parse_iso(iso_str):
        """Parsea fechas ISO con nanosegundos (tolerante a variaciones)."""
        return normalizer.parse_iso(iso_str)

    def normalize_vm(self, item: dict) -> dict:
        return normalizer.normalize_vm(item, cyberfit_threshold=CYBERFIT_THRESHOLD)

    # ── Ciclo principal ────────────────────────────────────────────────────

    def run(self):
        db.init_db()
        cycle = 0
        last_heavy_sync = 0.0
        last_prune_ts = 0.0
        heavy_sync_interval = int(os.getenv('TENANT_SYNC_INTERVAL_SECONDS', 1800))
        retention_days = int(os.getenv('RETENTION_DAYS', 90))
        print(f"\n{'='*60}")
        print(f"  Acronis Monitor v2  |  Intervalo: {INTERVAL}s | Sync cuotas: {heavy_sync_interval}s")
        print(f"  Filtro activo: {len(SELECTED_VM_IDS)} IDs  |  Umbral CyberFit: {CYBERFIT_THRESHOLD}")
        print(f"{'='*60}\n")

        while True:
            cycle += 1
            try:
                print(f"\n[CICLO {cycle}] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

                # 1. Obtener datos de la API
                items = self.fetch_resource_statuses()
                print(f"[API] Total recursos recibidos: {len(items)}")

                # 2. Filtrar si hay selección manual
                if SELECTED_VM_IDS:
                    items = [i for i in items if i.get('context', {}).get('id') in SELECTED_VM_IDS]
                    print(f"[FILTRO] {len(items)} equipos seleccionados")

                # 3. Normalizar y guardar en DB (detecta cambios automáticamente)
                total_changes = 0
                now_iso       = datetime.now(timezone.utc).isoformat()
                normalized_vms = []

                for item in items:
                    vm      = self.normalize_vm(item)
                    normalized_vms.append(vm)
                    changes = db.upsert_machine(vm, now_iso)
                    if changes:
                        total_changes += len(changes)
                        for c in changes:
                            sev_icon = "🔴" if c['severity'] == 'critical' else ("🟡" if c['severity'] == 'warning' else "🟢")
                            print(f"  {sev_icon} [{c['vm_name']}] {c['field_changed']}: "
                                  f"{c['old_value']} → {c['new_value']}")

                print(f"[DB] {len(items)} VMs procesadas | {total_changes} cambios registrados")

                # 4. Obtener actividades de Task Manager y tareas activas en ejecución
                new_activities = self.fetch_activities()
                if new_activities:
                    print(f"[ACTIVITIES] {new_activities} nuevas ejecuciones de backup registradas")

                running_tasks = self.fetch_running_tasks()
                if running_tasks:
                    print(f"[TASKS] {len(running_tasks)} respaldo(s) en ejecución en vivo")

                # 4b. Asegurar registro base solo si no existe actividad real cercana en Task Manager
                for vm in normalized_vms:
                    if vm.get('last_backup_success') and not db.has_recent_backup_execution(vm['vm_id'], vm['last_backup_success']):
                        st_target = self.resolve_storage_target(vm.get('protection_plan') or '')
                        base_sz = int((vm.get('backup_size_gb') or 0) * (1024**3))
                        db.insert_backup_execution({
                            'activity_id': f"base_{vm['vm_id']}_{vm['last_backup_success']}",
                            'vm_id': str(vm['vm_id']).lower(),
                            'vm_name': vm.get('name'),
                            'tenant_id': vm.get('tenant_id'),
                            'tenant_name': vm.get('tenant_name'),
                            'plan_name': vm.get('protection_plan'),
                            'start_time': vm.get('last_backup_success'),
                            'end_time': vm.get('last_backup_success'),
                            'result': 'success' if vm.get('protection_status') != 'critical' else 'warning',
                            'size_bytes': base_sz,
                            'bytes_processed': base_sz,
                            'bytes_saved': base_sz,
                            'storage_target': st_target,
                            'created_at': vm.get('last_backup_success')
                        })

                # 5-7. Sincronización de almacenamiento, agentes y cuotas por tenant (cada heavy_sync_interval)
                now_ts = time.time()
                if now_ts - last_heavy_sync >= heavy_sync_interval:
                    new_storages = self.fetch_storage_and_usages()
                    if new_storages:
                        print(f"[STORAGE] {new_storages} registros de almacenamiento actualizados")

                    updated_agents = self.fetch_agent_versions()
                    if updated_agents:
                        print(f"[AGENTS] {updated_agents} versiones de agentes actualizadas")

                    updated_tenants = self.fetch_tenant_storages_and_quotas()
                    if updated_tenants:
                        print(f"[TENANTS] {updated_tenants} clientes con almacenamiento y cuotas actualizados")

                    updated_policies = self.fetch_policy_targets()
                    if updated_policies:
                        print(f"[POLICIES] {updated_policies} planes mapeados desde Policy Management v4")

                    updated_archives = self.fetch_vault_archives()
                    if updated_archives:
                        print(f"[VAULTS] {updated_archives} equipos con puntos de recuperación actualizados")

                    updated_patches = self.fetch_policy_statuses()
                    if updated_patches:
                        print(f"[PATCHES] {updated_patches} estados de parches actualizados")
                    last_heavy_sync = now_ts

                # 8. Sincronizar alertas de seguridad y amenazas (Ransomware, Antimalware, CyberFit)
                updated_sec = self.fetch_security_alerts()
                if updated_sec:
                    print(f"[SECURITY] {updated_sec} incidentes de seguridad y amenazas sincronizados")

                # 8b. Limpieza diaria de históricos antiguos en SQLite
                if now_ts - last_prune_ts >= 86400:
                    pruned = db.prune_old_records(retention_days)
                    if sum(pruned.values()) > 0:
                        print(f"[RETENTION] Purgados >{retention_days}d: {pruned}")
                    last_prune_ts = now_ts

                # 9. Guardar también el JSON para compatibilidad con frontend legacy
                all_machines = db.get_all_machines()
                with open(MONITOR_JSON, 'w') as f:
                    json.dump(all_machines, f, indent=2)

                print(f"[OK] Ciclo completado. Próximo en {INTERVAL}s...")

            except requests.exceptions.RequestException as e:
                print(f"[ERROR RED] {e}")
            except Exception as e:
                import traceback
                print(f"[ERROR] {e}")
                traceback.print_exc()

            time.sleep(INTERVAL)


# ─────────────── Punto de entrada ──────────────────────────────────────────

if __name__ == '__main__':
    if not CLIENT_ID or not CLIENT_SECRET:
        print("❌  Configura ACRONIS_CLIENT_ID y ACRONIS_CLIENT_SECRET en el archivo .env")
        sys.exit(1)

    monitor = AcronisMonitor(CLIENT_ID, CLIENT_SECRET, DC_URL)
    monitor.run()
