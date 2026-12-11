"""Módulo de Top Stack Traces Java (catalina.out) y Comparativa Histórica
entre Auditorías para Entrust Log Diagnostic Suite Enterprise v3.19.0.

Implementación 100% stdlib Python.
"""

import json
import os
import re
import threading
import time
import uuid

_SNAPSHOT_LOCK = threading.RLock()

_EXC_HEADER_RE = re.compile(
    r'(?:Caused by:\s*)?([a-zA-Z0-9_.$]*(?:Exception|Error|Throwable))\b(?::\s*([^\r\n]+))?'
)
_CAUSED_BY_RE = re.compile(
    r'Caused by:\s*([a-zA-Z0-9_.$]+)\b(?::\s*([^\r\n]+))?'
)
_STACK_FRAME_RE = re.compile(
    r'^\s*at\s+([a-zA-Z0-9_.$<>]+\([^)\r\n]*\))',
    re.MULTILINE,
)

_FRAMEWORK_PREFIXES = (
    'java.',
    'javax.',
    'sun.',
    'com.sun.',
    'jdk.',
    'org.apache.catalina.',
    'org.apache.coyote.',
    'org.apache.tomcat.',
    'org.apache.juli.',
    'org.apache.jasper.',
    'org.apache.naming.',
)

_PRIORITY_APP_PREFIXES = (
    'com.entrust.',
    'com.mercantil.',
    'com.itservicios.',
)


def _snapshots_path(data_dir):
    return os.path.join(data_dir, 'audit_snapshots.json')


def extract_java_exception_signature(raw_block, fallback_message=''):
    """Extrae clase de excepción raíz, mensaje corto y primer frame relevante."""
    text = str(raw_block or '')
    msg_fallback = str(fallback_message or '').strip()
    combined = f'{text}\n{msg_fallback}' if msg_fallback and msg_fallback not in text else text

    caused_matches = list(_CAUSED_BY_RE.finditer(combined))
    if caused_matches:
        last_c = caused_matches[-1]
        exc_class = (last_c.group(1) or 'java.lang.Exception').strip()
        exc_msg = (last_c.group(2) or '').strip()
    else:
        hdr_matches = list(_EXC_HEADER_RE.finditer(combined))
        if hdr_matches:
            first_h = hdr_matches[0]
            exc_class = (first_h.group(1) or 'java.lang.Exception').strip()
            exc_msg = (first_h.group(2) or '').strip()
        else:
            exc_class = 'Tomcat/JVM Exception'
            exc_msg = (text.splitlines()[0] if text.splitlines() else msg_fallback)[:180]

    frames = [m.group(1).strip() for m in _STACK_FRAME_RE.finditer(combined)]
    root_frame = '(sin frame de stack)'
    if frames:
        app_priority = [f for f in frames if f.startswith(_PRIORITY_APP_PREFIXES)]
        if app_priority:
            root_frame = app_priority[0]
        else:
            non_fw = [f for f in frames if not f.startswith(_FRAMEWORK_PREFIXES)]
            root_frame = non_fw[0] if non_fw else frames[0]

    clean_msg = re.sub(r'\s+', ' ', exc_msg or '')[:220]
    return exc_class[:140], clean_msg, root_frame[:180]


def extract_top_java_stack_traces(cur, intervals=None, starts=None, resolve_source_fn=None, limit=10):
    """Agrupa las excepciones Java de Tomcat/JVM desde SQLite por firma raíz."""
    if cur is None:
        return []
    groups = {}

    query = """
        SELECT line_num, event_type, event_outcome, event_time, message, raw
        FROM logs
        WHERE event_type IN (
                'TOMCAT_JAVA_EXCEPTION',
                'TOMCAT_SEVERE',
                'TOMCAT_LDAP_ERROR',
                'TOMCAT_NETWORK_ERROR',
                'TOMCAT_SSL_TLS',
                'TOMCAT_DEPLOY_ERROR',
                'JVM_OOM'
              )
           OR (
               event_type IN ('TOMCAT_WARN', 'TOMCAT_THREAD_POOL')
               AND (
                   raw LIKE '%Exception%'
                   OR raw LIKE '%Caused by:%'
                   OR message LIKE '%Exception%'
               )
           )
    """
    try:
        rows = cur.execute(query).fetchall()
    except Exception:
        return []

    for row in rows:
        try:
            line_num, etype, outcome, ts, msg, raw_line = row
        except Exception:
            continue
        blob = raw_line or msg or ''
        exc_class, exc_msg, root_frame = extract_java_exception_signature(blob, msg or '')
        sig_key = f'{exc_class}||{root_frame}'

        node_label = 'Tomcat / JVM'
        fname = ''
        if callable(resolve_source_fn) and intervals is not None:
            try:
                srv_tag, src_file = resolve_source_fn(line_num, intervals, starts)
                if srv_tag:
                    node_label = srv_tag
                if src_file:
                    fname = src_file
            except Exception:
                pass

        grp = groups.get(sig_key)
        if grp is None:
            grp = {
                'signature': sig_key,
                'exceptionClass': exc_class,
                'rootFrame': root_frame,
                'sampleMessage': exc_msg,
                'count': 0,
                'nodes': set(),
                'files': set(),
                'codes': set(),
                'firstSeen': str(ts or ''),
                'lastSeen': str(ts or ''),
                'sampleTrace': str(blob)[:1500],
            }
            groups[sig_key] = grp

        grp['count'] += 1
        if node_label:
            grp['nodes'].add(str(node_label))
        if fname:
            grp['files'].add(str(fname))
        if etype:
            grp['codes'].add(str(etype))
        ts_s = str(ts or '')
        if ts_s:
            if not grp['firstSeen'] or ts_s < grp['firstSeen']:
                grp['firstSeen'] = ts_s
            if not grp['lastSeen'] or ts_s > grp['lastSeen']:
                grp['lastSeen'] = ts_s
        if exc_msg and not grp['sampleMessage']:
            grp['sampleMessage'] = exc_msg
        if len(str(blob)) > len(grp['sampleTrace']) and ('at ' in str(blob) or 'Caused by:' in str(blob)):
            grp['sampleTrace'] = str(blob)[:1500]

    ranked = sorted(groups.values(), key=lambda g: g['count'], reverse=True)
    result = []
    for g in ranked[:max(1, min(int(limit or 10), 50))]:
        result.append({
            'exceptionClass': g['exceptionClass'],
            'rootFrame': g['rootFrame'],
            'sampleMessage': g['sampleMessage'],
            'count': g['count'],
            'nodes': sorted(g['nodes']),
            'files': sorted(g['files'])[:8],
            'codes': sorted(g['codes']),
            'firstSeen': g['firstSeen'],
            'lastSeen': g['lastSeen'],
            'sampleTrace': g['sampleTrace'],
        })
    return result


def load_snapshots(data_dir):
    path = _snapshots_path(data_dir)
    if not os.path.exists(path):
        return []
    with _SNAPSHOT_LOCK:
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except Exception:
            return []


def _write_snapshots(data_dir, snapshots):
    os.makedirs(data_dir, exist_ok=True)
    path = _snapshots_path(data_dir)
    with _SNAPSHOT_LOCK:
        tmp = f'{path}.tmp.{os.getpid()}.{threading.get_ident()}'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(snapshots, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)


def save_snapshot(data_dir, snapshot):
    with _SNAPSHOT_LOCK:
        items = load_snapshots(data_dir)
        snap = dict(snapshot or {})
        if not snap.get('id'):
            snap['id'] = f"snap_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        if not snap.get('savedAt'):
            snap['savedAt'] = time.strftime('%Y-%m-%d %H:%M:%S')
        # Evita duplicados por ID reemplazando si existiera
        items = [s for s in items if s.get('id') != snap['id']]
        items.insert(0, snap)
        items = items[:200]
        _write_snapshots(data_dir, items)
        return snap


def delete_snapshot(data_dir, snapshot_id):
    sid = str(snapshot_id or '').strip()
    if not sid:
        return False
    with _SNAPSHOT_LOCK:
        items = load_snapshots(data_dir)
        filtered = [s for s in items if str(s.get('id', '')) != sid]
        if len(filtered) == len(items):
            return False
        _write_snapshots(data_dir, filtered)
        return True


def build_snapshot_from_session(client_name, db_name, fm, stats_obj=None, label=None, saved_by='system'):
    """Construye un snapshot normalizado desde forensic_matrix (+ stats_json opcional)."""
    fm = fm if isinstance(fm, dict) else {}
    st = stats_obj if isinstance(stats_obj, dict) else {}
    pm = fm.get('postMortem') or {}
    bd = pm.get('breakdown') or {}
    tomcat = fm.get('tomcatHealth') or {}
    db = fm.get('dbHealth') or {}
    latency = (fm.get('latencyTelemetry') or {}).get('summary') or {}
    users_list = fm.get('usersList') or []
    code_matrix = fm.get('codeMatrix') or []

    total_logs = int(fm.get('totalLogs') or st.get('totalLogs') or 0)
    total_errors = int(fm.get('totalErrors') or st.get('totalErrors') or 0)
    errors_520 = int(bd.get('authentication520Errors') or 0)
    tomcat_errors = int(tomcat.get('totalTomcatErrors') or bd.get('tomcatJvmErrors') or 0)
    aud_critical = int(bd.get('auditCriticalErrors') or 0)
    db_incidents = int(db.get('totalDbIncidents') or bd.get('databaseIncidents') or 0)

    health_pct = round(max(0.0, (1.0 - (total_errors / total_logs)) * 100.0), 2) if total_logs > 0 else 100.0

    loaded_files = st.get('loadedFiles') or []
    servers_set = {
        str(f.get('server') or '').strip()
        for f in loaded_files
        if isinstance(f, dict) and str(f.get('server') or '').strip()
    }

    locked_active = fm.get('activeLockedUsers')
    if locked_active is None:
        locked_active = sum(1 for u in users_list if u.get('isLocked'))
    recovered_users = fm.get('recoveredLockedUsers')
    if recovered_users is None:
        recovered_users = sum(1 for u in users_list if u.get('hadHistoricalLock') and not u.get('isLocked'))
    failed_users = int(fm.get('usersWithErrors') or sum(1 for u in users_list if int(u.get('errors') or 0) > 0))
    total_users = int(fm.get('uniqueValidUsers') or len(users_list))

    top_codes = {}
    unprefixed_5205003 = 0
    if isinstance(code_matrix, list):
        sorted_cm = sorted(
            [c for c in code_matrix if isinstance(c, dict)],
            key=lambda c: (int(c.get('failCount') or 0), int(c.get('totalInteractions') or 0)),
            reverse=True,
        )
        for c_item in sorted_cm[:40]:
            ck = str(c_item.get('code') or '').strip()
            if not ck:
                continue
            fc = int(c_item.get('failCount') or 0)
            tc = int(c_item.get('totalInteractions') or 0)
            val = fc if fc > 0 else tc
            top_codes[ck] = val
            if ck == '5205003':
                unprefixed_5205003 = fc if fc > 0 else tc
    if errors_520 == 0 and isinstance(code_matrix, list):
        errors_520 = sum(int(c.get('failCount') or 0) for c in code_matrix if isinstance(c, dict) and c.get('kind') == 'ERROR_520')
    if unprefixed_5205003 == 0:
        unprefixed_5205003 = sum(
            int((u.get('codes') or {}).get('5205003', {}).get('errors') or 0)
            or (int(u.get('errors') or 0) if '/' not in str(u.get('user') or '') else 0)
            for u in users_list
            if isinstance(u, dict) and int(u.get('errors') or 0) > 0
        )

    now_str = time.strftime('%Y-%m-%d %H:%M:%S')
    t_start = pm.get('startTime') or ''
    t_end = pm.get('endTime') or ''
    t_range = f'{t_start} -> {t_end}' if (t_start and t_start != 'N/A' and t_end and t_end != 'N/A') else ''

    return {
        'id': f"snap_{int(time.time())}_{uuid.uuid4().hex[:6]}",
        'savedAt': now_str,
        'savedBy': saved_by or 'system',
        'label': (label or '').strip() or f"Auditoría {client_name or 'Cliente'} ({now_str[:16]})",
        'clientName': client_name or st.get('client') or 'Cliente Entrust',
        'dbName': db_name or fm.get('activeDb') or '',
        'serverCount': len(servers_set),
        'filesCount': len(loaded_files),
        'totalEvents': total_logs,
        'healthIndex': float(health_pct),
        'totalErrors': total_errors,
        'errors520': errors_520,
        'tomcatErrors': tomcat_errors,
        'audCritical': aud_critical,
        'dbIncidents': db_incidents,
        'totalUsers': total_users,
        'failedUsers': failed_users,
        'activeLockedUsers': int(locked_active or 0),
        'recoveredUsers': int(recovered_users or 0),
        'unprefixed5205003Failures': int(unprefixed_5205003),
        'latencyAvgMs': float(latency.get('avgMs') or 0.0),
        'latencyP95Ms': float(latency.get('p95Ms') or 0.0),
        'timeRange': t_range,
        'topCodes': top_codes,
    }


def _metric_status(delta, higher_is_better=False, tolerance=0.0):
    if abs(delta) <= tolerance:
        return 'ESTABLE'
    improved = (delta > 0) if higher_is_better else (delta < 0)
    return 'MEJORA' if improved else 'DEGRADACION'


def compare_snapshots(base_snap, current_snap):
    """Compara snapshot base vs sesión/snapshot actual y calcula deltas deterministas."""
    b = base_snap if isinstance(base_snap, dict) else {}
    c = current_snap if isinstance(current_snap, dict) else {}

    metrics_spec = [
        ('healthIndex', 'Salud Global (%)', True, 0.01),
        ('totalEvents', 'Eventos Totales', True, 0),
        ('totalErrors', 'Incidentes Críticos Totales', False, 0),
        ('errors520', 'Errores Motor Core (520xxx)', False, 0),
        ('tomcatErrors', 'Fallos Tomcat / JVM', False, 0),
        ('audCritical', 'Alertas AUD Críticas', False, 0),
        ('dbIncidents', 'Incidentes Oracle / JDBC', False, 0),
        ('activeLockedUsers', 'Cuentas Bloqueadas Activas', False, 0),
        ('unprefixed5205003Failures', 'Fallos Sin Prefijo (5205003)', False, 0),
        ('latencyP95Ms', 'Latencia P95 (ms)', False, 0.5),
    ]

    metrics = {}
    for key, label, higher_better, tol in metrics_spec:
        bv = float(b.get(key) or 0)
        cv = float(c.get(key) or 0)
        delta = round(cv - bv, 2)
        pct = round(((cv - bv) / bv) * 100.0, 2) if bv != 0 else (0.0 if cv == 0 else 100.0)
        metrics[key] = {
            'key': key,
            'label': label,
            'base': bv,
            'current': cv,
            'delta': delta,
            'pctChange': pct,
            'status': _metric_status(delta, higher_is_better=higher_better, tolerance=tol),
        }

    base_codes = b.get('topCodes') or {}
    curr_codes = c.get('topCodes') or {}
    all_codes = set(base_codes.keys()) | set(curr_codes.keys())
    code_deltas = []
    for code in all_codes:
        bv = int(base_codes.get(code) or 0)
        cv = int(curr_codes.get(code) or 0)
        if bv == 0 and cv == 0:
            continue
        delta = cv - bv
        code_deltas.append({
            'code': code,
            'base': bv,
            'current': cv,
            'delta': delta,
            'status': _metric_status(delta, higher_is_better=False, tolerance=0),
        })
    code_deltas.sort(key=lambda x: (abs(x['delta']), x['current']), reverse=True)

    # Resumen textual limpio (cero emojis)
    hd = metrics['healthIndex']['delta']
    td = int(metrics['totalErrors']['delta'])
    ld = int(metrics['activeLockedUsers']['delta'])
    pd = int(metrics['unprefixed5205003Failures']['delta'])
    summary_parts = [
        f"Salud global {metrics['healthIndex']['status']} ({'+' if hd >= 0 else ''}{hd} pts: {b.get('healthIndex', 0)}% -> {c.get('healthIndex', 0)}%).",
        f"Incidentes críticos: {'+' if td >= 0 else ''}{td} ({int(b.get('totalErrors', 0)):,} -> {int(c.get('totalErrors', 0)):,}).",
        f"Cuentas bloqueadas activas: {'+' if ld >= 0 else ''}{ld} ({int(b.get('activeLockedUsers', 0)):,} -> {int(c.get('activeLockedUsers', 0)):,}).",
        f"Errores 5205003 sin prefijo: {'+' if pd >= 0 else ''}{pd} ({int(b.get('unprefixed5205003Failures', 0)):,} -> {int(c.get('unprefixed5205003Failures', 0)):,}).",
    ]

    return {
        'base': {
            'id': b.get('id', ''),
            'label': b.get('label', 'Auditoría Base'),
            'savedAt': b.get('savedAt', ''),
            'clientName': b.get('clientName', ''),
            'timeRange': b.get('timeRange', ''),
        },
        'current': {
            'id': c.get('id', 'live'),
            'label': c.get('label', 'Sesión Actual'),
            'savedAt': c.get('savedAt', ''),
            'clientName': c.get('clientName', ''),
            'timeRange': c.get('timeRange', ''),
        },
        'metrics': metrics,
        'codeDeltas': code_deltas[:20],
        'summaryText': ' '.join(summary_parts),
    }
