/**
 * Enterprise Suite v3.19.0 — Gobernanza, Top Stack Traces Tomcat,
 * Comparativa Histórica de Auditorías y Paquete de Entrega 1-Clic (.ZIP).
 */
(function () {
  'use strict';

  const v319State = {
    authEnabled: false,
    authenticated: false,
    user: null,
    snapshots: [],
    lastComparison: null,
    lastFm: null,
    fetchPatched: false,
    listenersBound: false,
    exportingZip: false,
  };

  function esc(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function stripEmojis(s) {
    return String(s ?? '')
      .replace(/[\u{1F300}-\u{1FAFF}\u2600-\u27BF\u2139\u23F0-\u23FF]/gu, '')
      .trim();
  }

  function getActiveClientName() {
    try {
      const profName = (typeof window.getActiveClientProfileGlobal === 'function')
        ? (window.getActiveClientProfileGlobal()?.name || '')
        : '';
      if (profName) return String(profName).trim();

      const streamClient = window.appState?.globalStreamMetrics?.client || '';
      if (streamClient) return String(streamClient).trim();

      const sel = document.getElementById('active-client-session-select');
      if (sel && sel.selectedIndex >= 0) {
        const opt = sel.options[sel.selectedIndex];
        const rawTxt = (opt?.textContent || '').replace(/\s*\(Release[^)]*\)\s*$/i, '').trim();
        if (rawTxt && !/^general$/i.test(rawTxt)) return rawTxt;
      }

      return String(window.appState?.activeClient?.name || '').trim();
    } catch (_) {
      return '';
    }
  }

  function isPiiEnabled() {
    try {
      if (typeof window.isPiiMaskEnabledGlobal === 'function') {
        return !!window.isPiiMaskEnabledGlobal();
      }
      const btn = document.getElementById('btn-toggle-pii-mask');
      return !!(btn && btn.classList.contains('active'));
    } catch (_) {
      return false;
    }
  }

  function maskTextIfPii(text) {
    if (!isPiiEnabled()) return String(text ?? '');
    if (typeof window.maskPiiTextGlobal === 'function') {
      return window.maskPiiTextGlobal(String(text ?? ''));
    }
    return String(text ?? '').replace(/(\d{3,6})\d{4}(\b|@)/g, '$1****$2');
  }

  function showToast(msg, isError) {
    if (typeof window.showToastGlobal === 'function') {
      window.showToastGlobal(msg, isError ? 'error' : 'info');
      return;
    }
    let el = document.getElementById('v319-floating-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'v319-floating-toast';
      el.style.cssText = 'position:fixed;bottom:22px;right:22px;z-index:999999;padding:10px 16px;border-radius:8px;font-size:0.84rem;font-weight:700;box-shadow:0 8px 24px rgba(0,0,0,0.45);transition:opacity 0.25s;max-width:460px;';
      document.body.appendChild(el);
    }
    el.style.zIndex = '999999';
    el.style.background = isError ? '#991b1b' : '#0a3d6d';
    el.style.color = '#fff';
    el.style.border = isError ? '1px solid #f87171' : '1px solid #38bdf8';
    el.style.opacity = '1';
    el.textContent = msg;
    clearTimeout(el._timer);
    el._timer = setTimeout(() => { el.style.opacity = '0'; }, isError ? 7000 : 4500);
  }

  // =========================================================================
  // 1. TOP STACK TRACES JAVA (catalina.out) — UI + REPORTE PDF (0 EMOJIS)
  // =========================================================================
  function renderTomcatStackTracesOverview(fm) {
    v319State.lastFm = fm || v319State.lastFm;
    const host = document.getElementById('tomcat-stacktraces-overview-panel');
    if (!host) return;

    const topStacks = fm?.tomcatHealth?.topStackTraces || [];
    if (!topStacks.length) {
      host.innerHTML = `
        <div class="glass-card" style="padding:14px 16px; border:1px solid var(--border-color); border-radius:8px;">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
            <div>
              <h4 style="margin:0; font-size:0.95rem; color:var(--text-main);">Top Causas Raiz Java / Tomcat (catalina.out)</h4>
              <div style="font-size:0.78rem; color:var(--text-muted); margin-top:2px;">
                Sin excepciones Java agrupadas en la sesión activa (0 trazas TOMCAT_JAVA_EXCEPTION / TOMCAT_SEVERE con stack trace).
              </div>
            </div>
            <span class="badge-pill" style="background:rgba(16,185,129,0.15); color:#10b981; border:1px solid rgba(16,185,129,0.35); padding:3px 10px; border-radius:999px; font-size:0.74rem; font-weight:700;">SIN EXCEPCIONES JAVA</span>
          </div>
        </div>
      `;
      return;
    }

    const totalStackEvents = topStacks.reduce((a, b) => a + Number(b.count || 0), 0);
    const rowsHtml = topStacks.map((st, idx) => {
      const nodesStr = (st.nodes || []).join(', ') || 'Tomcat / JVM';
      const msgClean = maskTextIfPii(st.sampleMessage || '(sin mensaje de detalle)');
      const traceRaw = maskTextIfPii(st.sampleTrace || '');
      return `
        <tr style="border-bottom:1px solid var(--border-color);">
          <td style="padding:8px 10px; font-weight:800; color:var(--it-blue); text-align:center;">#${idx + 1}</td>
          <td style="padding:8px 10px;">
            <div style="font-family:monospace; font-weight:800; color:#f87171; font-size:0.82rem; word-break:break-word;">${esc(st.exceptionClass)}</div>
            <div style="font-family:monospace; font-size:0.75rem; color:var(--text-muted); margin-top:2px; word-break:break-all;">Frame: ${esc(st.rootFrame)}</div>
            <div style="font-size:0.75rem; color:var(--text-main); margin-top:4px;">${esc(msgClean.slice(0, 180))}</div>
            ${traceRaw ? `
              <details style="margin-top:4px;">
                <summary style="cursor:pointer; font-size:0.72rem; color:#38bdf8; font-weight:700;">Ver stack trace completo (${traceRaw.length} chars)</summary>
                <pre style="margin-top:6px; padding:8px; background:rgba(15,23,42,0.85); color:#e2e8f0; border-radius:6px; font-size:0.71rem; white-space:pre-wrap; overflow-x:auto; max-height:220px;">${esc(traceRaw)}</pre>
              </details>
            ` : ''}
          </td>
          <td style="padding:8px 10px; text-align:right; font-family:monospace; font-weight:800; font-size:0.88rem; color:#fbbf24;">${Number(st.count || 0).toLocaleString()}</td>
          <td style="padding:8px 10px; font-size:0.76rem; color:var(--text-main);">${esc(nodesStr)}</td>
          <td style="padding:8px 10px; font-size:0.72rem; font-family:monospace; color:var(--text-muted);">
            <div>${esc(st.firstSeen || '-')}</div>
            <div>${esc(st.lastSeen || '-')}</div>
          </td>
          <td style="padding:8px 10px; text-align:center;">
            <button type="button" class="btn btn-sm btn-copy-stack-tc" data-idx="${idx}" style="font-size:0.72rem; padding:4px 8px; background:#0a3d6d; color:#fff; border:none; border-radius:4px; cursor:pointer;">Copiar TrustedCare</button>
          </td>
        </tr>
      `;
    }).join('');

    host.innerHTML = `
      <div class="glass-card" style="padding:16px; border:1px solid var(--border-color); border-radius:8px;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
          <div>
            <h4 style="margin:0; font-size:0.96rem; color:var(--text-main);">Top Causas Raiz Java / catalina.out (${topStacks.length} firmas agrupadas)</h4>
            <div style="font-size:0.78rem; color:var(--text-muted); margin-top:2px;">Agrupamiento determinista por excepción raíz (innermost Caused by) y primer frame aplicativo.</div>
          </div>
          <span style="background:rgba(248,113,113,0.16); color:#fca5a5; border:1px solid rgba(248,113,113,0.35); padding:3px 10px; border-radius:999px; font-size:0.75rem; font-weight:800; font-family:monospace;">${totalStackEvents.toLocaleString()} eventos Java</span>
        </div>
        <div style="overflow-x:auto;">
          <table style="width:100%; border-collapse:collapse; font-size:0.8rem;">
            <thead>
              <tr style="background:rgba(15,23,42,0.55); border-bottom:1px solid var(--border-color); text-align:left;">
                <th style="padding:7px 10px; width:46px; text-align:center;">#</th>
                <th style="padding:7px 10px;">Excepción Raíz &amp; Frame Aplicativo</th>
                <th style="padding:7px 10px; text-align:right; width:95px;">Ocurrencias</th>
                <th style="padding:7px 10px; width:170px;">Nodos</th>
                <th style="padding:7px 10px; width:150px;">Primera / Última</th>
                <th style="padding:7px 10px; text-align:center; width:130px;">Ticket</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </div>
    `;

    host.querySelectorAll('.btn-copy-stack-tc').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-idx') || 0);
        const st = topStacks[idx];
        if (!st) return;
        const snippet = [
          `[IT SERVICIOS - Entrust Suite] Stack Trace Tomcat/JVM`,
          `Excepcion: ${st.exceptionClass}`,
          `Frame Raiz: ${st.rootFrame}`,
          `Ocurrencias: ${st.count} | Nodos: ${(st.nodes || []).join(', ')}`,
          `Ventana: ${st.firstSeen || '-'} -> ${st.lastSeen || '-'}`,
          `Mensaje: ${maskTextIfPii(st.sampleMessage || '')}`,
          `Traza:`,
          maskTextIfPii(st.sampleTrace || ''),
        ].join('\n');
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(snippet).then(() => showToast('Stack trace copiado para TrustedCare.')).catch(() => showToast('No se pudo copiar al portapapeles.', true));
        } else {
          showToast('Portapapeles no disponible en este contexto.', true);
        }
      });
    });
  }

  function buildTomcatStackTracesReportHtml(fm) {
    const topStacks = fm?.tomcatHealth?.topStackTraces || [];
    if (!topStacks.length) return '';
    const rows = topStacks.slice(0, 10).map((st, idx) => `
      <tr style="background:${idx % 2 === 0 ? '#ffffff' : '#f8fafc'}; page-break-inside:avoid;">
        <td style="padding:5px 7px; border:1px solid #cbd5e1; text-align:center; font-weight:800;">${idx + 1}</td>
        <td style="padding:5px 7px; border:1px solid #cbd5e1; font-family:Consolas,monospace; font-size:9.5px; color:#991b1b; word-break:break-word;"><strong>${esc(stripEmojis(st.exceptionClass))}</strong><br><span style="color:#475569;">${esc(stripEmojis(st.rootFrame))}</span></td>
        <td style="padding:5px 7px; border:1px solid #cbd5e1; text-align:right; font-family:monospace; font-weight:800;">${Number(st.count || 0).toLocaleString()}</td>
        <td style="padding:5px 7px; border:1px solid #cbd5e1; font-size:9.5px;">${esc(stripEmojis((st.nodes || []).join(', ') || 'Tomcat / JVM'))}</td>
        <td style="padding:5px 7px; border:1px solid #cbd5e1; font-size:9.5px; word-break:break-word;">${esc(stripEmojis(maskTextIfPii(st.sampleMessage || '-')))}</td>
      </tr>
    `).join('');
    return `
      <div style="margin-top:14px; page-break-inside:avoid;">
        <h4 style="color:#9a3412; font-size:12px; margin:0 0 6px 0; font-weight:800;">[STACK TRACES JAVA] Top Causas Raiz Agrupadas en catalina.out (${topStacks.length} firmas)</h4>
        <table class="report-table" style="width:100%; border-collapse:collapse; font-size:10px;">
          <thead>
            <tr style="background:#fff7ed; color:#9a3412; text-align:left;">
              <th style="padding:6px; border:1px solid #fdba74; background:#fff7ed; color:#9a3412; width:5%; text-align:center;">#</th>
              <th style="padding:6px; border:1px solid #fdba74; background:#fff7ed; color:#9a3412; width:35%;">Excepcion Raiz &amp; Frame Aplicativo</th>
              <th style="padding:6px; border:1px solid #fdba74; background:#fff7ed; color:#9a3412; width:11%; text-align:right;">Ocurrencias</th>
              <th style="padding:6px; border:1px solid #fdba74; background:#fff7ed; color:#9a3412; width:17%;">Nodos</th>
              <th style="padding:6px; border:1px solid #fdba74; background:#fff7ed; color:#9a3412; width:32%;">Mensaje / Evidencia</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  // =========================================================================
  // 2. COMPARATIVA HISTÓRICA ENTRE AUDITORÍAS (SNAPSHOTS + DELTA ENGINE)
  // =========================================================================
  async function refreshAuditSnapshots(autoCompareFirst) {
    try {
      const c = getActiveClientName();
      const q = c ? `?client=${encodeURIComponent(c)}` : '';
      const res = await fetch(`/api/audit-snapshots${q}`);
      if (!res.ok) return [];
      const data = await res.json();
      v319State.snapshots = Array.isArray(data.snapshots) ? data.snapshots : [];
      if (autoCompareFirst && v319State.snapshots.length > 0 && !v319State.lastComparison) {
        const baseId = v319State.snapshots[0].id;
        await compareAgainstSnapshot(baseId, 'live', true);
      }
      renderAuditHistoryOverview(v319State.lastFm);
      return v319State.snapshots;
    } catch (_) {
      return [];
    }
  }

  async function compareAgainstSnapshot(baseId, targetId, silent) {
    if (!baseId) {
      if (!silent) showToast('Seleccione un snapshot base primero.', true);
      return null;
    }
    try {
      const c = getActiveClientName();
      const qs = new URLSearchParams({ baseId, targetId: targetId || 'live' });
      if (c) qs.set('client', c);
      const res = await fetch(`/api/audit-snapshots/compare?${qs.toString()}`);
      const data = await res.json();
      if (!res.ok) {
        if (!silent) showToast(data.error || 'No fue posible comparar contra la sesión actual.', true);
        return null;
      }
      v319State.lastComparison = data.comparison || null;
      renderAuditHistoryOverview(v319State.lastFm);
      return v319State.lastComparison;
    } catch (e) {
      if (!silent) showToast(`Error al comparar auditorías: ${e.message}`, true);
      return null;
    }
  }

  async function saveCurrentAuditSnapshot(label) {
    try {
      const res = await fetch('/api/audit-snapshots', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client: getActiveClientName(), label: label || '' }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Error guardando snapshot de auditoría.', true);
        return;
      }
      v319State.snapshots = Array.isArray(data.snapshots) ? data.snapshots : v319State.snapshots;
      showToast(`Snapshot guardado: ${data.snapshot?.label || data.snapshot?.id}`);
      if (data.snapshot?.id) {
        await compareAgainstSnapshot(data.snapshot.id, 'live', true);
      } else {
        renderAuditHistoryOverview(v319State.lastFm);
      }
    } catch (e) {
      showToast(`Error guardando snapshot: ${e.message}`, true);
    }
  }

  async function deleteAuditSnapshot(snapshotId) {
    if (!snapshotId) return;
    try {
      const res = await fetch('/api/audit-snapshots/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: snapshotId }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'No se pudo eliminar el snapshot.', true);
        return;
      }
      v319State.snapshots = Array.isArray(data.snapshots) ? data.snapshots : [];
      if (v319State.lastComparison?.base?.id === snapshotId) {
        v319State.lastComparison = null;
      }
      showToast('Snapshot eliminado del histórico.');
      renderAuditHistoryOverview(v319State.lastFm);
    } catch (e) {
      showToast(`Error eliminando snapshot: ${e.message}`, true);
    }
  }

  function renderAuditHistoryOverview(fm) {
    v319State.lastFm = fm || v319State.lastFm;
    const host = document.getElementById('audit-history-overview-panel');
    if (!host) return;

    const snaps = v319State.snapshots || [];
    const comp = v319State.lastComparison;
    const selectedId = comp?.base?.id || (snaps[0]?.id || '');

    const optionsHtml = snaps.length
      ? snaps.map(s => `<option value="${esc(s.id)}" ${s.id === selectedId ? 'selected' : ''}>${esc(s.label)} [${esc(s.savedAt)} | Salud ${s.healthIndex}%]</option>`).join('')
      : '<option value="">-- Sin snapshots guardados aún --</option>';

    let deltaHtml = '';
    if (comp && comp.metrics) {
      const metricOrder = ['healthIndex', 'totalErrors', 'errors520', 'tomcatErrors', 'audCritical', 'activeLockedUsers', 'unprefixed5205003Failures', 'latencyP95Ms'];
      const cards = metricOrder.map(k => {
        const m = comp.metrics[k];
        if (!m) return '';
        const stColor = m.status === 'MEJORA' ? '#10b981' : (m.status === 'DEGRADACION' ? '#f87171' : '#94a3b8');
        const sign = Number(m.delta) >= 0 ? '+' : '';
        return `
          <div style="background:rgba(15,23,42,0.45); border:1px solid var(--border-color); border-left:3px solid ${stColor}; padding:8px 10px; border-radius:6px;">
            <div style="font-size:0.72rem; color:var(--text-muted);">${esc(m.label)}</div>
            <div style="display:flex; justify-content:space-between; align-items:baseline; margin-top:4px;">
              <strong style="font-size:0.98rem; font-family:monospace; color:var(--text-main);">${m.base} -&gt; ${m.current}</strong>
              <span style="font-size:0.74rem; font-weight:800; color:${stColor}; font-family:monospace;">${sign}${m.delta} (${m.status})</span>
            </div>
          </div>
        `;
      }).join('');

      deltaHtml = `
        <div style="margin-top:12px; padding:10px 12px; border-radius:6px; background:rgba(2,132,199,0.08); border:1px solid rgba(56,189,248,0.28); font-size:0.8rem; color:var(--text-main);">
          <strong>Resumen Comparativo:</strong> ${esc(comp.summaryText || '')}
        </div>
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:8px; margin-top:10px;">${cards}</div>
      `;
    }

    host.innerHTML = `
      <div class="glass-card" style="padding:16px; border:1px solid var(--border-color); border-radius:8px;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:10px;">
          <div>
            <h4 style="margin:0; font-size:0.96rem; color:var(--text-main);">Comparativa Histórica Entre Auditorías (${snaps.length} snapshots)</h4>
            <div style="font-size:0.78rem; color:var(--text-muted); margin-top:2px;">Guarda líneas base persistentes (sobreviven a Limpiar Sesión) y mide mejoras o degradación entre ventanas.</div>
          </div>
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
          <input type="text" id="v319-snapshot-label-input" placeholder="Etiqueta (ej. Línea Base Nov-19)" style="flex:1; min-width:200px; padding:7px 10px; border-radius:6px; border:1px solid var(--border-color); background:var(--bg-card); color:var(--text-main); font-size:0.8rem;">
          <button type="button" id="v319-btn-save-snapshot" class="btn btn-primary" style="font-size:0.78rem; padding:7px 12px;">Guardar Snapshot Base</button>
          <select id="v319-snapshot-select" style="flex:1.2; min-width:220px; padding:7px 10px; border-radius:6px; border:1px solid var(--border-color); background:var(--bg-card); color:var(--text-main); font-size:0.8rem;">${optionsHtml}</select>
          <button type="button" id="v319-btn-compare-snapshot" class="btn" style="font-size:0.78rem; padding:7px 12px; background:#0284c7; color:#fff; border:none; border-radius:6px;">Comparar vs Actual</button>
          <button type="button" id="v319-btn-delete-snapshot" class="btn" style="font-size:0.78rem; padding:7px 10px; background:rgba(220,38,38,0.15); color:#f87171; border:1px solid rgba(248,113,113,0.35); border-radius:6px;">Eliminar</button>
        </div>
        ${deltaHtml}
      </div>
    `;

    document.getElementById('v319-btn-save-snapshot')?.addEventListener('click', () => {
      const lbl = document.getElementById('v319-snapshot-label-input')?.value || '';
      saveCurrentAuditSnapshot(lbl);
    });
    document.getElementById('v319-btn-compare-snapshot')?.addEventListener('click', () => {
      const sel = document.getElementById('v319-snapshot-select')?.value || '';
      compareAgainstSnapshot(sel, 'live', false);
    });
    document.getElementById('v319-btn-delete-snapshot')?.addEventListener('click', () => {
      const sel = document.getElementById('v319-snapshot-select')?.value || '';
      deleteAuditSnapshot(sel);
    });
  }

  function buildHistoryComparisonReportSectionHtml() {
    const comp = v319State.lastComparison;
    if (!comp || !comp.metrics) return '';
    const metricKeys = ['healthIndex', 'totalEvents', 'totalErrors', 'errors520', 'tomcatErrors', 'audCritical', 'dbIncidents', 'activeLockedUsers', 'unprefixed5205003Failures', 'latencyP95Ms'];
    const rows = metricKeys.map((k, idx) => {
      const m = comp.metrics[k];
      if (!m) return '';
      const badgeBg = m.status === 'MEJORA' ? '#dcfce7' : (m.status === 'DEGRADACION' ? '#fee2e2' : '#f1f5f9');
      const badgeFg = m.status === 'MEJORA' ? '#166534' : (m.status === 'DEGRADACION' ? '#991b1b' : '#475569');
      const sign = Number(m.delta) >= 0 ? '+' : '';
      return `
        <tr style="background:${idx % 2 === 0 ? '#ffffff' : '#f8fafc'}; page-break-inside:avoid;">
          <td style="padding:6px 8px; border:1px solid #cbd5e1; font-weight:700;">${esc(stripEmojis(m.label))}</td>
          <td style="padding:6px 8px; border:1px solid #cbd5e1; text-align:right; font-family:monospace;">${m.base}</td>
          <td style="padding:6px 8px; border:1px solid #cbd5e1; text-align:right; font-family:monospace; font-weight:800;">${m.current}</td>
          <td style="padding:6px 8px; border:1px solid #cbd5e1; text-align:right; font-family:monospace;">${sign}${m.delta} (${sign}${m.pctChange}%)</td>
          <td style="padding:6px 8px; border:1px solid #cbd5e1; text-align:center;"><span style="background:${badgeBg}; color:${badgeFg}; padding:2px 6px; border-radius:3px; font-weight:800; font-size:9.5px;">${esc(m.status)}</span></td>
        </tr>
      `;
    }).join('');
    return `
      <div id="rpt-sec-history" class="rpt-s-exec" style="margin-bottom:22px; page-break-inside:avoid;">
        <h3 style="color:#0a3d6d; border-left:4px solid #0284c7; padding-left:10px; margin-bottom:10px; font-size:15px;">
          1B. Comparativa Histórica Entre Auditorías (${esc(stripEmojis(comp.base?.label || 'Línea Base'))} vs. Actual)
        </h3>
        <div style="background:#f8fafc; border:1px solid #cbd5e1; border-left:4px solid #0284c7; padding:8px 12px; border-radius:4px; margin-bottom:10px; font-size:10.5px; color:#1e293b;">
          <strong>Resumen de Tendencia:</strong> ${esc(stripEmojis(comp.summaryText || ''))}
        </div>
        <table class="report-table" style="width:100%; border-collapse:collapse; font-size:10px;">
          <thead>
            <tr style="background:#e0f2fe; color:#0a3d6d;">
              <th style="padding:6px 8px; border:1px solid #cbd5e1; background:#e0f2fe; color:#0a3d6d; text-align:left;">Indicador Auditado</th>
              <th style="padding:6px 8px; border:1px solid #cbd5e1; background:#e0f2fe; color:#0a3d6d; text-align:right;">Snapshot Base</th>
              <th style="padding:6px 8px; border:1px solid #cbd5e1; background:#e0f2fe; color:#0a3d6d; text-align:right;">Sesión Actual</th>
              <th style="padding:6px 8px; border:1px solid #cbd5e1; background:#e0f2fe; color:#0a3d6d; text-align:right;">Variación (Delta)</th>
              <th style="padding:6px 8px; border:1px solid #cbd5e1; background:#e0f2fe; color:#0a3d6d; text-align:center;">Estado</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  // =========================================================================
  // 3. PAQUETE DE ENTREGA AL CLIENTE EN 1 CLIC (.ZIP EJECUTIVO SHA-256)
  // =========================================================================
  async function exportDeliveryZip() {
    if (v319State.exportingZip) return;
    v319State.exportingZip = true;

    document.getElementById('dropdown-export')?.classList.remove('open');
    const modalZipBtn = document.getElementById('btn-download-delivery-zip');
    const origModalBtnHtml = modalZipBtn ? modalZipBtn.innerHTML : '';
    if (modalZipBtn) {
      modalZipBtn.disabled = true;
      modalZipBtn.textContent = '⏳ Empaquetando .ZIP...';
    }

    showToast('Generando Paquete de Entrega Ejecutivo (.ZIP + SHA-256)...');
    try {
      const reportEl = document.getElementById('exec-report-document');
      let reportHtml = '';
      if (reportEl && reportEl.innerHTML && reportEl.innerHTML.trim().length > 100) {
        reportHtml = `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Informe Ejecutivo Entrust</title><style>body{font-family:Arial,Helvetica,sans-serif;background:#fff;color:#0f172a;margin:20px;}table{width:100%;border-collapse:collapse;}th,td{border:1px solid #cbd5e1;padding:6px;}</style></head><body>${reportEl.outerHTML}</body></html>`;
      }
      const piiActive = isPiiEnabled();
      const res = await fetch('/api/export-delivery-zip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: getActiveClientName(),
          maskPii: piiActive,
          reportHtmlAlreadyMasked: piiActive,
          snapshotBaseId: v319State.lastComparison?.base?.id || '',
          reportHtml,
        }),
      });
      const cType = (res.headers.get('Content-Type') || '').toLowerCase();
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try {
          const errJson = await res.json();
          msg = errJson.error || msg;
        } catch (_) {}
        if (res.status === 404 && /Endpoint POST no encontrado/i.test(msg)) {
          msg = 'El backend server.py en memoria es anterior a v3.19.0. Reinicie logdiagnostix.service en Ubuntu.';
        }
        showToast(msg, true);
        return;
      }
      if (!cType.includes('zip') && !cType.includes('octet-stream')) {
        showToast(`Respuesta inesperada del servidor (${cType || 'sin Content-Type'}): verifique versión de server.py.`, true);
        return;
      }
      const blob = await res.blob();
      if (!blob || blob.size < 22) {
        showToast('El archivo .ZIP generado resultó vacío.', true);
        return;
      }
      const disp = res.headers.get('Content-Disposition') || '';
      const m = disp.match(/filename="?([^"]+)"?/i);
      const filename = m ? m[1] : `Paquete_Entrega_Entrust_${new Date().toISOString().slice(0, 10)}.zip`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        URL.revokeObjectURL(url);
        a.remove();
      }, 60000);
      showToast(`Paquete .ZIP descargado (${filename} — ${(blob.size / 1024).toFixed(1)} KB).`);
    } catch (e) {
      showToast(`Error exportando paquete .ZIP: ${e.message}`, true);
    } finally {
      v319State.exportingZip = false;
      if (modalZipBtn) {
        modalZipBtn.disabled = false;
        modalZipBtn.innerHTML = origModalBtnHtml || '📦 Paquete (.ZIP)';
      }
    }
  }

  // =========================================================================
  // 4. GOBERNANZA DE ACCESO: LOGIN + RBAC + BITÁCORA ISO 27001 / SUDEBAN
  // =========================================================================
  function updateAuthHeaderBadge() {
    const btn = document.getElementById('btn-auth-session');
    if (!btn) return;
    if (v319State.authenticated && v319State.user) {
      btn.textContent = `🔐 ${v319State.user.username} (${v319State.user.role})`;
      btn.title = `Sesión iniciada como ${v319State.user.displayName} — Clic para cambiar cuenta o cerrar sesión`;
      btn.style.borderColor = 'rgba(16,185,129,0.55)';
    } else if (v319State.authEnabled) {
      btn.textContent = '🔒 Iniciar Sesión';
      btn.title = 'Autenticación obligatoria activa — Clic para iniciar sesión';
      btn.style.borderColor = 'rgba(248,113,113,0.6)';
    } else {
      btn.textContent = '🔓 Sesión Local';
      btn.title = 'Autenticación opcional (modo compatibilidad). Clic para iniciar sesión o gestionar RBAC.';
      btn.style.borderColor = '';
    }
  }

  function openLoginModal(message) {
    const modal = document.getElementById('auth-login-modal');
    if (!modal) return;
    const msgEl = document.getElementById('auth-login-error-msg');
    if (msgEl) {
      msgEl.textContent = message || '';
      msgEl.style.display = message ? 'block' : 'none';
    }
    const logoutBtn = document.getElementById('btn-auth-logout-action');
    if (logoutBtn) logoutBtn.style.display = v319State.authenticated ? 'inline-block' : 'none';
    modal.style.display = 'flex';
  }

  async function refreshSecurityRbacModalData() {
    try {
      const [uRes, aRes] = await Promise.all([
        fetch('/api/auth/users'),
        fetch('/api/auth/audit-log?limit=150'),
      ]);
      const errBanner = document.getElementById('rbac-admin-error');
      if (uRes.status === 401 || uRes.status === 403 || aRes.status === 401 || aRes.status === 403) {
        if (errBanner) {
          errBanner.textContent = 'Acceso restringido: requiere sesión autenticada con rol admin.';
          errBanner.style.display = 'block';
        }
        return;
      }
      if (errBanner) errBanner.style.display = 'none';
      const uData = await uRes.json();
      const aData = await aRes.json();

      const chk = document.getElementById('rbac-toggle-auth-enabled');
      if (chk) chk.checked = Boolean(uData.authEnabled);

      const uTbody = document.getElementById('rbac-users-tbody');
      if (uTbody) {
        const users = Array.isArray(uData.users) ? uData.users : [];
        uTbody.innerHTML = users.map(u => `
          <tr style="border-bottom:1px solid var(--border-color);">
            <td style="padding:6px 8px; font-family:monospace; font-weight:700;">${esc(u.username)}</td>
            <td style="padding:6px 8px;">${esc(u.displayName)}</td>
            <td style="padding:6px 8px;"><span style="padding:2px 8px; border-radius:4px; font-size:0.74rem; font-weight:800; background:rgba(56,189,248,0.14); color:#38bdf8;">${esc(u.role)}</span></td>
            <td style="padding:6px 8px; font-size:0.74rem; color:var(--text-muted);">${esc(u.lastLoginAt || 'Nunca')}</td>
            <td style="padding:6px 8px; text-align:right;">
              <button type="button" class="btn btn-sm rbac-btn-del-user" data-user="${esc(u.username)}" style="font-size:0.72rem; background:rgba(220,38,38,0.15); color:#f87171; border:1px solid rgba(248,113,113,0.35); border-radius:4px; padding:3px 8px;">Eliminar</button>
            </td>
          </tr>
        `).join('');
        uTbody.querySelectorAll('.rbac-btn-del-user').forEach(btn => {
          btn.addEventListener('click', async () => {
            const uname = btn.getAttribute('data-user');
            const r = await fetch('/api/auth/users', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ action: 'delete', username: uname }),
            });
            const d = await r.json();
            if (!r.ok) showToast(d.error || 'Error eliminando usuario.', true);
            else {
              showToast(`Usuario eliminado: ${uname}`);
              refreshSecurityRbacModalData();
            }
          });
        });
      }

      const aTbody = document.getElementById('rbac-audit-tbody');
      if (aTbody) {
        const evs = Array.isArray(aData.events) ? aData.events : [];
        aTbody.innerHTML = evs.map(ev => `
          <tr style="border-bottom:1px solid var(--border-color); font-size:0.75rem;">
            <td style="padding:5px 7px; font-family:monospace;">${esc(ev.ts)}</td>
            <td style="padding:5px 7px; font-weight:700;">${esc(ev.action)}</td>
            <td style="padding:5px 7px; font-family:monospace;">${esc(ev.user)} (${esc(ev.role)})</td>
            <td style="padding:5px 7px; font-family:monospace;">${esc(ev.ip)}</td>
            <td style="padding:5px 7px;">${esc(ev.status)}</td>
          </tr>
        `).join('') || '<tr><td colspan="5" style="padding:10px; text-align:center;">Sin registros aún.</td></tr>';
      }
    } catch (e) {
      showToast(`Error cargando datos RBAC: ${e.message}`, true);
    }
  }

  function bindStaticListenersOnce() {
    if (v319State.listenersBound) return;
    v319State.listenersBound = true;

    document.getElementById('btn-export-delivery-zip')?.addEventListener('click', exportDeliveryZip);
    document.getElementById('btn-download-delivery-zip')?.addEventListener('click', exportDeliveryZip);

    document.getElementById('btn-auth-session')?.addEventListener('click', () => openLoginModal(''));
    document.getElementById('btn-close-auth-login-modal')?.addEventListener('click', () => {
      document.getElementById('auth-login-modal').style.display = 'none';
    });

    document.getElementById('auth-login-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const username = document.getElementById('auth-login-username')?.value || '';
      const password = document.getElementById('auth-login-password')?.value || '';
      const errEl = document.getElementById('auth-login-error-msg');
      const r = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const d = await r.json();
      if (!r.ok) {
        if (errEl) {
          errEl.textContent = d.error || 'Error de autenticación';
          errEl.style.display = 'block';
        }
        return;
      }
      v319State.authenticated = true;
      v319State.authEnabled = Boolean(d.authEnabled);
      v319State.user = d.user;
      updateAuthHeaderBadge();
      document.getElementById('auth-login-modal').style.display = 'none';
      showToast(`Bienvenido ${d.user?.displayName || d.user?.username} (${d.user?.role})`);
    });

    document.getElementById('btn-auth-logout-action')?.addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      v319State.authenticated = false;
      v319State.user = null;
      updateAuthHeaderBadge();
      document.getElementById('auth-login-modal').style.display = 'none';
      showToast('Sesión cerrada correctamente.');
    });

    document.getElementById('btn-open-security-rbac')?.addEventListener('click', () => {
      const m = document.getElementById('security-rbac-modal');
      if (m) m.style.display = 'flex';
      refreshSecurityRbacModalData();
    });
    document.getElementById('btn-close-security-rbac-modal')?.addEventListener('click', () => {
      document.getElementById('security-rbac-modal').style.display = 'none';
    });
    document.getElementById('rbac-toggle-auth-enabled')?.addEventListener('change', async (ev) => {
      const enabled = Boolean(ev.target.checked);
      const r = await fetch('/api/auth/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authEnabled: enabled }),
      });
      const d = await r.json();
      if (!r.ok) {
        ev.target.checked = !enabled;
        showToast(d.error || 'No autorizado para cambiar configuración de seguridad.', true);
        return;
      }
      v319State.authEnabled = Boolean(d.authEnabled);
      updateAuthHeaderBadge();
      showToast(`Autenticación obligatoria ${v319State.authEnabled ? 'ACTIVADA' : 'DESACTIVADA'}.`);
      refreshSecurityRbacModalData();
    });
    document.getElementById('rbac-create-user-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const username = document.getElementById('rbac-new-username')?.value || '';
      const displayName = document.getElementById('rbac-new-displayname')?.value || '';
      const role = document.getElementById('rbac-new-role')?.value || 'viewer';
      const password = document.getElementById('rbac-new-password')?.value || '';
      const r = await fetch('/api/auth/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'upsert', username, displayName, role, password }),
      });
      const d = await r.json();
      if (!r.ok) {
        showToast(d.error || 'No se pudo guardar el usuario.', true);
        return;
      }
      ev.target.reset();
      showToast(`Usuario guardado: ${d.user?.username} (${d.user?.role})`);
      refreshSecurityRbacModalData();
    });
    document.getElementById('btn-refresh-audit-log')?.addEventListener('click', refreshSecurityRbacModalData);
  }

  async function initAuthAndGovernance() {
    bindStaticListenersOnce();

    if (!v319State.fetchPatched && typeof window.fetch === 'function') {
      v319State.fetchPatched = true;
      const origFetch = window.fetch.bind(window);
      window.fetch = async function (...args) {
        const res = await origFetch(...args);
        const url = typeof args[0] === 'string' ? args[0] : (args[0]?.url || '');
        if (res && res.status === 401 && url.includes('/api/') && !url.includes('/api/auth/')) {
          v319State.authenticated = false;
          updateAuthHeaderBadge();
          openLoginModal('Su sesión expiró o requiere autenticación para continuar.');
        }
        return res;
      };
    }

    try {
      const res = await fetch('/api/auth/status');
      if (res.ok) {
        const data = await res.json();
        v319State.authEnabled = Boolean(data.authEnabled);
        v319State.authenticated = Boolean(data.authenticated);
        v319State.user = data.user || null;
        updateAuthHeaderBadge();
        if (v319State.authEnabled && !v319State.authenticated) {
          openLoginModal('Autenticación obligatoria habilitada en el servidor.');
        }
      }
    } catch (_) {}

    await refreshAuditSnapshots(true);
  }

  window.EnterpriseSuiteV319 = {
    state: v319State,
    renderTomcatStackTracesOverview,
    buildTomcatStackTracesReportHtml,
    refreshAuditSnapshots,
    saveCurrentAuditSnapshot,
    compareAgainstSnapshot,
    renderAuditHistoryOverview,
    buildHistoryComparisonReportSectionHtml,
    exportDeliveryZip,
    initAuthAndGovernance,
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAuthAndGovernance);
  } else {
    initAuthAndGovernance();
  }
})();
