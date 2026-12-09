/**
 * Helper Global de Sanitización HTML Oficial IT SERVICIOS
 */
function escapeHtml(text) {
  if (text === null || text === undefined) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
window.escapeHtml = escapeHtml;

/**
 * IT SERVICIOS DE VENEZUELA, S.A.
 * Motor de Detección de Amenazas, Cuentas Críticas & Ataques de Fuerza Bruta
 * Versión Enterprise v300.0
 */

(function(window) {
  'use strict';

  class ThreatRadarEngine {
    constructor() {
      this.thresholdBruteForce = 15;
    }

    /**
     * Analiza los logs para extraer cuentas atacadas y patrones de fuerza bruta
     */
    analyzeThreats(logs = []) {
      const targetLogs = Array.isArray(logs) ? logs : [];
      const fmDataRef = (typeof window !== 'undefined' && window.UserTraceReport) ? window.UserTraceReport.forensicMatrixData : null;
      const matrixUsers = (fmDataRef && Array.isArray(fmDataRef.usersList)) ? fmDataRef.usersList : [];
      const cachedUsers = (typeof window !== 'undefined' && window.UserTraceReport && window.UserTraceReport.cachedStats)
        ? Object.values(window.UserTraceReport.cachedStats)
        : [];
      const isServerApi = !!(typeof window !== 'undefined' && window.appState && window.appState.isServerApi);

      // Si no hay logs ni usuarios indexados en la sesión actual, retornar estado 100% limpio
      if (targetLogs.length === 0 && matrixUsers.length === 0 && cachedUsers.length === 0) {
        return {
          totalFailedAuth: 0,
          topTargetUsers: [],
          topAttackingIPs: [],
          isUnderMassiveAttack: false,
          detectedVictimsCount: 0
        };
      }

      const userMap = new Map();
      const ipMap = new Map();
      let totalFailedAuth = 0;

      const step = targetLogs.length > 15000 ? Math.max(1, Math.floor(targetLogs.length / 15000)) : 1;
      for (let i = 0; i < targetLogs.length; i += step) {
        const l = targetLogs[i];
        const msg = (l.message || '') + ' ' + (l.raw || '');
        const isAuthFail = (l.level === 'CRITICAL' || l.level === 'ERROR') ||
                           /(5202013|5205079|5201006|5201007|5201010|5203016|Invalid user ID|password|locked|FAIL|bulkidentityguard\.add\.error)/i.test(msg);

        if (!isAuthFail) continue;
        totalFailedAuth++;

        // Extraer usuario (evitar sobrescribir desde RAM cuando SQLite ya tiene el censo autoritativo)
        if (!(isServerApi && matrixUsers.length > 0)) {
          let user = l.user || l.userId || null;
          if (!user || user === 'unknown' || user === 'system') {
            const userMatch = msg.match(/(?:user|usuario|userId|principal|account)\s*[:=\[]?\s*["']?([a-zA-Z0-9_\-\.\@\/]+)["']?/i) ||
                              msg.match(/\[([VvEeJjGgPp]\-?\d{6,10}|usr_[a-zA-Z0-9_]+|[a-zA-Z0-9_\.\-]+@[a-zA-Z0-9\.\-]+)\]/);
            if (userMatch) user = userMatch[1];
          }

          if (user && user !== 'unknown' && user !== 'system' && user.length > 2) {
            if (!userMap.has(user)) {
              userMap.set(user, {
                user: user,
                attempts: 0,
                codes: new Set(),
                lastSeen: l.timestamp || l.time || 'N/A',
                isLocked: false,
                hadHistoricalLock: false
              });
            }
            const uEntry = userMap.get(user);
            uEntry.attempts++;
            if (l.entrustCode) uEntry.codes.add(l.entrustCode);
            if (/5205079|locked|bloquead|error\.password/i.test(msg)) uEntry.isLocked = true;
            uEntry.lastSeen = l.timestamp || l.time || uEntry.lastSeen;
          }
        }

        // Extraer IP
        const ip = l.clientIp || l.ip || null;
        if (ip && ip !== '127.0.0.1' && ip !== 'local') {
          ipMap.set(ip, (ipMap.get(ip) || 0) + 1);
        }
      }

      // Incorporar usuarios afectados del censo completo SQLite / cachedStats si hay sesión activa
      if (matrixUsers.length > 0 || cachedUsers.length > 0) {
        const authoritativeList = (isServerApi && matrixUsers.length > 0)
          ? matrixUsers
          : [...matrixUsers, ...cachedUsers];
        authoritativeList.forEach(mu => {
          if (!mu) return;
          const uid = mu.username || mu.user;
          const errs = Number(mu.errors || 0);
          if (!uid || uid === 'unknown' || uid === 'system' || uid.length <= 2) return;
          if (errs <= 0 && !mu.isLocked && !mu.hadHistoricalLock) return;
          if (!userMap.has(uid)) {
            userMap.set(uid, {
              user: uid,
              attempts: 0,
              codes: new Set(),
              lastSeen: mu.lastTimestamp || 'N/A',
              isLocked: false,
              hadHistoricalLock: false
            });
          }
          const uEntry = userMap.get(uid);
          uEntry.attempts = (isServerApi && matrixUsers.length > 0) ? errs : Math.max(uEntry.attempts, errs);
          if (mu.isLocked) uEntry.isLocked = true;
          if (mu.hadHistoricalLock) uEntry.hadHistoricalLock = true;
          if (mu.lastTimestamp && uEntry.lastSeen === 'N/A') uEntry.lastSeen = mu.lastTimestamp;
          if (mu.codes && typeof mu.codes === 'object') {
            Object.keys(mu.codes).forEach(c => {
              if (/^(5\d{5,6}|AUD\d+|ORA-\d+|JDBC_SQL_EXCEPTION|SQL_EXCEPTION|bulkidentityguard)/i.test(c)) {
                uEntry.codes.add(c);
              }
            });
          }
        });
      }

      const topTargetUsers = Array.from(userMap.values())
        .sort((a, b) => b.attempts - a.attempts)
        .slice(0, 10)
        .map(u => ({
          ...u,
          codesList: Array.from(u.codes).join(', ') || 'Incidentes de Autenticación',
          riskLevel: u.attempts >= this.thresholdBruteForce ? 'CRITICAL (Fuerza Bruta)' : (u.attempts >= 5 ? 'HIGH' : 'MEDIUM')
        }));

      const topAttackingIPs = Array.from(ipMap.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([ip, count]) => ({ ip, count }));

      const mergedFailedCount = Math.max(
        totalFailedAuth,
        Array.from(userMap.values()).reduce((sum, u) => sum + u.attempts, 0)
      );
      const isUnderMassiveAttack = topTargetUsers.some(u => u.attempts >= this.thresholdBruteForce) || mergedFailedCount > 500;

      return {
        totalFailedAuth: mergedFailedCount,
        topTargetUsers: topTargetUsers,
        topAttackingIPs,
        isUnderMassiveAttack,
        detectedVictimsCount: userMap.size
      };
    }

    render(containerId, logs = []) {
      const container = document.getElementById(containerId);
      if (!container) return;

      const report = this.analyzeThreats(logs);

      if (!report.topTargetUsers || report.topTargetUsers.length === 0) {
        const hasLogs = Array.isArray(logs) && logs.length > 0;
        const cm = (typeof window !== 'undefined' && typeof window.getConsolidatedMetricsGlobal === 'function')
          ? window.getConsolidatedMetricsGlobal()
          : null;
        const loadedTotal = hasLogs ? Math.max(logs.length, cm ? Number(cm.totalLogs || 0) : 0) : 0;
        const loadedErrors = hasLogs ? Math.max(report.totalFailedAuth || 0, cm ? Number(cm.totalErrors || 0) : 0) : 0;

        let emptyTitle = 'Sesión Limpia — Sin incidentes de seguridad detectados';
        let emptyDesc = 'Cargue un archivo de logs para auditar intentos fallidos de autenticación y patrones de fuerza bruta.';
        if (loadedTotal > 0 && loadedErrors > 0) {
          emptyTitle = 'Sin cuentas nominales bajo patrón de fuerza bruta';
          emptyDesc = `Analizados ${loadedTotal.toLocaleString()} registros (${loadedErrors.toLocaleString()} fallos de sistema/infraestructura sin ataques de credenciales contra usuarios nominales; revise Top Códigos de Error y Analizador).`;
        } else if (loadedTotal > 0) {
          emptyTitle = 'Sesión Saludable — Sin intentos fallidos ni fuerza bruta';
          emptyDesc = `Analizados ${loadedTotal.toLocaleString()} registros sin incidentes de seguridad.`;
        }

        container.innerHTML = `
          <div style="padding: 24px; text-align: center; color: var(--text-muted); font-size: 0.85rem;">
            <div style="font-size: 1.6rem; margin-bottom: 6px;">🛡️</div>
            <strong style="color: var(--text-main); display: block; margin-bottom: 4px;">${emptyTitle}</strong>
            <span>${emptyDesc}</span>
          </div>`;
        return;
      }

      let rowsHtml = '';
      report.topTargetUsers.forEach((u, idx) => {
        const isCrit = u.riskLevel.includes('CRITICAL');
        const badgeBg = isCrit ? 'rgba(239, 68, 68, 0.15)' : 'rgba(245, 158, 11, 0.15)';
        const badgeColor = isCrit ? '#ef4444' : '#f59e0b';

        rowsHtml += `
          <tr style="border-bottom:1px solid var(--border-color); background:${idx % 2 === 0 ? 'transparent' : 'rgba(15,23,42,0.02)'};">
            <td style="padding:10px; font-weight:700; color:var(--text-main); font-family:'JetBrains Mono', monospace; font-size:0.82rem;">
              <span style="cursor:pointer; color:#0284c7; text-decoration:underline;" data-user="${escapeHtml(u.user)}" onclick="window.UserTraceReport ? window.UserTraceReport.openModal(this.getAttribute('data-user')) : null" title="Haga clic para ver el Informe de Trazabilidad y Seguridad de este usuario">
                👤 ${escapeHtml(typeof window.maskPiiUser === 'function' ? window.maskPiiUser(u.user) : u.user)}
              </span>
              ${u.isLocked ? '<span style="color:#ef4444; font-size:10px; font-weight:800; background:rgba(239,68,68,0.15); padding:1px 6px; border-radius:3px; margin-left:4px;">BLOQUEADO</span>' : (u.hadHistoricalLock ? '<span style="color:#d97706; font-size:10px; font-weight:800; background:rgba(245,158,11,0.15); padding:1px 6px; border-radius:3px; margin-left:4px;">RECUPERADO</span>' : '')}
            </td>
            <td style="padding:10px; text-align:center; font-weight:900; color:#ef4444; font-family:'JetBrains Mono', monospace; font-size:0.85rem;">
              ${u.attempts.toLocaleString()}
            </td>
            <td style="padding:10px; font-family:'JetBrains Mono', monospace; font-size:0.75rem; color:#0284c7;">
              ${escapeHtml(u.codesList)}
            </td>
            <td style="padding:10px; font-size:0.75rem; color:var(--text-muted); font-family:monospace;">
              ${escapeHtml(u.lastSeen)}
            </td>
            <td style="padding:10px; text-align:center;">
              <span style="background:${badgeBg}; color:${badgeColor}; padding:3px 8px; border-radius:4px; font-size:10px; font-weight:800; border:1px solid ${badgeColor};">
                ${u.riskLevel}
              </span>
            </td>
          </tr>
        `;
      });

      const fmDataRef = (typeof window !== 'undefined' && window.UserTraceReport) ? window.UserTraceReport.forensicMatrixData : null;
      const anomData = fmDataRef && fmDataRef.securityAnomalies ? fmDataRef.securityAnomalies : null;
      const anomSum = anomData && anomData.summary ? anomData.summary : { totalBurstUsers: 0, multiIpUsers: 0, totalIpSpikes: 0, highestSeverity: 'NOMINAL' };
      const burstRowsHtml = ((anomData && Array.isArray(anomData.userLockoutBursts)) ? anomData.userLockoutBursts : []).slice(0, 8).map(b => {
        const dispU = typeof window.maskPiiUser === 'function' ? window.maskPiiUser(b.user || '') : (b.user || '');
        const sevBg = b.severity === 'CRITICAL' ? 'rgba(239,68,68,0.16)' : 'rgba(245,158,11,0.16)';
        const sevCol = b.severity === 'CRITICAL' ? '#ef4444' : '#f59e0b';
        return `
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px; padding:6px 10px; border-radius:6px; background:var(--bg-secondary); border:1px solid var(--border-color); font-size:0.76rem;">
            <span><strong style="font-family:'JetBrains Mono', monospace; color:${sevCol};">👤 ${escapeHtml(dispU)}</strong> — <span style="color:var(--text-main);">${escapeHtml(b.reason || '')}</span></span>
            <span style="background:${sevBg}; color:${sevCol}; border:1px solid ${sevCol}; padding:1px 7px; border-radius:4px; font-size:0.68rem; font-weight:800;">${escapeHtml(b.severity || 'HIGH')} · Max 1h: ${Number(b.maxLockouts1h || 0)}</span>
          </div>`;
      }).join('');
      const spikeRowsHtml = ((anomData && Array.isArray(anomData.ipRejectionSpikes)) ? anomData.ipRejectionSpikes : []).slice(0, 6).map(sp => {
        const sevBg = sp.severity === 'CRITICAL' ? 'rgba(239,68,68,0.16)' : 'rgba(245,158,11,0.16)';
        const sevCol = sp.severity === 'CRITICAL' ? '#ef4444' : '#f59e0b';
        return `
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px; padding:6px 10px; border-radius:6px; background:var(--bg-secondary); border:1px solid var(--border-color); font-size:0.76rem;">
            <span style="font-family:monospace;"><strong style="color:${sevCol};">🌐 ${escapeHtml(sp.sourceIp || '')}</strong> · Ventana 5m: ${escapeHtml(sp.window5m || '')} · <code>${escapeHtml(sp.topCode || '')}</code></span>
            <span style="background:${sevBg}; color:${sevCol}; border:1px solid ${sevCol}; padding:1px 7px; border-radius:4px; font-size:0.68rem; font-weight:800; font-family:monospace;">${Number(sp.count5m || 0).toLocaleString()} / 5m · Pico ${Number(sp.peakPerMin || 0)}/min</span>
          </div>`;
      }).join('');

      const anomaliesPanelHtml = anomData ? `
        <div class="threat-anomalies-panel" style="margin-top:14px; background:var(--bg-secondary); border:1px solid var(--border-color); border-left:4px solid ${anomSum.highestSeverity === 'CRITICAL' ? '#ef4444' : (anomSum.highestSeverity === 'NOMINAL' ? '#10b981' : '#f59e0b')}; border-radius:8px; padding:12px;">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
            <div style="font-weight:800; font-size:0.84rem; color:var(--text-main);">⚡ Anomalías de Seguridad SOC (Ráfagas Bloqueo &lt;1h, Multi-IP &amp; Picos por IP 5m)</div>
            <div style="display:flex; gap:6px; flex-wrap:wrap; font-size:0.72rem; font-family:monospace;">
              <span>Ráfagas usuario: <strong>${Number(anomSum.totalBurstUsers || 0)}</strong></span>
              <span>Multi-IP: <strong>${Number(anomSum.multiIpUsers || 0)}</strong></span>
              <span>Picos IP (5m): <strong>${Number(anomSum.totalIpSpikes || 0)}</strong></span>
              <span style="font-weight:800; color:${anomSum.highestSeverity === 'CRITICAL' ? '#ef4444' : '#10b981'};">[${escapeHtml(anomSum.highestSeverity || 'NOMINAL')}]</span>
            </div>
          </div>
          <div style="display:flex; flex-direction:column; gap:6px;">
            ${burstRowsHtml}
            ${spikeRowsHtml}
            ${(!burstRowsHtml && !spikeRowsHtml) ? '<div style="font-size:0.76rem; color:#10b981; font-weight:700;">✅ Sin ráfagas ≥3 bloqueos/1h, alternancia multi-IP ni picos de rechazo por IP detectados.</div>' : ''}
          </div>
        </div>
      ` : '';

      container.innerHTML = `
        <div style="background:var(--bg-primary); border:1px solid var(--border-color); border-radius:10px; padding:16px;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; flex-wrap:wrap; gap:10px;">
            <div>
              <div style="font-size:0.95rem; font-weight:800; color:#f43f5e; display:flex; align-items:center; gap:8px;">
                <span>🎯</span> Radar de Cuentas Afectadas &amp; Intentos Fallidos
              </div>
              <div style="font-size:0.75rem; color:var(--text-muted); margin-top:2px;">
                Identificación de identidades con volumen anómalo de fallas y códigos 520
              </div>
            </div>
            ${report.isUnderMassiveAttack ? `
              <div style="background:rgba(239,68,68,0.12); border:1.5px solid #ef4444; color:#ef4444; padding:4px 10px; border-radius:6px; font-size:0.75rem; font-weight:900;">
                ⚠️ PATRÓN DE ATAQUE / CONFLICTO DETECTADO
              </div>
            ` : `
              <div style="background:rgba(16,185,129,0.12); border:1px solid #10b981; color:#10b981; padding:4px 10px; border-radius:6px; font-size:0.75rem; font-weight:bold;">
                🟢 Nivel Controlado
              </div>
            `}
          </div>

          <div style="overflow-x:auto;">
            <table style="width:100%; border-collapse:collapse; text-align:left; font-size:0.8rem; margin-bottom:12px;">
              <thead>
                <tr style="background:var(--bg-secondary); border-bottom:2px solid var(--border-color); color:var(--text-muted); font-size:0.75rem;">
                  <th style="padding:8px 10px;">Cuenta / Identificador</th>
                  <th style="padding:8px 10px; text-align:center;">Intentos Fallidos</th>
                  <th style="padding:8px 10px;">Códigos Registrados</th>
                  <th style="padding:8px 10px;">Último Registro</th>
                  <th style="padding:8px 10px; text-align:center;">Nivel de Riesgo</th>
                </tr>
              </thead>
              <tbody>
                ${rowsHtml}
              </tbody>
            </table>
          </div>

          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; font-size:0.75rem; color:var(--text-muted);">
            <span>Total Transacciones Denegadas: <strong style="color:#ef4444;">${report.totalFailedAuth.toLocaleString()}</strong> | Identidades Únicas: <strong style="color:var(--text-main);">${report.detectedVictimsCount.toLocaleString()}</strong></span>
            <div style="display:flex; gap:8px;">
              <button class="btn btn-primary" onclick="window.UserTraceReport ? window.UserTraceReport.openModal() : null" style="background:#0284c7; border:none; font-size:0.75rem; padding:5px 12px; border-radius:4px; font-weight:bold; cursor:pointer;">
                📋 Informe de Trazabilidad de Usuarios
              </button>
              <button class="btn" id="btn-export-soc-report-mini" style="background:var(--bg-secondary); border:1px solid var(--border-color); color:var(--text-main); font-size:0.75rem; padding:5px 10px; border-radius:4px; font-weight:bold; cursor:pointer;">
                Copiar Ficha Rápida
              </button>
            </div>
          </div>
          ${anomaliesPanelHtml}
        </div>
      `;

      document.getElementById('btn-export-soc-report-mini')?.addEventListener('click', () => {
        const text = `=== DICTAMEN DE INCIDENTE PARA SOC / PREVENCIÓN DE FRAUDE ===\nFecha: ${new Date().toLocaleString('es-VE')}\nIntentos Fallidos Totales: ${report.totalFailedAuth.toLocaleString()}\nCuentas Más Afectadas:\n` +
          report.topTargetUsers.map(u => `- ${typeof window.maskPiiUser === 'function' ? window.maskPiiUser(u.user) : u.user}: ${u.attempts.toLocaleString()} intentos (${u.codesList})`).join('\n');
        navigator.clipboard.writeText(text).then(() => {
          alert('✅ Ficha de incidente copiada al portapapeles para el equipo de SOC / Fraude.');
        });
      });
    }

    exportSocReport(logs = [], activeClient = null) {
      const report = this.analyzeThreats(logs);
      const clientName = activeClient ? activeClient.name : 'Entrust General';
      const socData = {
        title: 'Reporte Forense de Amenazas e Identidades Afectadas',
        organization: clientName,
        generationDate: new Date().toISOString(),
        totalFailedAuth: report.totalFailedAuth,
        isUnderMassiveAttack: report.isUnderMassiveAttack,
        topAttackedAccounts: report.topTargetUsers,
        topAttackingIPs: report.topAttackingIPs,
        recommendation: 'Aplicar bloqueo temporal perimetral a IPs agresoras y reiniciar pool de aprovisionamiento IDaaS / AD.'
      };

      const blob = new Blob([JSON.stringify(socData, null, 2)], { type: 'application/json' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = `reporte_soc_amenazas_${clientName.replace(/[^a-zA-Z0-9]/g, '_')}_${new Date().toISOString().slice(0,10)}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(link.href);
    }
  }

  window.ThreatRadarEngine = ThreatRadarEngine;
  window.threatRadarEngine = new ThreatRadarEngine();

})(window);
