export interface TrendVulnLike {
  severity?: string;
  disposition?: string;
}

export interface TrendSummaryLike {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
}

export interface TrendAnalysisResultLike {
  risk_level?: string;
  language?: string;
  vulnerabilities?: TrendVulnLike[];
  summary?: TrendSummaryLike;
}

export interface TrendSessionEntry {
  id: string;
  historyId?: string;
  source: 'local' | 'cloud';
  timestamp: string;
  language: string;
  filePath: string;
  riskLevel: string;
  riskScore: number;
  riskPoints: number;
  vulnCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  codePreview: string;
  restorable?: boolean;
}

export interface HistoryLikeEntry {
  id: string;
  source?: string;
  timestamp?: string;
  language?: string;
  filePath?: string;
  riskLevel?: string;
  vulnCount?: number;
  codePreview?: string;
  code?: string;
  result?: TrendAnalysisResultLike;
}

export interface TrendMountOptions {
  localHistory?: HistoryLikeEntry[];
  cloudScans?: HistoryLikeEntry[];
  activeHistoryId?: string | null;
  onRestoreSession?: (entry: TrendSessionEntry) => void;
  onClearLocalTrend?: () => void;
}

const TREND_STORAGE_KEY = 'ai_code_risk_analyzer_risk_trend_v1';
const LEGACY_TREND_STORAGE_KEY = 'aicoderisk_risk_trend_v1';
const MAX_TREND_ITEMS = 16;

let activeWindowLimit: 6 | 16 = 16;
let lastMountOptions: TrendMountOptions = {};

function escapeHtml(str: string): string {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function randomIdSuffix(length = 5): string {
  const buf = new Uint32Array(2);
  globalThis.crypto.getRandomValues(buf);
  return (buf[0].toString(36).padStart(7, '0') + buf[1].toString(36).padStart(7, '0')).slice(0, length);
}

export function computeRiskMetrics(result?: TrendAnalysisResultLike | null): {
  riskScore: number;
  riskPoints: number;
  vulnCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
} {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let activeCount = 0;

  if (result && Array.isArray(result.vulnerabilities)) {
    for (const v of result.vulnerabilities) {
      if (String(v?.disposition || '').toLowerCase() === 'suppressed') {
        continue;
      }
      activeCount += 1;
      const sev = String(v?.severity || '').trim().toLowerCase();
      if (sev === 'critical') critical += 1;
      else if (sev === 'high') high += 1;
      else if (sev === 'medium') medium += 1;
      else if (sev === 'low' || sev === 'info' || sev === 'informational') low += 1;
      else medium += 1;
    }
  } else if (result?.summary) {
    critical = Number(result.summary.critical || 0);
    high = Number(result.summary.high || 0);
    medium = Number(result.summary.medium || 0);
    low = Number(result.summary.low || 0);
    activeCount = critical + high + medium + low;
  } else if (result?.risk_level) {
    const rl = String(result.risk_level).trim().toLowerCase();
    if (rl === 'critical') {
      critical = 1;
      activeCount = 1;
    } else if (rl === 'high') {
      high = 1;
      activeCount = 1;
    } else if (rl === 'medium') {
      medium = 1;
      activeCount = 1;
    }
  }

  const riskPoints = critical * 4 + high * 3 + medium * 2 + low;
  const riskScore =
    riskPoints === 0
      ? 0
      : Math.min(100, Math.max(4, Math.round(100 * (1 - Math.exp(-riskPoints / 16)))));

  return {
    riskScore,
    riskPoints,
    vulnCount: activeCount,
    critical,
    high,
    medium,
    low,
  };
}

function sanitizeTrendEntries(parsed: unknown): TrendSessionEntry[] {
  if (!Array.isArray(parsed)) return [];
  return parsed
    .filter((item): item is TrendSessionEntry => {
      return Boolean(item && typeof item === 'object' && typeof (item as TrendSessionEntry).id === 'string');
    })
    .slice(0, MAX_TREND_ITEMS);
}

function readLocalTrendSessions(): TrendSessionEntry[] {
  try {
    const raw = window.localStorage.getItem(TREND_STORAGE_KEY);
    if (raw) {
      return sanitizeTrendEntries(JSON.parse(raw));
    }
    const legacyRaw = window.localStorage.getItem(LEGACY_TREND_STORAGE_KEY);
    if (legacyRaw) {
      const migrated = sanitizeTrendEntries(JSON.parse(legacyRaw));
      if (migrated.length > 0) {
        writeLocalTrendSessions(migrated);
      }
      return migrated;
    }
    return [];
  } catch {
    return [];
  }
}

function writeLocalTrendSessions(items: TrendSessionEntry[]): void {
  let bounded = items.slice(0, MAX_TREND_ITEMS);
  while (bounded.length > 0) {
    try {
      window.localStorage.setItem(TREND_STORAGE_KEY, JSON.stringify(bounded));
      return;
    } catch {
      bounded = bounded.slice(0, bounded.length - 1);
    }
  }
}

function buildCodePreview(code: string): string {
  const lines = String(code || '').split('\n');
  const firstMeaningful = lines.find((l) => l.trim().length > 0) || 'Empty snippet';
  const trimmed = firstMeaningful.trim();
  return trimmed.length > 56 ? trimmed.slice(0, 53) + '...' : trimmed;
}

export function recordSession(input: {
  code: string;
  result: TrendAnalysisResultLike;
  filePath?: string;
  historyId?: string;
  timestamp?: string;
  codePreview?: string;
}): TrendSessionEntry | null {
  if (!input || !input.result) return null;
  const metrics = computeRiskMetrics(input.result);
  const nowIso = input.timestamp || new Date().toISOString();
  const preview = input.codePreview || buildCodePreview(input.code);
  const language = String(input.result.language || 'Python');
  const existing = readLocalTrendSessions();

  // Prevent accidental duplicate recordings on rapid double-submit within 5s
  const newest = existing[0];
  if (newest) {
    const dt = Math.abs(Date.parse(nowIso) - Date.parse(newest.timestamp));
    if (
      Number.isFinite(dt) &&
      dt < 5000 &&
      newest.codePreview === preview &&
      newest.language === language &&
      newest.riskPoints === metrics.riskPoints &&
      newest.vulnCount === metrics.vulnCount
    ) {
      if (input.historyId && !newest.historyId) {
        newest.historyId = input.historyId;
        writeLocalTrendSessions(existing);
      }
      return newest;
    }
  }

  const entry: TrendSessionEntry = {
    id: 'trend_' + Date.now() + '_' + randomIdSuffix(5),
    historyId: input.historyId,
    source: 'local',
    timestamp: nowIso,
    language,
    filePath: String(input.filePath || ''),
    riskLevel: String(input.result.risk_level || (metrics.riskPoints === 0 ? 'Low' : 'Medium')),
    riskScore: metrics.riskScore,
    riskPoints: metrics.riskPoints,
    vulnCount: metrics.vulnCount,
    critical: metrics.critical,
    high: metrics.high,
    medium: metrics.medium,
    low: metrics.low,
    codePreview: preview,
  };

  const next = [entry].concat(existing).slice(0, MAX_TREND_ITEMS);
  writeLocalTrendSessions(next);
  return entry;
}

export function clearLocalTrend(): void {
  try {
    window.localStorage.removeItem(TREND_STORAGE_KEY);
    window.localStorage.removeItem(LEGACY_TREND_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors
  }
}

function getMergedSessions(options: TrendMountOptions): {
  sessions: TrendSessionEntry[];
  hasLocal: boolean;
} {
  const localHistory = Array.isArray(options.localHistory) ? options.localHistory : [];
  const cloudScans = Array.isArray(options.cloudScans) ? options.cloudScans : [];
  const localTrend = readLocalTrendSessions();

  // Seed trend buffer from existing localStorage scan history on first upgrade if trend buffer is empty
  let effectiveLocalTrend = localTrend;
  if (effectiveLocalTrend.length === 0 && localHistory.length > 0) {
    effectiveLocalTrend = localHistory.map((h) => {
      const m = computeRiskMetrics(h.result || { risk_level: h.riskLevel });
      return {
        id: 'seed_' + h.id,
        historyId: h.id,
        source: 'local' as const,
        timestamp: h.timestamp || new Date().toISOString(),
        language: String(h.language || 'Code'),
        filePath: String(h.filePath || ''),
        riskLevel: String(h.riskLevel || 'Unknown'),
        riskScore: m.riskScore,
        riskPoints: m.riskPoints,
        vulnCount: typeof h.vulnCount === 'number' ? h.vulnCount : m.vulnCount,
        critical: m.critical,
        high: m.high,
        medium: m.medium,
        low: m.low,
        codePreview: String(h.codePreview || 'Saved snippet'),
      };
    });
    writeLocalTrendSessions(effectiveLocalTrend);
  }

  const cloudEntries: TrendSessionEntry[] = cloudScans.map((c) => {
    const m = computeRiskMetrics(c.result || { risk_level: c.riskLevel });
    return {
      id: c.id,
      historyId: c.id,
      source: 'cloud',
      timestamp: c.timestamp || new Date().toISOString(),
      language: String(c.language || 'Code'),
      filePath: String(c.filePath || ''),
      riskLevel: String(c.riskLevel || 'Unknown'),
      riskScore: m.riskScore,
      riskPoints: m.riskPoints,
      vulnCount: typeof c.vulnCount === 'number' ? c.vulnCount : m.vulnCount,
      critical: m.critical,
      high: m.high,
      medium: m.medium,
      low: m.low,
      codePreview: String(c.codePreview || 'Cloud scan'),
      restorable: true,
    };
  });

  const localHistoryIds = new Set(localHistory.map((h) => h.id));
  const combined: TrendSessionEntry[] = cloudEntries.slice();

  for (const item of effectiveLocalTrend) {
    const itemMs = Date.parse(item.timestamp);
    const shadowedByCloud = cloudEntries.some((ce) => {
      const ceMs = Date.parse(ce.timestamp);
      const closeTime = Number.isFinite(itemMs) && Number.isFinite(ceMs) ? Math.abs(ceMs - itemMs) <= 20000 : false;
      return (
        closeTime &&
        ce.language === item.language &&
        ce.vulnCount === item.vulnCount &&
        ce.codePreview === item.codePreview
      );
    });
    if (shadowedByCloud) continue;

    const matchHistory = Boolean(
      (item.historyId && localHistoryIds.has(item.historyId)) ||
        localHistory.some(
          (h) =>
            h.codePreview === item.codePreview &&
            h.language === item.language &&
            h.vulnCount === item.vulnCount
        )
    );

    combined.push({
      ...item,
      restorable: matchHistory,
    });
  }

  combined.sort((a, b) => {
    const ta = Date.parse(a.timestamp);
    const tb = Date.parse(b.timestamp);
    if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  return {
    sessions: combined.slice(-MAX_TREND_ITEMS),
    hasLocal: effectiveLocalTrend.length > 0,
  };
}

function formatShortTime(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch {
    return '';
  }
}

function tierColorForScore(score: number, isLight: boolean): string {
  if (score >= 75) return isLight ? '#e11d48' : '#f43f5e';
  if (score >= 50) return isLight ? '#ea580c' : '#f97316';
  if (score >= 25) return isLight ? '#d97706' : '#f59e0b';
  return isLight ? '#059669' : '#10b981';
}

function severitySummaryText(s: TrendSessionEntry): string {
  const parts: string[] = [];
  if (s.critical > 0) parts.push(`${s.critical} Crit`);
  if (s.high > 0) parts.push(`${s.high} High`);
  if (s.medium > 0) parts.push(`${s.medium} Med`);
  if (s.low > 0) parts.push(`${s.low} Low`);
  if (parts.length === 0) return 'Clean';
  return parts.join(', ');
}

function renderTrendContainer(
  container: HTMLElement,
  allSessions: TrendSessionEntry[],
  hasLocal: boolean,
  options: TrendMountOptions
): void {
  const isEmptySlot = container.hasAttribute('data-trendline-empty-slot');
  if (isEmptySlot && allSessions.length === 0) {
    container.classList.add('hidden');
    container.innerHTML = '';
    return;
  }
  if (isEmptySlot) {
    container.classList.remove('hidden');
  }

  const isLight = container.getAttribute('data-trendline-theme') === 'light';
  const visibleSessions =
    activeWindowLimit === 6 && allSessions.length > 6 ? allSessions.slice(-6) : allSessions;

  const boxClass = isLight
    ? 'p-4 rounded-xl frost-panel'
    : 'p-4 rounded-xl bg-slate-900 border border-slate-800';

  if (visibleSessions.length === 0) {
    container.innerHTML = isLight
      ? '<div class="' +
        boxClass +
        '">' +
        '<div class="flex items-center justify-between gap-2 pb-2 mb-2 border-b border-slate-200">' +
        '<h3 class="text-xs font-bold text-slate-900">Security Risk Trendline</h3>' +
        '<span class="text-[11px] font-mono text-slate-500">0 sessions</span>' +
        '</div>' +
        '<p class="text-xs text-slate-600">No prior scan sessions recorded yet. Run scans across edits to track risk score improvements over time.</p>' +
        '</div>'
      : '<div class="' +
        boxClass +
        '">' +
        '<div class="flex items-center justify-between gap-2 pb-2 mb-2 border-b border-slate-800">' +
        '<h3 class="text-xs font-semibold text-slate-200 tracking-wide">Security Risk Trendline</h3>' +
        '<span class="text-[11px] font-mono text-slate-500">0 sessions</span>' +
        '</div>' +
        '<p class="text-xs text-slate-400">No prior scan sessions recorded yet. Run scans across edits to track risk score improvements over time.</p>' +
        '</div>';
    return;
  }

  const first = visibleSessions[0];
  const latest = visibleSessions[visibleSessions.length - 1];
  const prev = visibleSessions.length >= 2 ? visibleSessions[visibleSessions.length - 2] : null;
  const deltaPrev = prev ? latest.riskScore - prev.riskScore : 0;
  const deltaOverall = latest.riskScore - first.riskScore;

  let trendStroke = isLight ? '#ea580c' : '#22d3ee';
  let trendFillColor = isLight ? '#f97316' : '#06b6d4';
  let deltaLabelText = `Baseline · ${latest.riskScore}/100`;
  let deltaClass = isLight
    ? 'text-orange-800 border-orange-200 bg-orange-50'
    : 'text-slate-300 border-slate-700 bg-slate-800';

  if (prev) {
    if (deltaPrev < 0) {
      trendStroke = isLight ? '#059669' : '#10b981';
      trendFillColor = isLight ? '#10b981' : '#10b981';
      deltaLabelText = `↓ ${Math.abs(deltaPrev)} pts · Improving`;
      deltaClass = isLight
        ? 'text-emerald-800 border-emerald-200 bg-emerald-50'
        : 'text-emerald-300 border-emerald-500/40 bg-emerald-950/60';
    } else if (deltaPrev > 0) {
      trendStroke = isLight ? '#e11d48' : '#f43f5e';
      trendFillColor = isLight ? '#f43f5e' : '#f43f5e';
      deltaLabelText = `↑ +${deltaPrev} pts · Increased Risk`;
      deltaClass = isLight
        ? 'text-rose-800 border-rose-200 bg-rose-50'
        : 'text-rose-300 border-rose-500/40 bg-rose-950/60';
    } else {
      deltaLabelText = `→ 0 pts · Steady`;
      deltaClass = isLight
        ? 'text-slate-700 border-slate-200 bg-slate-50'
        : 'text-slate-300 border-slate-700 bg-slate-800';
    }
  }

  // SVG Geometry
  const svgW = 460;
  const svgH = 152;
  const padLeft = 32;
  const padRight = 18;
  const padTop = 18;
  const padBottom = 26;
  const plotW = svgW - padLeft - padRight;
  const plotH = svgH - padTop - padBottom;
  const baselineY = padTop + plotH;

  const yForScore = (score: number) =>
    padTop + plotH - (Math.max(0, Math.min(100, score)) / 100) * plotH;

  const coords = visibleSessions.map((s, i) => {
    const x =
      visibleSessions.length === 1
        ? padLeft + plotW / 2
        : padLeft + (i / (visibleSessions.length - 1)) * plotW;
    const y = yForScore(s.riskScore);
    return { x, y, s, index: i };
  });

  const gridStroke = isLight ? '#e2e8f0' : '#1e293b';
  const axisStroke = isLight ? '#cbd5e1' : '#334155';
  const labelColor = isLight ? '#64748b' : '#64748b';
  const valueLabelColor = isLight ? '#0f172a' : '#e2e8f0';
  const pointStrokeBg = isLight ? '#ffffff' : '#0f172a';
  const chartSurfaceBg = isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/70 border-slate-800/80';
  const gradId =
    'trend-grad-' + (isLight ? 'light' : 'dark') + '-' + randomIdSuffix(5);

  let gridSvg = '';
  for (const tick of [100, 75, 50, 25, 0]) {
    const gy = yForScore(tick).toFixed(1);
    const isZero = tick === 0;
    gridSvg +=
      `<line x1="${padLeft}" y1="${gy}" x2="${svgW - padRight}" y2="${gy}" ` +
      `stroke="${isZero ? axisStroke : gridStroke}" ` +
      `${isZero ? '' : 'stroke-dasharray="3 3" '}stroke-width="1"/>` +
      `<text x="${padLeft - 6}" y="${(Number(gy) + 3).toFixed(1)}" text-anchor="end" fill="${labelColor}" ` +
      `font-size="9.5" font-family="JetBrains Mono, monospace">${tick}</text>`;
  }

  let pathSvg = '';
  if (coords.length === 1) {
    const cy = coords[0].y.toFixed(1);
    pathSvg +=
      `<line x1="${padLeft}" y1="${cy}" x2="${svgW - padRight}" y2="${cy}" ` +
      `stroke="${trendStroke}" stroke-dasharray="4 4" stroke-width="1.5" opacity="0.55"/>`;
  } else {
    const lineD = coords
      .map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
      .join(' ');
    const areaD =
      `${lineD} L ${coords[coords.length - 1].x.toFixed(1)} ${baselineY.toFixed(1)} ` +
      `L ${coords[0].x.toFixed(1)} ${baselineY.toFixed(1)} Z`;

    pathSvg +=
      `<defs><linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">` +
      `<stop offset="0%" stop-color="${trendFillColor}" stop-opacity="0.22"/>` +
      `<stop offset="100%" stop-color="${trendFillColor}" stop-opacity="0.0"/>` +
      `</linearGradient></defs>` +
      `<path d="${areaD}" fill="url(#${gradId})"/>` +
      `<path d="${lineD}" fill="none" stroke="${trendStroke}" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"/>`;
  }

  // Decide which X ticks & value labels appear to prevent crowding
  const stepX = visibleSessions.length <= 6 ? 1 : Math.ceil(visibleSessions.length / 5);
  let pointsSvg = '';
  coords.forEach((c, idx) => {
    const isLatest = idx === coords.length - 1;
    const isActive = Boolean(options.activeHistoryId && c.s.historyId === options.activeHistoryId);
    const ptColor = tierColorForScore(c.s.riskScore, isLight);
    const shortTime = formatShortTime(c.s.timestamp);
    const sessionNum = allSessions.length - visibleSessions.length + idx + 1;
    const ariaText = `Session #${sessionNum} (${shortTime || 'recent'}), ${c.s.language}, Risk Score ${c.s.riskScore} of 100, ${c.s.vulnCount} findings`;

    if (isLatest || isActive) {
      pointsSvg += `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="8" fill="none" stroke="${ptColor}" stroke-width="1.5" opacity="0.55"/>`;
    }

    const showVal =
      visibleSessions.length <= 8 || idx === 0 || isLatest || isActive;
    if (showVal) {
      const labelY = Math.max(11, c.y - 9).toFixed(1);
      pointsSvg +=
        `<text x="${c.x.toFixed(1)}" y="${labelY}" text-anchor="middle" fill="${valueLabelColor}" ` +
        `font-size="9.5" font-weight="700" font-family="JetBrains Mono, monospace">${c.s.riskScore}</text>`;
    }

    const showXTick = idx === 0 || isLatest || idx % stepX === 0;
    if (showXTick) {
      const xTickText = isLatest ? 'Latest' : `#${sessionNum}`;
      pointsSvg +=
        `<text x="${c.x.toFixed(1)}" y="${svgH - 7}" text-anchor="middle" fill="${labelColor}" ` +
        `font-size="9.5" font-family="JetBrains Mono, monospace">${escapeHtml(xTickText)}</text>`;
    }

    pointsSvg +=
      `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="${isLatest ? 5 : 4}" ` +
      `fill="${ptColor}" stroke="${pointStrokeBg}" stroke-width="1.75"/>` +
      `<circle class="trend-hit-node cursor-pointer" data-trend-idx="${idx}" ` +
      `cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="13" fill="transparent" ` +
      `tabindex="0" role="button" aria-label="${escapeHtml(ariaText)}">` +
      `<title>${escapeHtml(ariaText)}</title></circle>`;
  });

  const sublineText = prev
    ? `${visibleSessions.length} ${visibleSessions.length === 1 ? 'session' : 'sessions'} · Latest ${latest.riskScore}/100 · Net ${deltaOverall > 0 ? '+' + deltaOverall : deltaOverall} since #1`
    : `1 baseline session · Score ${latest.riskScore}/100 · Run another scan to track improvement`;

  const defaultInspectorText = prev
    ? `Latest (#${allSessions.length}${formatShortTime(latest.timestamp) ? ' · ' + formatShortTime(latest.timestamp) : ''}): ${latest.language} · Risk ${latest.riskScore}/100 (${severitySummaryText(latest)}) · Hover or click a point`
    : `Baseline (#1): ${latest.language} · Risk ${latest.riskScore}/100 (${severitySummaryText(latest)}) · Lower score means healthier code`;

  const windowControls =
    allSessions.length > 6
      ? `<div class="flex items-center gap-1 p-0.5 rounded-lg ${isLight ? 'bg-slate-100 border border-slate-200' : 'bg-slate-950 border border-slate-800'}">` +
        `<button type="button" data-trend-window="6" class="px-2 py-0.5 rounded text-[11px] font-medium transition cursor-pointer whitespace-nowrap shrink-0 ${
          activeWindowLimit === 6
            ? isLight
              ? 'bg-slate-900 text-white font-semibold'
              : 'bg-slate-800 text-white'
            : isLight
              ? 'text-slate-600 hover:text-slate-900'
              : 'text-slate-400 hover:text-slate-200'
        }">Last 6</button>` +
        `<button type="button" data-trend-window="16" class="px-2 py-0.5 rounded text-[11px] font-medium transition cursor-pointer whitespace-nowrap shrink-0 ${
          activeWindowLimit === 16
            ? isLight
              ? 'bg-slate-900 text-white font-semibold'
              : 'bg-slate-800 text-white'
            : isLight
              ? 'text-slate-600 hover:text-slate-900'
              : 'text-slate-400 hover:text-slate-200'
        }">Last ${allSessions.length}</button>` +
        `</div>`
      : '';

  const clearBtnHtml = hasLocal
    ? `<button type="button" data-trend-clear class="text-[11px] px-2 py-1 rounded border transition cursor-pointer whitespace-nowrap shrink-0 ${
        isLight
          ? 'bg-white hover:bg-slate-100 text-slate-600 border-slate-300'
          : 'bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700'
      }" title="Clear local trendline history">Reset</button>`
    : '';

  const headerBorder = isLight ? 'border-slate-200' : 'border-slate-800';
  const titleClass = isLight ? 'text-xs font-bold text-slate-900' : 'text-xs font-semibold text-slate-200 tracking-wide';
  const subClass = isLight ? 'text-[11px] text-slate-600 font-mono tabular-nums mt-0.5' : 'text-[11px] text-slate-400 font-mono tabular-nums mt-0.5';
  const inspClass = isLight
    ? 'pt-2 mt-2 border-t border-slate-200 flex items-center justify-between gap-2 text-[11px] font-mono text-slate-700 flex-wrap tabular-nums'
    : 'pt-2 mt-2 border-t border-slate-800/80 flex items-center justify-between gap-2 text-[11px] font-mono text-slate-300 flex-wrap tabular-nums';

  container.innerHTML =
    `<div class="${boxClass}">` +
      `<div class="flex items-center justify-between gap-2 pb-3 mb-3 border-b ${headerBorder} flex-wrap">` +
        `<div>` +
          `<h3 class="${titleClass}">Security Risk Trendline</h3>` +
          `<div class="${subClass}">${escapeHtml(sublineText)}</div>` +
        `</div>` +
        `<div class="flex items-center gap-1.5 flex-wrap">` +
          `<span class="text-[11px] font-mono font-semibold px-2 py-0.5 rounded border tabular-nums whitespace-nowrap shrink-0 ${deltaClass}">${escapeHtml(deltaLabelText)}</span>` +
          windowControls +
          clearBtnHtml +
        `</div>` +
      `</div>` +
      `<div class="rounded-lg border p-2 ${chartSurfaceBg}">` +
        `<svg viewBox="0 0 ${svgW} ${svgH}" class="w-full h-36 overflow-visible" role="img" aria-label="Security risk score trendline over recent scan sessions">` +
          gridSvg +
          pathSvg +
          pointsSvg +
        `</svg>` +
      `</div>` +
      `<div data-trendline-inspector class="${inspClass}">` +
        `<span>${escapeHtml(defaultInspectorText)}</span>` +
        `<span class="${isLight ? 'text-slate-500' : 'text-slate-500'}">0 = Clean · 100 = Severe</span>` +
      `</div>` +
    `</div>`;

  // Bind point hover/focus/click interactions
  const inspectorSpan = container.querySelector('[data-trendline-inspector] > span:first-child');
  container.querySelectorAll<SVGCircleElement>('.trend-hit-node').forEach((node) => {
    const idx = Number(node.getAttribute('data-trend-idx') || '-1');
    const session = visibleSessions[idx];
    if (!session) return;
    const sessionNum = allSessions.length - visibleSessions.length + idx + 1;
    const tLabel = formatShortTime(session.timestamp);
    const fileNote = session.filePath ? ` (${session.filePath})` : '';
    const detailLine =
      `#${sessionNum}${tLabel ? ' · ' + tLabel : ''} · ${session.language}${fileNote} · ` +
      `Risk ${session.riskScore}/100 (${session.riskPoints} pts · ${severitySummaryText(session)})` +
      (session.restorable ? ' · Click to load scan' : ' · Metrics archived');

    const showDetail = () => {
      if (inspectorSpan) inspectorSpan.textContent = detailLine;
    };
    const restoreDetail = () => {
      if (inspectorSpan) inspectorSpan.textContent = defaultInspectorText;
    };

    node.addEventListener('mouseenter', showDetail);
    node.addEventListener('focus', showDetail);
    node.addEventListener('mouseleave', restoreDetail);
    node.addEventListener('blur', restoreDetail);
    node.addEventListener('click', () => {
      if (session.restorable && typeof options.onRestoreSession === 'function') {
        options.onRestoreSession(session);
      } else {
        showDetail();
      }
    });
    node.addEventListener('keydown', (e: KeyboardEvent) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        if (session.restorable && typeof options.onRestoreSession === 'function') {
          options.onRestoreSession(session);
        } else {
          showDetail();
        }
      }
    });
  });

  // Bind window switcher
  container.querySelectorAll<HTMLButtonElement>('[data-trend-window]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const w = Number(btn.getAttribute('data-trend-window'));
      activeWindowLimit = w === 6 ? 6 : 16;
      mountAll(lastMountOptions);
    });
  });

  // Bind clear button
  const clearBtn = container.querySelector<HTMLButtonElement>('[data-trend-clear]');
  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      clearLocalTrend();
      if (typeof options.onClearLocalTrend === 'function') {
        options.onClearLocalTrend();
      } else {
        mountAll(lastMountOptions);
      }
    });
  }
}

export function mountAll(options: TrendMountOptions = {}): void {
  lastMountOptions = options;
  const { sessions, hasLocal } = getMergedSessions(options);
  const targets = document.querySelectorAll<HTMLElement>(
    '[data-trendline-card], [data-trendline-empty-slot]'
  );
  targets.forEach((el) => {
    renderTrendContainer(el, sessions, hasLocal, options);
  });
}

const api = {
  computeRiskMetrics,
  recordSession,
  clearLocalTrend,
  mountAll,
};

declare global {
  interface Window {
    RiskTrendline?: typeof api;
  }
}

if (typeof window !== 'undefined') {
  window.RiskTrendline = api;
}
