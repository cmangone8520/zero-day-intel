// Severity names and ordering used across all sources.
export const RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

export function normalizeSeverity(value) {
  const s = String(value ?? '').trim().toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high' || s === 'important') return 'high';
  if (s === 'medium' || s === 'moderate') return 'medium';
  if (s === 'low') return 'low';
  return null;
}

/** CVSS base score → severity, using the standard CVSS v3/v4 bands. */
export function severityFromScore(score) {
  if (typeof score !== 'number' || !(score > 0)) return null;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

export const atLeast = (severity, min) => (RANK[severity] ?? 0) >= (RANK[min] ?? 0);
