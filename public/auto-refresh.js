// While the dashboard is open it refreshes the feeds on its own. Any refresh, automatic, scheduled or manual,
// restarts the clock, and several open tabs don't stack up: the server runs one refresh at a time.

/** True when an open page should start a feed refresh now. */
export function autoRefreshDue({ minutes, running, last, triggeredAt = null }, now) {
  if (!minutes || running) return false;
  const interval = minutes * 60_000;
  // At most once per interval from this page, even if refreshes keep failing (for example while offline).
  if (triggeredAt != null && now - triggeredAt < interval) return false;
  const lastMs = last ? Date.parse(last) : Number.NaN;
  return !Number.isFinite(lastMs) || now - lastMs >= interval;
}

/** Whole minutes until the next automatic refresh, or null when it's off or one is running. */
export function minutesUntilAutoRefresh({ minutes, running, last }, now) {
  if (!minutes || running || !last) return null;
  const lastMs = Date.parse(last);
  if (!Number.isFinite(lastMs)) return null;
  return Math.max(0, Math.ceil((lastMs + minutes * 60_000 - now) / 60_000));
}
