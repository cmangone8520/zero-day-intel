import assert from 'node:assert/strict';
import { test } from 'node:test';
import { autoRefreshDue, minutesUntilAutoRefresh } from '../public/auto-refresh.js';
import { loadConfig } from '../lib/config.mjs';

const NOW = Date.parse('2026-12-10T12:00:00Z');
const ago = (min) => new Date(NOW - min * 60_000).toISOString();

test('an open page refreshes when the last refresh is 20 minutes old', () => {
  assert.equal(autoRefreshDue({ minutes: 20, running: false, last: ago(19) }, NOW), false);
  assert.equal(autoRefreshDue({ minutes: 20, running: false, last: ago(20) }, NOW), true);
  assert.equal(autoRefreshDue({ minutes: 20, running: false, last: ago(300) }, NOW), true);
  assert.equal(autoRefreshDue({ minutes: 20, running: false, last: null }, NOW), true, 'never refreshed');
});

test('it waits while a refresh runs, and does nothing when turned off', () => {
  assert.equal(autoRefreshDue({ minutes: 20, running: true, last: ago(60) }, NOW), false);
  assert.equal(autoRefreshDue({ minutes: 0, running: false, last: ago(60) }, NOW), false);
});

test('a page tries at most once per interval, even if refreshes keep failing', () => {
  const stale = { minutes: 20, running: false, last: ago(60) };
  assert.equal(autoRefreshDue({ ...stale, triggeredAt: NOW - 5 * 60_000 }, NOW), false);
  assert.equal(autoRefreshDue({ ...stale, triggeredAt: NOW - 20 * 60_000 }, NOW), true);
});

test('the header shows minutes until the next refresh', () => {
  assert.equal(minutesUntilAutoRefresh({ minutes: 20, running: false, last: ago(5) }, NOW), 15);
  assert.equal(minutesUntilAutoRefresh({ minutes: 20, running: false, last: ago(19.5) }, NOW), 1);
  assert.equal(minutesUntilAutoRefresh({ minutes: 20, running: false, last: ago(25) }, NOW), 0);
  assert.equal(minutesUntilAutoRefresh({ minutes: 20, running: true, last: ago(5) }, NOW), null);
  assert.equal(minutesUntilAutoRefresh({ minutes: 0, running: false, last: ago(5) }, NOW), null);
  assert.equal(minutesUntilAutoRefresh({ minutes: 20, running: false, last: null }, NOW), null);
});

test('PAGE_REFRESH_MINUTES defaults to 20, 0 turns it off, and it is at least 5', () => {
  assert.equal(loadConfig({}).pageRefreshMinutes, 20);
  assert.equal(loadConfig({ PAGE_REFRESH_MINUTES: '0' }).pageRefreshMinutes, 0);
  assert.equal(loadConfig({ PAGE_REFRESH_MINUTES: '1' }).pageRefreshMinutes, 5);
  assert.equal(loadConfig({ PAGE_REFRESH_MINUTES: '45' }).pageRefreshMinutes, 45);
  assert.equal(loadConfig({ PAGE_REFRESH_MINUTES: 'soon' }).pageRefreshMinutes, 20);
});
