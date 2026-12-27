// SPDX-License-Identifier: MPL-2.0
/**
 * Hidden seasonal experience schedule (zero UI countdowns or dates exposed).
 *
 * - Through Dec 31, 2026 23:59:59 UTC:  'holiday'   (Festive KS Gravity + "Happy Holidays")
 * - All day Jan 1, 2027 UTC:            'new_year'  (3D Jubilation Fireworks + KS Gravity + "Happy New Year")
 * - Jan 2 – Jan 8, 2027 23:59:59 UTC:   'holiday'   (Festive KS Gravity + "Happy Holidays")
 * - From Jan 9, 2027 00:00:00 UTC+:     'evergreen' (Seasonal canvas & greeting disappear completely)
 */

export type SeasonalPhase = 'holiday' | 'new_year' | 'evergreen';

export const NEW_YEAR_START_UTC = Date.UTC(2027, 0, 1, 0, 0, 0);
export const NEW_YEAR_END_UTC = Date.UTC(2027, 0, 2, 0, 0, 0);
export const KS_GRAVITY_CUTOFF_UTC = Date.UTC(2027, 0, 9, 0, 0, 0);

function readLocalPreviewOverride(): SeasonalPhase | null {
  if (typeof window === 'undefined') return null;
  const host = window.location.hostname;
  if (host !== '127.0.0.1' && host !== 'localhost') return null;
  const param = new URLSearchParams(window.location.search).get('previewSeason');
  if (param === 'holiday' || param === 'new_year' || param === 'evergreen') {
    return param;
  }
  return null;
}

export function getSeasonalPhase(nowMs: number = Date.now()): SeasonalPhase {
  const override = readLocalPreviewOverride();
  if (override) return override;

  if (nowMs >= KS_GRAVITY_CUTOFF_UTC) return 'evergreen';
  if (nowMs >= NEW_YEAR_START_UTC && nowMs < NEW_YEAR_END_UTC) return 'new_year';
  return 'holiday';
}

export function isKsGravityActive(nowMs: number = Date.now()): boolean {
  return getSeasonalPhase(nowMs) !== 'evergreen';
}

/**
 * Returns milliseconds until the next hidden seasonal phase boundary, or null if evergreen.
 */
export function getNextPhaseDelayMs(nowMs: number = Date.now()): number | null {
  if (readLocalPreviewOverride()) return null;
  if (nowMs < NEW_YEAR_START_UTC) return NEW_YEAR_START_UTC - nowMs;
  if (nowMs < NEW_YEAR_END_UTC) return NEW_YEAR_END_UTC - nowMs;
  if (nowMs < KS_GRAVITY_CUTOFF_UTC) return KS_GRAVITY_CUTOFF_UTC - nowMs;
  return null;
}
