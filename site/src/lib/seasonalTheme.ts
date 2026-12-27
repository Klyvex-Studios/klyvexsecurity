// SPDX-License-Identifier: MPL-2.0
/**
 * Silent seasonal hero motion window.
 * Active through January 8, 2027 23:59:59 UTC; automatically switches to the
 * calm evergreen Liquid Glass KS crest on January 9, 2027 00:00:00 UTC.
 * Intentionally exposes no countdown or date indicators in the UI.
 */
export const KS_GRAVITY_CUTOFF_UTC = Date.UTC(2027, 0, 9, 0, 0, 0);

export function isKsGravityActive(nowMs: number = Date.now()): boolean {
  return nowMs < KS_GRAVITY_CUTOFF_UTC;
}
