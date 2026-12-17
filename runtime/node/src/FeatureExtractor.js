// SPDX-License-Identifier: MPL-2.0
'use strict';

/**
 * Extracts deterministic, privacy-safe scalar features from normalized runtime events.
 */
class FeatureExtractor {
  extract(event, sanitizedFeatures, strippedCount = 0) {
    const eventType = String(event.event_type || 'request.observed');
    const dotIndex = eventType.indexOf('.');
    const firstPart = dotIndex === -1 ? eventType : eventType.slice(0, dotIndex);
    const family = firstPart !== '' ? firstPart : 'unknown';

    const derived = {
      event_family: family,
      has_source_key: event.source_key !== null && event.source_key !== undefined,
      has_account_key: event.account_key !== null && event.account_key !== undefined,
      has_session_key: event.session_key !== null && event.session_key !== undefined,
      credential_material_present: false,
    };

    if (strippedCount > 0) {
      derived.redacted_fields_count = strippedCount;
    }

    const route = event.route;
    if (typeof route === 'string' && route !== '') {
      const trimmedRoute = route.replace(/^\/+|\/+$/g, '');
      const segments = trimmedRoute === '' ? [] : trimmedRoute.split('/').filter((s) => s !== '');
      derived.route_depth = segments.length;
    }

    for (const [key, value] of Object.entries(sanitizedFeatures)) {
      if (key === 'credential_material_present' && typeof value !== 'boolean') {
        continue;
      }
      derived[key] = value;
    }

    return derived;
  }
}

module.exports = {
  FeatureExtractor,
};
