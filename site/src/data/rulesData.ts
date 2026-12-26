// SPDX-License-Identifier: MPL-2.0
import rawRules from './rulesData.json';

export interface KlyvexRule {
  id: string;
  title: string;
  pack: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  status: 'active' | 'runtime_active' | 'reference_pack';
  cwe: string[];
  owasp: string[];
  dos: string[];
  donts: string[];
}

export const KLYVEX_RULES: KlyvexRule[] = rawRules as KlyvexRule[];
