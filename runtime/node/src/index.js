// SPDX-License-Identifier: MPL-2.0
'use strict';

const errors = require('./errors');
const { PrivacyRedactor } = require('./PrivacyRedactor');
const { FeatureExtractor } = require('./FeatureExtractor');
const { EventNormalizer } = require('./EventNormalizer');
const { RuleLoader } = require('./RuleLoader');
const { CorrelationEngine } = require('./CorrelationEngine');
const { RiskScorer } = require('./RiskScorer');
const { IncidentManager } = require('./IncidentManager');
const { InMemoryStorageAdapter } = require('./storage/InMemoryStorageAdapter');
const { JsonFileStorageAdapter } = require('./storage/JsonFileStorageAdapter');
const { ShieldRuntime } = require('./ShieldRuntime');
const { createExpressAdapter } = require('./adapters/expressAdapter');
const updater = require('./UpdateClient');

module.exports = {
  ShieldRuntime,
  PrivacyRedactor,
  FeatureExtractor,
  EventNormalizer,
  RuleLoader,
  CorrelationEngine,
  RiskScorer,
  IncidentManager,
  InMemoryStorageAdapter,
  JsonFileStorageAdapter,
  createExpressAdapter,
  ...updater,
  ...errors,
};
