// SPDX-License-Identifier: MPL-2.0
'use strict';

class ShieldError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = this.constructor.name;
  }
}

class InvalidEventError extends ShieldError {}

class InvalidRuleError extends ShieldError {}

class StorageError extends ShieldError {}

module.exports = {
  ShieldError,
  InvalidEventError,
  InvalidRuleError,
  StorageError,
  // Cross-language aliases matching PHP Shield Runtime exception names.
  ShieldException: ShieldError,
  InvalidEventException: InvalidEventError,
  InvalidRuleException: InvalidRuleError,
  StorageException: StorageError,
};
