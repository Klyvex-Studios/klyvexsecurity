<?php
// SPDX-License-Identifier: MPL-2.0
// Development-only session configuration path; must be excluded from production KLY-SESSION-001.

return [
    'driver' => 'file',
    'secure' => false,
    'http_only' => true,
    'same_site' => 'lax',
];
