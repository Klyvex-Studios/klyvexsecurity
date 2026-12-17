<?php

return [
    'driver' => env('SESSION_DRIVER', 'file'),
    'lifetime' => 120,
    'cookie' => 'app_session',
    'secure' => false,
    'http_only' => false,
    'same_site' => 'none',
];
