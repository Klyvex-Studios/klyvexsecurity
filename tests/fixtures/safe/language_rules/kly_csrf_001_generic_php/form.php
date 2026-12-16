<?php
// Generic PHP script with no recognized framework (CSRF & RATE rules unsupported).
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    http_response_code(200);
}
