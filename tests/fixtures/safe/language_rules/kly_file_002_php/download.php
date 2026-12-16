<?php

$baseDir = realpath('/var/data/reports');
$requested = $_GET['file'] ?? '';
$candidate = realpath($baseDir . DIRECTORY_SEPARATOR . $requested);
if ($candidate === false || !str_starts_with($candidate, $baseDir . DIRECTORY_SEPARATOR)) {
    http_response_code(400);
    exit;
}
$content = file_get_contents($candidate);
