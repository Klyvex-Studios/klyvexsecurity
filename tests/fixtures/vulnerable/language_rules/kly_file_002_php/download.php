<?php

$baseDir = '/var/data/reports';
$reportName = $_GET['file'];
$content = file_get_contents($baseDir . '/' . $reportName);
unlink($_POST['delete_target']);
