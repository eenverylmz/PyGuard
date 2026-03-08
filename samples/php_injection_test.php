<?php
$cmd = $_GET["cmd"];
system($cmd); // should trigger injection pattern

$token = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCDE"; // should trigger secret (optional)
?>