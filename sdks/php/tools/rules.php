<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Writes src/ruledata.php from the shared rule file. PHP keeps that form in
// memory between requests, so the rules are not read again each time.
//   php tools/rules.php ../spec/rules.json src/ruledata.php

function text($v): string
{
    if (!is_array($v)) {
        return var_export($v, true);
    }
    $list = $v === [] || array_keys($v) === range(0, count($v) - 1);
    $out = [];
    foreach ($v as $k => $x) {
        $out[] = ($list ? '' : var_export((string) $k, true) . ' => ') . text($x);
    }
    return '[' . implode(', ', $out) . ']';
}

$out = "<?php\n// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.\n// Made from sdks/spec/rules.json by tools/rules.php.\nreturn [\n";
foreach (json_decode(file_get_contents($argv[1]), true, 64, JSON_THROW_ON_ERROR) as $k => $v) {
    $out .= '    ' . var_export($k, true) . ' => ' . text($v) . ",\n";
}
file_put_contents($argv[2], $out . "];\n");
