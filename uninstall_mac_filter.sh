#!/bin/sh
set -e

TARGET_PHP="/usr/local/www/firewall_mac_filter.php"
MENU_XML="/usr/local/share/pfSense/menu/mac_filter.xml"
SNAPSHOT="/tmp/mac_filter.snapshot.json"

echo "Flushing kernel ipfw set 5 rules..."
/sbin/ipfw -q delete set 5 2>/dev/null || true

echo "Removing menu entry, PHP file, and snapshot..."
rm -f "${MENU_XML}" "${TARGET_PHP}" "${SNAPSHOT}"

echo "Cleaning config.xml entries..."
/usr/local/bin/php -r '
require_once("config.inc");
require_once("functions.inc");

if (isset($config["installedpackages"]["menu"]) && is_array($config["installedpackages"]["menu"])) {
    $new_menu = array();
    foreach ($config["installedpackages"]["menu"] as $m) {
        if (($m["url"] ?? "") === "/firewall_mac_filter.php" || ($m["name"] ?? "") === "MAC Filter") {
            continue;
        }
        $new_menu[] = $m;
    }
    if (empty($new_menu)) {
        unset($config["installedpackages"]["menu"]);
    } else {
        $config["installedpackages"]["menu"] = $new_menu;
    }
}

$cmd = "/usr/local/bin/php -f /usr/local/www/firewall_mac_filter.php apply";
if (isset($config["installedpackages"]["shellcmdsettings"]["config"]) && is_array($config["installedpackages"]["shellcmdsettings"]["config"])) {
    $new_sc = array();
    foreach ($config["installedpackages"]["shellcmdsettings"]["config"] as $sc) {
        if (($sc["cmd"] ?? "") === $cmd) {
            continue;
        }
        $new_sc[] = $sc;
    }
    $config["installedpackages"]["shellcmdsettings"]["config"] = $new_sc;
}

if (isset($config["installedpackages"]["macfilter"])) {
    unset($config["installedpackages"]["macfilter"]);
}

write_config("Uninstalled Firewall MAC Filter addon");
'

echo "Firewall MAC Filter addon uninstalled cleanly."
