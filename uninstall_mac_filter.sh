#!/bin/sh

/sbin/ipfw -q delete set 5 2>/dev/null

/usr/local/bin/php -r '
require_once("globals.inc");
require_once("config.inc");
require_once("functions.inc");

$menu_dir = !empty($g["ext_menu_path"]) ? $g["ext_menu_path"] : "/usr/local/share/pfSense/menu";
$menu_xml = rtrim($menu_dir, "/") . "/mac_filter.xml";
@unlink($menu_xml);
@unlink("/usr/local/share/pfSense/menu/mac_filter.xml");

if (isset($config["installedpackages"]["menu"]) && is_array($config["installedpackages"]["menu"])) {
    $config["installedpackages"]["menu"] = array_values(array_filter($config["installedpackages"]["menu"], function($m) {
        return !(isset($m["url"]) && $m["url"] === "/firewall_mac_filter.php");
    }));
    if (empty($config["installedpackages"]["menu"])) {
        unset($config["installedpackages"]["menu"]);
    }
}

if (isset($config["installedpackages"]["shellcmdsettings"]["config"]) && is_array($config["installedpackages"]["shellcmdsettings"]["config"])) {
    $config["installedpackages"]["shellcmdsettings"]["config"] = array_values(array_filter($config["installedpackages"]["shellcmdsettings"]["config"], function($sc) {
        return !(isset($sc["cmd"]) && strpos($sc["cmd"], "firewall_mac_filter.php") !== false);
    }));
}

if (isset($config["system"]["shellcmd"]) && is_array($config["system"]["shellcmd"])) {
    $config["system"]["shellcmd"] = array_values(array_filter($config["system"]["shellcmd"], function($c) {
        return strpos($c, "firewall_mac_filter.php") === false;
    }));
}

if (isset($config["installedpackages"]["macfilter"])) {
    unset($config["installedpackages"]["macfilter"]);
}

write_config("Uninstalled Firewall MAC Filter GUI addon");
'

rm -f /usr/local/www/firewall_mac_filter.php /tmp/mac_filter.snapshot.json
echo "Firewall MAC Filter addon uninstalled cleanly."