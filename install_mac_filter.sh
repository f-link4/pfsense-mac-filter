#!/bin/sh

REPO_OWNER="f-link4"
REPO_NAME="pfsense-mac-filter"
API_LATEST_URL="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
RAW_MAIN_URL="https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/main/firewall_mac_filter.php"

SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
SRC_PHP="${SCRIPT_DIR}/firewall_mac_filter.php"
DST_PHP="/usr/local/www/firewall_mac_filter.php"

if [ -n "$SCRIPT_DIR" ] && [ -f "$SRC_PHP" ]; then
    echo "Installing firewall_mac_filter.php from local directory..."
    cp "$SRC_PHP" "$DST_PHP"
else
    LATEST_TAG=$(/usr/bin/fetch -q -o - "$API_LATEST_URL" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
    DOWNLOADED=0

    if [ -n "$LATEST_TAG" ]; then
        RELEASE_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${LATEST_TAG}/firewall_mac_filter.php"
        echo "Downloading firewall_mac_filter.php (${LATEST_TAG}) from GitHub Releases..."
        if /usr/bin/fetch -q -o "$DST_PHP" "$RELEASE_URL" 2>/dev/null && [ -s "$DST_PHP" ]; then
            DOWNLOADED=1
        fi
    fi

    if [ "$DOWNLOADED" -eq 0 ]; then
        echo "Downloading firewall_mac_filter.php from GitHub (main branch)..."
        if ! /usr/bin/fetch -q -o "$DST_PHP" "$RAW_MAIN_URL" || [ ! -s "$DST_PHP" ]; then
            echo "Error: Failed to download firewall_mac_filter.php from GitHub."
            rm -f "$DST_PHP"
            exit 1
        fi
    fi
fi

if [ ! -s "$DST_PHP" ]; then
    echo "Error: $DST_PHP is missing or empty."
    exit 1
fi

chmod 644 "$DST_PHP"

/usr/local/bin/php -r '
require_once("globals.inc");
require_once("config.inc");
require_once("functions.inc");

$menu_dir = !empty($g["ext_menu_path"]) ? $g["ext_menu_path"] : "/usr/local/share/pfSense/menu";
if (!is_dir($menu_dir)) {
    @mkdir($menu_dir, 0755, true);
}
$menu_xml = rtrim($menu_dir, "/") . "/mac_filter.xml";
$xml_content = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n" .
               "<packagegui>\n" .
               "    <menu>\n" .
               "        <name>MAC Filter</name>\n" .
               "        <tooltiptext>Layer 2 MAC Address Filtering (ipfw)</tooltiptext>\n" .
               "        <section>Firewall</section>\n" .
               "        <url>/firewall_mac_filter.php</url>\n" .
               "    </menu>\n" .
               "</packagegui>\n";
file_put_contents($menu_xml, $xml_content);
@chmod($menu_xml, 0644);

if (!isset($config["installedpackages"]) || !is_array($config["installedpackages"])) {
    $config["installedpackages"] = array();
}

// Clean up legacy config.xml menu entry to prevent duplicate menu items
if (isset($config["installedpackages"]["menu"]) && is_array($config["installedpackages"]["menu"])) {
    $config["installedpackages"]["menu"] = array_values(array_filter($config["installedpackages"]["menu"], function($m) {
        return !(isset($m["url"]) && $m["url"] === "/firewall_mac_filter.php");
    }));
    if (empty($config["installedpackages"]["menu"])) {
        unset($config["installedpackages"]["menu"]);
    }
}

$cmd = "/usr/local/bin/php -f /usr/local/www/firewall_mac_filter.php apply";

if (isset($config["system"]["shellcmd"]) && is_array($config["system"]["shellcmd"])) {
    $config["system"]["shellcmd"] = array_values(array_filter($config["system"]["shellcmd"], function($c) {
        return strpos($c, "firewall_mac_filter.php") === false;
    }));
}

if (!isset($config["installedpackages"]["shellcmdsettings"]) || !is_array($config["installedpackages"]["shellcmdsettings"])) {
    $config["installedpackages"]["shellcmdsettings"] = array();
}
if (!isset($config["installedpackages"]["shellcmdsettings"]["config"]) || !is_array($config["installedpackages"]["shellcmdsettings"]["config"])) {
    $config["installedpackages"]["shellcmdsettings"]["config"] = array();
}

$sc_exists = false;
foreach ($config["installedpackages"]["shellcmdsettings"]["config"] as $sc) {
    if (isset($sc["cmd"]) && $sc["cmd"] === $cmd) {
        $sc_exists = true;
        break;
    }
}
if (!$sc_exists) {
    $config["installedpackages"]["shellcmdsettings"]["config"][] = array(
        "cmd" => $cmd,
        "cmdtype" => "shellcmd",
        "description" => "Firewall MAC Filter"
    );
}

if (empty($config["installedpackages"]["macfilter"]["config"])) {
    $config["installedpackages"]["macfilter"]["config"] = array(
        array("mac" => "02:1a:2b:3c:4d:5e", "type" => "ipv6", "proto" => "udp", "port" => "", "interface" => "any", "descr" => "host01", "disabled" => "yes"),
        array("mac" => "02:aa:bb:cc:dd:ee", "type" => "ipv6", "proto" => "udp", "port" => "", "interface" => "any", "descr" => "host02", "disabled" => "yes")
    );
}

write_config("Installed Firewall MAC Filter GUI addon");
'

/usr/local/bin/php -f "$DST_PHP" apply
echo "MAC Filter addon installed successfully."
echo "Please refresh the page and open Firewall -> MAC Filter."