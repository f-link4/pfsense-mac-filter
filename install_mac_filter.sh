#!/bin/sh
set -e

REPO_RAW="https://github.com/f-link4/pfsense-mac-filter/releases/download/v1.0.2/"
TARGET_PHP="/usr/local/www/firewall_mac_filter.php"
MENU_DIR="/usr/local/share/pfSense/menu"
MENU_XML="${MENU_DIR}/mac_filter.xml"

echo "Downloading firewall_mac_filter.php..."
fetch -q -o "${TARGET_PHP}" "${REPO_RAW}/firewall_mac_filter.php"
chmod 0644 "${TARGET_PHP}"

echo "Registering Firewall -> MAC Filter menu entry..."
mkdir -p "${MENU_DIR}"
cat << 'EOF' > "${MENU_XML}"
<?xml version="1.0" encoding="utf-8" ?>
<packagegui>
    <menu>
        <name>MAC Filter</name>
        <section>Firewall</section>
        <url>/firewall_mac_filter.php</url>
    </menu>
</packagegui>
EOF
chmod 0644 "${MENU_XML}"

echo "Registering boot startup hook (Shellcmd) and cleaning legacy menu entries..."
/usr/local/bin/php -r '
require_once("config.inc");
require_once("functions.inc");

if (!isset($config["installedpackages"]) || !is_array($config["installedpackages"])) {
    $config["installedpackages"] = array();
}

// Remove legacy config.xml menu entry to prevent duplicate items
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

// Register Shellcmd startup entry
if (!isset($config["installedpackages"]["shellcmdsettings"]) || !is_array($config["installedpackages"]["shellcmdsettings"])) {
    $config["installedpackages"]["shellcmdsettings"] = array();
}
if (!isset($config["installedpackages"]["shellcmdsettings"]["config"]) || !is_array($config["installedpackages"]["shellcmdsettings"]["config"])) {
    $config["installedpackages"]["shellcmdsettings"]["config"] = array();
}

$cmd = "/usr/local/bin/php -f /usr/local/www/firewall_mac_filter.php apply";
$found_cmd = false;
foreach ($config["installedpackages"]["shellcmdsettings"]["config"] as $sc) {
    if (($sc["cmd"] ?? "") === $cmd) {
        $found_cmd = true;
        break;
    }
}
if (!$found_cmd) {
    $config["installedpackages"]["shellcmdsettings"]["config"][] = array(
        "cmd" => $cmd,
        "cmdtype" => "shellcmd",
        "description" => "Apply Firewall MAC Filter rules (ipfw set 5)"
    );
}

write_config("Installed Firewall MAC Filter addon");
'

echo "Applying active rules (if any)..."
/usr/local/bin/php -f "${TARGET_PHP}" apply

echo "MAC Filter addon installed successfully."
echo "Please refresh the page and open Firewall -> MAC Filter."
