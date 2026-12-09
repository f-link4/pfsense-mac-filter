<?php
define('MAC_FILTER_SNAPSHOT', '/tmp/mac_filter.snapshot.json');

if (php_sapi_name() === 'cli') {
    require_once("config.inc");
    require_once("util.inc");

    $a_rules = isset($config['installedpackages']['macfilter']['config']) && is_array($config['installedpackages']['macfilter']['config'])
        ? $config['installedpackages']['macfilter']['config']
        : array();

    if (isset($argv[1]) && $argv[1] === 'apply') {
        apply_mac_filter_rules($a_rules);
    }
    exit(0);
}

require_once("guiconfig.inc");

$pgtitle = array(gettext("Firewall"), gettext("MAC Filter"));
$pglinks = array("", "@self");

if (!isset($config['installedpackages']) || !is_array($config['installedpackages'])) {
    $config['installedpackages'] = array();
}
if (!isset($config['installedpackages']['macfilter']) || !is_array($config['installedpackages']['macfilter'])) {
    $config['installedpackages']['macfilter'] = array();
}
if (!isset($config['installedpackages']['macfilter']['config']) || !is_array($config['installedpackages']['macfilter']['config'])) {
    $config['installedpackages']['macfilter']['config'] = array();
}
$a_rules = &$config['installedpackages']['macfilter']['config'];

function apply_mac_filter_rules($rules) {
    mwexec("/sbin/kldstat -q -m ipfw || /sbin/kldload ipfw");
    mwexec("/sbin/sysctl net.link.ether.ipfw=1 >/dev/null");
    mwexec("/sbin/ipfw -q delete set 5 2>/dev/null");

    $rule_num = 100;
    foreach ($rules as $r) {
        if (isset($r['disabled']) && $r['disabled'] === 'yes') {
            continue;
        }
        $mac = escapeshellarg(strtolower(trim($r['mac'])));
        $via = (!empty($r['interface']) && $r['interface'] !== 'any')
            ? "via " . escapeshellarg(get_real_interface($r['interface']))
            : "";

        $r_in = $rule_num;
        $r_out = $rule_num + 1;

        switch ($r['type']) {
            case 'ipv6':
                $filter_in = "all from any to any mac-type 0x86dd MAC any {$mac} {$via} layer2";
                $filter_out = "all from any to any mac-type 0x86dd MAC {$mac} any {$via} layer2";
                break;
            case 'ipv4':
                $filter_in = "all from any to any mac-type 0x0800 MAC any {$mac} {$via} layer2";
                $filter_out = "all from any to any mac-type 0x0800 MAC {$mac} any {$via} layer2";
                break;
            case 'all':
                $filter_in = "all from any to any MAC any {$mac} {$via} layer2";
                $filter_out = "all from any to any MAC {$mac} any {$via} layer2";
                break;
            case 'port':
                $protos = (($r['proto'] ?? 'udp') === 'both')
                    ? array('tcp', 'udp')
                    : array(($r['proto'] === 'tcp') ? 'tcp' : 'udp');
                $port = intval($r['port']);
                if ($port < 1 || $port > 65535) continue 2;
                $ipver = $r['ipver'] ?? 'both';
                foreach ($protos as $proto) {
                    if ($ipver === 'ipv4' || $ipver === 'both') {
                        mwexec("/sbin/ipfw -q add " . ($rule_num++) . " set 5 deny {$proto} from any to any {$port} MAC any {$mac} {$via} layer2");
                        mwexec("/sbin/ipfw -q add " . ($rule_num++) . " set 5 deny {$proto} from any to any {$port} MAC {$mac} any {$via} layer2");
                    }
                    if ($ipver === 'ipv6' || $ipver === 'both') {
                        mwexec("/sbin/ipfw -q add " . ($rule_num++) . " set 5 deny ip6 from any to any {$port} proto {$proto} MAC any {$mac} {$via} layer2");
                        mwexec("/sbin/ipfw -q add " . ($rule_num++) . " set 5 deny ip6 from any to any {$port} proto {$proto} MAC {$mac} any {$via} layer2");
                    }
                }
                continue 2;
            default:
                continue 2;
        }

        mwexec("/sbin/ipfw -q add {$r_in} set 5 deny {$filter_in}");
        mwexec("/sbin/ipfw -q add {$r_out} set 5 deny {$filter_out}");
        $rule_num += 2;
    }

    @file_put_contents(MAC_FILTER_SNAPSHOT, json_encode(array_values($rules)));
}

function normalize_mac_address($raw) {
    $hex = preg_replace('/[^0-9a-fA-F]/', '', trim($raw));
    if (strlen($hex) !== 12) {
        return false;
    }
    return strtolower(implode(':', str_split($hex, 2)));
}

function ensure_snapshot_exists($rules) {
    if (!file_exists(MAC_FILTER_SNAPSHOT)) {
        @file_put_contents(MAC_FILTER_SNAPSHOT, json_encode(array_values($rules)));
    }
}

$dirty = isset($_GET['dirty']) && $_GET['dirty'] === '1';

if (isset($_GET['act']) && $_GET['act'] === 'export') {
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="mac_filter_rules_' . date('Ymd_His') . '.json"');
    echo json_encode(array_values($a_rules), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    exit;
}

if (isset($_GET['act']) && $_GET['act'] === 'counters') {
    $out = array();
    exec("/sbin/ipfw -S show 2>/dev/null | grep 'set 5'", $out);
    header('Content-Type: text/plain; charset=utf-8');
    echo empty($out) ? "No active rules in ipfw set 5." : implode("\n", $out);
    exit;
}

if ($_POST) {
    if (isset($_POST['apply'])) {
        apply_mac_filter_rules($a_rules);
        header("Location: firewall_mac_filter.php?applied=1");
        exit;
    } elseif (isset($_POST['cancel_changes'])) {
        if (file_exists(MAC_FILTER_SNAPSHOT)) {
            $snap = json_decode(@file_get_contents(MAC_FILTER_SNAPSHOT), true);
            if (is_array($snap)) {
                $a_rules = $snap;
                write_config("Reverted unapplied Firewall MAC Filter changes");
            }
        }
        header("Location: firewall_mac_filter.php");
        exit;
    } elseif (isset($_POST['force_reload'])) {
        apply_mac_filter_rules($a_rules);
        header("Location: firewall_mac_filter.php?applied=1");
        exit;
    } elseif (isset($_POST['delete_selected']) && !empty($_POST['rule_ids']) && is_array($_POST['rule_ids'])) {
        ensure_snapshot_exists($a_rules);
        foreach (array_map('intval', $_POST['rule_ids']) as $did) { unset($a_rules[$did]); }
        $a_rules = array_values($a_rules);
        write_config("Deleted selected Firewall MAC Filter rules (pending apply)");
        header("Location: firewall_mac_filter.php?dirty=1");
        exit;
    } elseif (isset($_POST['toggle_selected']) && !empty($_POST['rule_ids']) && is_array($_POST['rule_ids'])) {
        ensure_snapshot_exists($a_rules);
        foreach (array_map('intval', $_POST['rule_ids']) as $tid) {
            if (isset($a_rules[$tid])) {
                $a_rules[$tid]['disabled'] = (($a_rules[$tid]['disabled'] ?? 'no') === 'yes') ? 'no' : 'yes';
            }
        }
        write_config("Toggled selected Firewall MAC Filter rules (pending apply)");
        header("Location: firewall_mac_filter.php?dirty=1");
        exit;
    } elseif (isset($_POST['reset_all'])) {
        ensure_snapshot_exists($a_rules);
        $a_rules = array();
        write_config("Cleared all Firewall MAC Filter rules (pending apply)");
        header("Location: firewall_mac_filter.php?dirty=1");
        exit;
    } elseif (isset($_POST['reorder_rules']) && !empty($_POST['new_order'])) {
        $order = explode(',', $_POST['new_order']);
        $reordered = array();
        foreach ($order as $old_idx) {
            $idx = intval($old_idx);
            if (isset($a_rules[$idx])) {
                $reordered[] = $a_rules[$idx];
            }
        }
        if (count($reordered) === count($a_rules)) {
            ensure_snapshot_exists($a_rules);
            $a_rules = $reordered;
            write_config("Reordered Firewall MAC Filter rules (pending apply)");
            header("Location: firewall_mac_filter.php?dirty=1");
            exit;
        }
    } elseif (isset($_POST['import_rules'])) {
        if (isset($_FILES['import_file']) && $_FILES['import_file']['error'] === UPLOAD_ERR_OK) {
            $raw = file_get_contents($_FILES['import_file']['tmp_name']);
            $imported = json_decode($raw, true);
            if (is_array($imported)) {
                ensure_snapshot_exists($a_rules);
                $valid_rules = array();
                foreach ($imported as $item) {
                    if (!is_array($item) || empty($item['mac'])) continue;
                    $norm = normalize_mac_address($item['mac']);
                    if (!$norm) continue;
                    $type = in_array($item['type'] ?? '', array('ipv6', 'ipv4', 'all', 'port')) ? $item['type'] : 'ipv6';
                    $proto = in_array($item['proto'] ?? '', array('both', 'tcp', 'udp')) ? $item['proto'] : 'udp';
                    $ipver = in_array($item['ipver'] ?? '', array('both', 'ipv4', 'ipv6')) ? $item['ipver'] : 'both';
                    $port = ($type === 'port') ? strval(max(1, min(65535, intval($item['port'] ?? 53)))) : '';
                    $valid_rules[] = array(
                        'mac' => $norm,
                        'type' => $type,
                        'proto' => $proto,
                        'ipver' => $ipver,
                        'port' => $port,
                        'interface' => !empty($item['interface']) ? $item['interface'] : 'any',
                        'descr' => strval($item['descr'] ?? ''),
                        'disabled' => (($item['disabled'] ?? 'no') === 'yes') ? 'yes' : 'no'
                    );
                }
                if (($_POST['import_mode'] ?? 'merge') === 'replace') {
                    $a_rules = $valid_rules;
                } else {
                    foreach ($valid_rules as $vr) {
                        $dup = false;
                        foreach ($a_rules as $existing) {
                            if ($existing['mac'] === $vr['mac'] && $existing['type'] === $vr['type'] && $existing['interface'] === $vr['interface'] && ($existing['port'] ?? '') === $vr['port'] && ($existing['proto'] ?? 'udp') === $vr['proto'] && ($existing['ipver'] ?? 'both') === $vr['ipver']) {
                                $dup = true;
                                break;
                            }
                        }
                        if (!$dup) {
                            $a_rules[] = $vr;
                        }
                    }
                }
                write_config("Imported Firewall MAC Filter rules (pending apply)");
                header("Location: firewall_mac_filter.php?dirty=1");
                exit;
            } else {
                $input_errors[] = gettext("Invalid JSON file format.");
            }
        } else {
            $input_errors[] = gettext("Please select a valid JSON file to import.");
        }
    } elseif (isset($_POST['add_rule'])) {
        unset($input_errors);
        $raw_mac = $_POST['mac'] ?? '';
        $norm_mac = normalize_mac_address($raw_mac);
        $edit_post_id = (isset($_POST['id']) && $_POST['id'] !== '' && isset($a_rules[intval($_POST['id'])])) ? intval($_POST['id']) : null;

        if (!$norm_mac || !is_macaddr($norm_mac)) {
            $input_errors[] = gettext("A valid MAC address must be specified (e.g. 02:1a:2b:3c:4d:5e).");
        }
        if (($_POST['type'] ?? '') === 'port') {
            $port = intval($_POST['port'] ?? 0);
            if ($port < 1 || $port > 65535) {
                $input_errors[] = gettext("Port must be between 1 and 65535.");
            }
        }

        if (!$input_errors) {
            ensure_snapshot_exists($a_rules);
            $rule = array(
                'mac' => $norm_mac,
                'type' => $_POST['type'],
                'proto' => in_array($_POST['proto'] ?? '', array('both', 'tcp', 'udp')) ? $_POST['proto'] : 'udp',
                'ipver' => in_array($_POST['ipver'] ?? '', array('both', 'ipv4', 'ipv6')) ? $_POST['ipver'] : 'both',
                'port' => ($_POST['type'] === 'port') ? strval(intval($_POST['port'])) : '',
                'interface' => $_POST['interface'] ?? 'any',
                'descr' => trim($_POST['descr'] ?? ''),
                'disabled' => isset($_POST['disabled']) ? 'yes' : 'no'
            );
            if ($edit_post_id !== null) {
                $a_rules[$edit_post_id] = $rule;
            } else {
                array_unshift($a_rules, $rule);
            }
            write_config("Updated Firewall MAC Filter rules (pending apply)");
            header("Location: firewall_mac_filter.php?dirty=1");
            exit;
        }
    }
}

if (isset($_GET['act']) && $_GET['act'] === 'del' && isset($_GET['id']) && isset($a_rules[intval($_GET['id'])])) {
    ensure_snapshot_exists($a_rules);
    unset($a_rules[intval($_GET['id'])]);
    $a_rules = array_values($a_rules);
    write_config("Deleted Firewall MAC Filter rule (pending apply)");
    header("Location: firewall_mac_filter.php?dirty=1");
    exit;
}

if (isset($_GET['act']) && $_GET['act'] === 'toggle' && isset($_GET['id']) && isset($a_rules[intval($_GET['id'])])) {
    ensure_snapshot_exists($a_rules);
    $tid = intval($_GET['id']);
    $a_rules[$tid]['disabled'] = (($a_rules[$tid]['disabled'] ?? 'no') === 'yes') ? 'no' : 'yes';
    write_config("Toggled Firewall MAC Filter rule (pending apply)");
    header("Location: firewall_mac_filter.php?dirty=1");
    exit;
}

if (isset($_GET['act']) && $_GET['act'] === 'dup' && isset($_GET['id']) && isset($a_rules[intval($_GET['id'])])) {
    ensure_snapshot_exists($a_rules);
    $did = intval($_GET['id']);
    $copy = $a_rules[$did];
    $base = trim(preg_replace('/\s*\(\d+\)$/', '', $copy['descr'] ?? ''));
    $existing_descrs = array();
    foreach ($a_rules as $er) {
        $existing_descrs[] = trim($er['descr'] ?? '');
    }
    $n = 1;
    do {
        $cand = ($base !== '' ? $base . ' ' : '') . '(' . $n . ')';
        $n++;
    } while (in_array($cand, $existing_descrs));
    $copy['descr'] = $cand;
    $insert_pos = $did + 1;
    while ($insert_pos < count($a_rules)) {
        $next_base = trim(preg_replace('/\s*\(\d+\)$/', '', $a_rules[$insert_pos]['descr'] ?? ''));
        if ($next_base === $base) {
            $insert_pos++;
        } else {
            break;
        }
    }
    array_splice($a_rules, $insert_pos, 0, array($copy));
    write_config("Duplicated Firewall MAC Filter rule (pending apply)");
    header("Location: firewall_mac_filter.php?dirty=1");
    exit;
}

$edit_id = null;
if (isset($_POST['id']) && $_POST['id'] !== '' && isset($a_rules[intval($_POST['id'])])) {
    $edit_id = intval($_POST['id']);
} elseif (isset($_GET['act']) && $_GET['act'] === 'edit' && isset($_GET['id']) && isset($a_rules[intval($_GET['id'])])) {
    $edit_id = intval($_GET['id']);
}

if ($_POST && isset($_POST['add_rule']) && !empty($input_errors)) {
    $cur = array(
        'mac' => $_POST['mac'] ?? '',
        'type' => $_POST['type'] ?? 'ipv6',
        'proto' => $_POST['proto'] ?? 'udp',
        'port' => $_POST['port'] ?? '',
        'interface' => $_POST['interface'] ?? 'any',
        'descr' => $_POST['descr'] ?? '',
        'disabled' => isset($_POST['disabled']) ? 'yes' : 'no'
    );
} elseif ($edit_id !== null) {
    $cur = $a_rules[$edit_id];
} else {
    $cur = array('type' => 'ipv6', 'proto' => 'both', 'interface' => 'any', 'disabled' => 'no', 'mac' => '', 'port' => '', 'descr' => '');
}

$ipfw_out = array();
exec("/sbin/ipfw -S show 2>/dev/null | grep 'set 5'", $ipfw_out);

include("head.inc");
if (!empty($input_errors)) print_input_errors($input_errors);
if (isset($_GET['applied']) && $_GET['applied'] === '1') {
    print_info_box(gettext("MAC Filter rules have been applied to kernel (ipfw set 5)."), 'success');
}
if ($dirty): ?>
<div class="alert alert-warning clearfix" role="alert" style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px;">
    <div>
        <i class="fa fa-exclamation-triangle"></i>
        <strong><?=gettext("The MAC Filter configuration has been changed.")?></strong>
        <?=gettext("You must apply the changes in order for them to take effect in the kernel.")?>
    </div>
    <form action="firewall_mac_filter.php" method="post" style="margin:0; display:flex; gap:6px;">
        <button type="submit" name="apply" class="btn btn-success btn-sm no-confirm"><i class="fa fa-check"></i> <?=gettext("Apply Changes")?></button>
        <button type="submit" name="cancel_changes" class="btn btn-default btn-sm no-confirm"><i class="fa fa-undo"></i> <?=gettext("Cancel")?></button>
    </form>
</div>
<?php endif;

$iflist = array('any' => 'Any');
$real_to_friendly = array();
foreach (get_configured_interface_with_descr() as $ifent => $ifdesc) {
    $iflist[$ifent] = $ifdesc;
    $real_if = get_real_interface($ifent);
    if (!empty($real_if)) {
        $real_to_friendly[$real_if] = $ifdesc;
    }
}

$dhcp_leases = array();
$mac_to_name = array();
if (isset($config['dhcpd']) && is_array($config['dhcpd'])) {
    foreach ($config['dhcpd'] as $ifname => $dhcpcfg) {
        if (isset($dhcpcfg['staticmap']) && is_array($dhcpcfg['staticmap'])) {
            $if_label = $iflist[$ifname] ?? strtoupper($ifname);
            foreach ($dhcpcfg['staticmap'] as $map) {
                $norm = normalize_mac_address($map['mac'] ?? '');
                if (!$norm) continue;
                $host = trim($map['hostname'] ?? '');
                $desc = trim($map['descr'] ?? '');
                $ip = trim($map['ipaddr'] ?? '');
                $label_parts = array();
                if ($host !== '') $label_parts[] = $host;
                if ($desc !== '' && $desc !== $host) $label_parts[] = "({$desc})";
                $name_str = !empty($label_parts) ? implode(' ', $label_parts) : 'Unnamed';
                $ip_str = ($ip !== '') ? " - {$ip}" : '';
                $display = "{$name_str} [{$norm}]{$ip_str} ({$if_label})";
                $fill_descr = ($desc !== '') ? $desc : $host;
                if ($fill_descr !== '' && !isset($mac_to_name[$norm])) {
                    $mac_to_name[$norm] = $fill_descr;
                }
                $dhcp_leases[] = array(
                    'mac' => $norm,
                    'descr' => $fill_descr,
                    'display' => $display,
                    'search' => strtolower($display)
                );
            }
        }
    }
}
usort($dhcp_leases, function($a, $b) {
    return strcasecmp($a['display'], $b['display']);
});

$arp_entries = array();
$arp_raw = array();
exec("/usr/sbin/arp -an 2>/dev/null", $arp_raw);
foreach ($arp_raw as $line) {
    if (preg_match('/\(([^)]+)\)\s+at\s+([0-9a-fA-F:]{17})\s+on\s+(\S+)/', $line, $m)) {
        $ip = $m[1];
        $norm = normalize_mac_address($m[2]);
        $real_if = $m[3];
        if (!$norm || $norm === 'ff:ff:ff:ff:ff:ff') continue;
        $if_label = $real_to_friendly[$real_if] ?? $real_if;
        $known_name = $mac_to_name[$norm] ?? '';
        $name_prefix = ($known_name !== '') ? "{$known_name} " : '';
        $display = "{$name_prefix}[{$norm}] - {$ip} ({$if_label})";
        $fill_descr = ($known_name !== '') ? $known_name : $ip;
        $arp_entries[] = array(
            'mac' => $norm,
            'descr' => $fill_descr,
            'display' => $display,
            'search' => strtolower($display)
        );
    }
}
usort($arp_entries, function($a, $b) {
    return strcasecmp($a['display'], $b['display']);
});
?>

<style>
#mac_rule_form .panel-body {
    overflow: visible !important;
}
.combo-wrap {
    position: relative;
}
.combo-input {
    padding-right: 48px !important;
    background-image: url("data:image/svg+xml;charset=utf-8,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 12 12'%3E%3Cpath fill='%23555555' d='M2 4l4 4 4-4z'/%3E%3C/svg%3E");
    background-repeat: no-repeat;
    background-position: right 10px center;
    background-size: 12px 12px;
}
.combo-clear-btn {
    position: absolute;
    right: 26px;
    top: 50%;
    transform: translateY(-50%);
    color: #999;
    font-size: 14px;
    line-height: 1;
    cursor: pointer;
    display: none;
    user-select: none;
    z-index: 5;
    padding: 2px;
}
.combo-clear-btn:hover {
    color: #555;
}
.combo-dropdown-list {
    position: fixed;
    z-index: 9999;
    max-height: 280px;
    overflow-y: auto;
    background: #fff;
    border: 1px solid #ccc;
    border-radius: 4px;
    box-shadow: 0 6px 16px rgba(0,0,0,0.22);
    display: none;
}
.combo-dropdown-item {
    padding: 6px 12px;
    cursor: pointer;
    font-size: 13px;
    color: #333;
    border-bottom: 1px solid #f2f2f2;
}
.combo-dropdown-item:hover, .combo-dropdown-item.active {
    background-color: #337ab7;
    color: #fff;
}
.combo-dropdown-empty {
    padding: 8px 12px;
    color: #888;
    font-size: 13px;
    font-style: italic;
}
.mac-action-btn {
    min-width: 135px;
    text-align: center;
}
#mac_rules_tbody tr[data-rule-idx] {
    cursor: move;
}
.mac-drag-handle {
    color: #999;
    cursor: move;
    width: 24px;
    text-align: center;
}
.ui-sortable-helper {
    background: #fcf8e3 !important;
    box-shadow: 0 3px 10px rgba(0,0,0,0.18);
}
</style>

<form action="firewall_mac_filter.php" method="post" class="form-horizontal" id="mac_rule_form">
    <div class="panel panel-default" style="overflow: visible;">
        <div class="panel-heading"><h2 class="panel-title"><?=($edit_id !== null) ? "Edit MAC Rule" : "Add MAC Filter Rule"?></h2></div>
        <div class="panel-body">
            <?php if ($edit_id !== null): ?>
                <input type="hidden" name="id" value="<?=htmlspecialchars(strval($edit_id))?>">
            <?php endif; ?>

            <div class="form-group">
                <label class="col-sm-2 control-label">Disabled</label>
                <div class="col-sm-10 checkbox">
                    <label><input type="checkbox" name="disabled" <?=(($cur['disabled'] ?? 'no') === 'yes') ? 'checked' : ''?>> Disable this rule</label>
                </div>
            </div>

            <div class="form-group">
                <label class="col-sm-2 control-label">MAC Address</label>
                <div class="col-sm-6">
                    <input type="text" class="form-control" name="mac" id="mac_input" placeholder="хх:хх:хх:хх:хх:хх" value="<?=htmlspecialchars($cur['mac'] ?? '')?>" required>
                </div>
            </div>

            <div class="form-group">
                <label class="col-sm-2 control-label">Block Type</label>
                <div class="col-sm-6">
                    <select class="form-control" name="type" id="block_type" onchange="togglePortFields()">
                        <option value="ipv6" <?=(($cur['type'] ?? 'ipv6') === 'ipv6') ? 'selected' : ''?>>IPv6 (0x86dd)</option>
                        <option value="ipv4" <?=(($cur['type'] ?? '') === 'ipv4') ? 'selected' : ''?>>IPv4 (0x0800)</option>
                        <option value="all"  <?=(($cur['type'] ?? '') === 'all')  ? 'selected' : ''?>>Full L2 Ban (ARP + IPv4 + IPv6)</option>
                        <option value="port" <?=(($cur['type'] ?? '') === 'port') ? 'selected' : ''?>>Specific Port (TCP/UDP)</option>
                    </select>
                </div>
            </div>

            <div class="form-group" id="port_row" style="display: <?=(($cur['type'] ?? '') === 'port') ? 'block' : 'none'?>;">
                <label class="col-sm-2 control-label">Proto / Family / Port</label>
                <div class="col-sm-2">
                    <select class="form-control" name="proto">
                        <option value="both" <?=(($cur['proto'] ?? 'both') === 'both') ? 'selected' : ''?>>TCP + UDP</option>
                        <option value="tcp"  <?=(($cur['proto'] ?? '') === 'tcp') ? 'selected' : ''?>>TCP</option>
                        <option value="udp"  <?=(($cur['proto'] ?? '') === 'udp') ? 'selected' : ''?>>UDP</option>
                    </select>
                </div>
                <div class="col-sm-2">
                    <select class="form-control" name="ipver">
                        <option value="both" <?=(($cur['ipver'] ?? 'both') === 'both') ? 'selected' : ''?>>IPv4 + IPv6</option>
                        <option value="ipv4" <?=(($cur['ipver'] ?? '') === 'ipv4') ? 'selected' : ''?>>IPv4</option>
                        <option value="ipv6" <?=(($cur['ipver'] ?? '') === 'ipv6') ? 'selected' : ''?>>IPv6</option>
                    </select>
                </div>
                <div class="col-sm-2">
                    <input type="number" class="form-control" name="port" min="1" max="65535" placeholder="1-65535" value="<?=htmlspecialchars($cur['port'] ?? '')?>">
                </div>
            </div>

            <div class="form-group">
                <label class="col-sm-2 control-label">Interface</label>
                <div class="col-sm-6">
                    <select class="form-control" name="interface">
                        <?php foreach ($iflist as $k => $v): ?>
                            <option value="<?=htmlspecialchars($k)?>" <?=(($cur['interface'] ?? 'any') === $k) ? 'selected' : ''?>><?=htmlspecialchars($v)?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>

            <div class="form-group">
                <label class="col-sm-2 control-label">Description</label>
                <div class="col-sm-6">
                    <input type="text" class="form-control" name="descr" id="descr_input" placeholder="A description for administrative reference..." value="<?=htmlspecialchars($cur['descr'] ?? '')?>">
                </div>
            </div>

            <?php if (!empty($dhcp_leases)): ?>
            <div class="form-group">
                <label class="col-sm-2 control-label">DHCP Static Mappings</label>
                <div class="col-sm-6">
                    <div class="combo-wrap" id="dhcp_combo">
                        <input type="text" id="dhcp_search" class="form-control combo-input" placeholder="Select or type to filter DHCP static mappings..." autocomplete="off">
                        <span id="dhcp_clear" class="combo-clear-btn" title="Clear filter"><i class="fa fa-times-circle"></i></span>
                    </div>
                </div>
            </div>
            <?php endif; ?>

            <?php if (!empty($arp_entries)): ?>
            <div class="form-group">
                <label class="col-sm-2 control-label">ARP Table</label>
                <div class="col-sm-6">
                    <div class="combo-wrap" id="arp_combo">
                        <input type="text" id="arp_search" class="form-control combo-input" placeholder="Select or type to filter active ARP table..." autocomplete="off">
                        <span id="arp_clear" class="combo-clear-btn" title="Clear filter"><i class="fa fa-times-circle"></i></span>
                    </div>
                </div>
            </div>
            <?php endif; ?>

            <div class="form-group">
                <div class="col-sm-offset-2 col-sm-10">
                    <button type="submit" name="add_rule" class="btn btn-primary no-confirm mac-action-btn"><?=($edit_id !== null) ? "Update" : "Add"?></button>
                    <?php if ($edit_id !== null): ?>
                        <a href="firewall_mac_filter.php<?=($dirty ? '?dirty=1' : '')?>" class="btn btn-warning mac-action-btn">Cancel</a>
                    <?php else: ?>
                        <button type="button" id="btn_cancel_form" class="btn btn-warning mac-action-btn" disabled>Cancel</button>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
</form>

<form action="firewall_mac_filter.php" method="post" id="reorder_form" style="display:none;">
    <input type="hidden" name="reorder_rules" value="1">
    <input type="hidden" name="new_order" id="new_order_input" value="">
</form>

<div class="panel panel-default">
    <div class="panel-heading"><h2 class="panel-title">Configured MAC Filter Rules</h2></div>
    <div class="panel-body table-responsive">
        <table class="table table-striped table-hover table-condensed">
            <thead>
                <tr>
                    <th style="width: 24px;"></th>
                    <th style="width: 24px;"><input type="checkbox" id="select_all_rules" title="Select all"></th>
                    <th>Status</th>
                    <th>MAC Address</th>
                    <th>Block Type</th>
                    <th>Interface</th>
                    <th>Description</th>
                    <th style="width: 90px;">Actions</th>
                </tr>
            </thead>
            <tbody id="mac_rules_tbody">
            <?php if (empty($a_rules)): ?>
                <tr><td colspan="8" class="text-center text-muted">No MAC filter rules configured yet.</td></tr>
            <?php else: ?>
                <?php foreach ($a_rules as $idx => $r): ?>
                <tr data-rule-idx="<?=$idx?>" class="<?=($edit_id === $idx) ? 'info' : ((($r['disabled'] ?? 'no') === 'yes') ? 'text-muted' : '')?>">
                    <td class="mac-drag-handle" title="Drag to reorder"><i class="fa fa-arrows-v"></i></td>
                    <td><input type="checkbox" class="rule-select-cb" value="<?=$idx?>"></td>
                    <td>
                        <a href="?act=toggle&id=<?=$idx?>" title="Toggle Enable/Disable">
                            <?php if (($r['disabled'] ?? 'no') === 'yes'): ?>
                                <i class="fa fa-ban text-danger"></i> Disabled
                            <?php else: ?>
                                <i class="fa fa-check text-success"></i> Active
                            <?php endif; ?>
                        </a>
                    </td>
                    <td><code><?=htmlspecialchars($r['mac'])?></code></td>
                    <td>
                        <?php
                        if ($r['type'] === 'ipv6') echo "IPv6";
                        elseif ($r['type'] === 'ipv4') echo "IPv4";
                        elseif ($r['type'] === 'all') echo "Full L2 Ban";
                        elseif ($r['type'] === 'port') { $p = (($r['proto'] ?? 'udp') === 'both') ? 'TCP+UDP' : strtoupper(htmlspecialchars($r['proto'])); $v = ($r['ipver'] ?? 'both'); $vl = ($v === 'ipv4') ? ' IPv4' : (($v === 'ipv6') ? ' IPv6' : ' IPv4+IPv6'); echo $p . "/" . intval($r['port']) . $vl; }
                        ?>
                    </td>
                    <td><?=htmlspecialchars($iflist[$r['interface']] ?? $r['interface'])?></td>
                    <td><?=htmlspecialchars($r['descr'] ?? '')?></td>
                    <td style="white-space: nowrap;">
                        <a href="?act=edit&id=<?=$idx?><?=($dirty ? '&dirty=1' : '')?>" class="btn btn-xs btn-info" title="Edit"><i class="fa fa-pencil"></i></a>
                        <a href="?act=dup&id=<?=$idx?><?=($dirty ? '&dirty=1' : '')?>" class="btn btn-xs btn-primary" title="Duplicate"><i class="fa fa-clone"></i></a>
                        <a href="?act=del&id=<?=$idx?>" class="btn btn-xs btn-danger mac-del-link" title="Delete"><i class="fa fa-trash"></i></a>
                    </td>
                </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<div style="margin-bottom: 20px; display: flex; flex-wrap: wrap; gap: 8px; align-items: center;">
    <form action="firewall_mac_filter.php" method="post" style="margin:0;">
        <button type="submit" name="force_reload" class="btn btn-success no-confirm mac-action-btn"><i class="fa fa-refresh"></i> Force Reload</button>
    </form>
    <a href="?act=export" class="btn btn-info mac-action-btn"><i class="fa fa-download"></i> Export JSON</a>
    <button type="button" class="btn btn-warning mac-action-btn" onclick="toggleImportBox()"><i class="fa fa-upload"></i> Import JSON</button>
    <button type="button" class="btn btn-primary no-confirm mac-action-btn" id="btn_toggle_selected" disabled><i class="fa fa-ban"></i> Toggle</button>
    <button type="button" class="btn btn-danger no-confirm mac-action-btn" id="btn_delete_selected" disabled><i class="fa fa-trash"></i> Delete</button>
    <form action="firewall_mac_filter.php" method="post" id="bulk_action_form" style="display:none;">
        <input type="hidden" name="bulk_action" id="bulk_action_name" value="">
        <div id="bulk_action_inputs"></div>
    </form>
    <form action="firewall_mac_filter.php" method="post" style="margin:0;">
        <button type="submit" name="reset_all" class="btn btn-danger no-confirm mac-action-btn" id="btn_reset_all"><i class="fa fa-eraser"></i> Reset</button>
    </form>
</div>

<div id="import_panel" class="panel panel-warning" style="display:none; margin-bottom: 20px;">
    <div class="panel-heading"><h3 class="panel-title">Import MAC Filter Rules (JSON)</h3></div>
    <div class="panel-body">
        <form action="firewall_mac_filter.php" method="post" enctype="multipart/form-data" class="form-inline">
            <div class="form-group" style="margin-right: 12px;">
                <input type="file" name="import_file" accept=".json,application/json" class="form-control" required>
            </div>
            <div class="form-group" style="margin-right: 12px;">
                <select name="import_mode" class="form-control">
                    <option value="merge">Merge (add new, skip duplicates)</option>
                    <option value="replace">Replace (overwrite existing list)</option>
                </select>
            </div>
            <button type="submit" name="import_rules" class="btn btn-primary no-confirm"><i class="fa fa-check"></i> Upload &amp; Import</button>
            <button type="button" class="btn btn-default" onclick="toggleImportBox()">Cancel</button>
        </form>
    </div>
</div>

<div class="panel panel-default">
    <div class="panel-heading" style="display:flex; justify-content:space-between; align-items:center; cursor:pointer;" onclick="if(event.target.tagName !== 'INPUT' && event.target.tagName !== 'LABEL') toggleCountersPanel()">
        <h2 class="panel-title"><i class="fa fa-chevron-right" id="counters_chevron" style="margin-right:6px;"></i>Live Kernel Counters</h2>
        <label style="margin:0; font-weight:normal; font-size:12px; cursor:pointer;" onclick="event.stopPropagation();">
            <input type="checkbox" id="auto_refresh_counters" checked> Auto-refresh (3s)
        </label>
    </div>
    <div class="panel-body" id="counters_panel_body" style="display:none;">
        <div style="font-family: Menlo, Monaco, Consolas, 'Courier New', monospace; font-size: 13px; font-weight: bold; padding: 0 9.5px 6px 9.5px; margin-bottom: 6px; border-bottom: 1px solid #ddd; white-space: pre; overflow-x: auto;"><?=sprintf("%-5s %10s %12s  %s", "Rule", "Packets", "Bytes", "Rule Definition")?></div>
        <pre id="ipfw_counters_pre" style="margin:0; border:none; background:transparent; padding-top:0;"><?=empty($ipfw_out) ? "No active rules in ipfw set 5." : htmlspecialchars(implode("\n", $ipfw_out))?></pre>
    </div>
</div>


<script>
window.confirm = function() { return true; };
window.onbeforeunload = null;

function togglePortFields() {
    var t = document.getElementById('block_type').value;
    document.getElementById('port_row').style.display = (t === 'port') ? 'block' : 'none';
}

function toggleImportBox() {
    var box = document.getElementById('import_panel');
    box.style.display = (box.style.display === 'none') ? 'block' : 'none';
}

function toggleCountersPanel() {
    var body = document.getElementById('counters_panel_body');
    var icon = document.getElementById('counters_chevron');
    if (!body) return;
    var isHidden = (body.style.display === 'none');
    body.style.display = isHidden ? 'block' : 'none';
    if (icon) {
        icon.className = isHidden ? 'fa fa-chevron-down' : 'fa fa-chevron-right';
    }
    try { sessionStorage.setItem('mac_counters_open', isHidden ? '1' : '0'); } catch(e) {}
}

(function() {
    try {
        if (sessionStorage.getItem('mac_counters_open') === '1') {
            var body = document.getElementById('counters_panel_body');
            var icon = document.getElementById('counters_chevron');
            if (body) body.style.display = 'block';
            if (icon) icon.className = 'fa fa-chevron-down';
        }
    } catch(e) {}
})();

(function() {
    function stripPfsenseConfirms() {
        window.confirm = function() { return true; };
        window.onbeforeunload = null;
        if (window.jQuery) {
            jQuery(window).off('beforeunload');
            jQuery(document).off('click', 'a, button, input[type="submit"]');
            jQuery('a.mac-del-link, #btn_reset_all, .no-confirm').off('click');
        }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', stripPfsenseConfirms);
    } else {
        stripPfsenseConfirms();
    }
    setTimeout(stripPfsenseConfirms, 300);

    function initDragSort() {
        if (!window.jQuery || !jQuery.fn.sortable) return;
        var tbody = jQuery('#mac_rules_tbody');
        if (tbody.find('tr[data-rule-idx]').length < 2) return;

        tbody.sortable({
            axis: 'y',
            containment: 'parent',
            cursor: 'move',
            cancel: 'a, button, input, select',
            helper: function(e, tr) {
                var originals = tr.children();
                var helper = tr.clone();
                helper.children().each(function(index) {
                    jQuery(this).width(originals.eq(index).width());
                });
                return helper;
            },
            update: function() {
                var order = [];
                tbody.find('tr[data-rule-idx]').each(function() {
                    order.push(jQuery(this).attr('data-rule-idx'));
                });
                document.getElementById('new_order_input').value = order.join(',');
                document.getElementById('reorder_form').submit();
            }
        });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initDragSort);
    } else {
        initDragSort();
    }

    function initSearchCombo(items, inputId, clearId, otherInputId, emptyMsg) {
        var searchInput = document.getElementById(inputId);
        var clearBtn = document.getElementById(clearId);
        if (!searchInput || !items || items.length === 0) return;

        var dropdown = document.createElement('div');
        dropdown.className = 'combo-dropdown-list';
        document.body.appendChild(dropdown);

        function positionDropdown() {
            var rect = searchInput.getBoundingClientRect();
            dropdown.style.left = rect.left + 'px';
            dropdown.style.width = rect.width + 'px';
            var spaceBelow = window.innerHeight - rect.bottom - 10;
            if (spaceBelow < 160 && rect.top > 200) {
                dropdown.style.top = 'auto';
                dropdown.style.bottom = (window.innerHeight - rect.top) + 'px';
                dropdown.style.maxHeight = Math.min(280, rect.top - 15) + 'px';
            } else {
                dropdown.style.bottom = 'auto';
                dropdown.style.top = rect.bottom + 'px';
                dropdown.style.maxHeight = Math.max(140, Math.min(280, spaceBelow)) + 'px';
            }
        }

        function updateClearBtn() {
            clearBtn.style.display = searchInput.value.length > 0 ? 'block' : 'none';
        }

        function renderList(filterText) {
            var q = (filterText || '').toLowerCase().trim();
            dropdown.innerHTML = '';
            var matches = 0;

            for (var i = 0; i < items.length; i++) {
                if (q === '' || items[i].search.indexOf(q) !== -1) {
                    matches++;
                    var item = document.createElement('div');
                    item.className = 'combo-dropdown-item';
                    item.textContent = items[i].display;
                    item.setAttribute('data-mac', items[i].mac);
                    item.setAttribute('data-descr', items[i].descr);
                    item.setAttribute('data-display', items[i].display);
                    item.addEventListener('mousedown', function(e) {
                        e.preventDefault();
                        document.getElementById('mac_input').value = this.getAttribute('data-mac');
                        document.getElementById('descr_input').value = this.getAttribute('data-descr');
                        document.getElementById('mac_input').dispatchEvent(new Event('input', { bubbles: true }));
                        searchInput.value = this.getAttribute('data-display');
                        updateClearBtn();
                        var otherInput = document.getElementById(otherInputId);
                        if (otherInput) {
                            otherInput.value = '';
                            var otherClear = otherInput.parentNode.querySelector('.combo-clear-btn');
                            if (otherClear) otherClear.style.display = 'none';
                        }
                        dropdown.style.display = 'none';
                    });
                    dropdown.appendChild(item);
                }
            }

            if (matches === 0) {
                var empty = document.createElement('div');
                empty.className = 'combo-dropdown-empty';
                empty.textContent = emptyMsg;
                dropdown.appendChild(empty);
            }
            positionDropdown();
            dropdown.style.display = 'block';
        }

        searchInput.addEventListener('focus', function() {
            renderList(this.value);
        });

        searchInput.addEventListener('input', function() {
            updateClearBtn();
            renderList(this.value);
        });

        clearBtn.addEventListener('click', function(e) {
            e.stopPropagation();
            searchInput.value = '';
            updateClearBtn();
            renderList('');
            searchInput.focus();
        });

        window.addEventListener('scroll', function() {
            if (dropdown.style.display === 'block') positionDropdown();
        }, true);

        window.addEventListener('resize', function() {
            if (dropdown.style.display === 'block') positionDropdown();
        });

        document.addEventListener('click', function(e) {
            if (e.target !== searchInput && e.target !== clearBtn && !dropdown.contains(e.target)) {
                dropdown.style.display = 'none';
            }
        });
    }

    var dhcpLeases = <?=json_encode($dhcp_leases, JSON_UNESCAPED_UNICODE)?>;
    var arpEntries = <?=json_encode($arp_entries, JSON_UNESCAPED_UNICODE)?>;

    initSearchCombo(dhcpLeases, 'dhcp_search', 'dhcp_clear', 'arp_search', 'No matching DHCP static mappings found');
    initSearchCombo(arpEntries, 'arp_search', 'arp_clear', 'dhcp_search', 'No matching ARP entries found');
})();
    setInterval(function() {
        var cb = document.getElementById('auto_refresh_counters');
        var pre = document.getElementById('ipfw_counters_pre');
        var body = document.getElementById('counters_panel_body');
        if (!cb || !cb.checked || !pre || !body || body.style.display === 'none' || document.hidden) return;
        fetch('firewall_mac_filter.php?act=counters', { credentials: 'same-origin' })
            .then(function(r) { return r.ok ? r.text() : null; })
            .then(function(txt) {
                if (txt !== null && pre.textContent !== txt) {
                    pre.textContent = txt;
                }
            })
            .catch(function() {});
    }, 3000);


    (function() {
        var selAll = document.getElementById('select_all_rules');
        var btnDelSel = document.getElementById('btn_delete_selected');
        var btnTogSel = document.getElementById('btn_toggle_selected');

        function updateBulkBtns() {
            var checked = document.querySelectorAll('.rule-select-cb:checked');
            var none = (checked.length === 0);
            if (btnDelSel) btnDelSel.disabled = none;
            if (btnTogSel) btnTogSel.disabled = none;
            if (selAll) {
                var all = document.querySelectorAll('.rule-select-cb');
                selAll.checked = (all.length > 0 && checked.length === all.length);
            }
        }

        function submitBulk(actionName) {
            var form = document.getElementById('bulk_action_form');
            var actInp = document.getElementById('bulk_action_name');
            var box = document.getElementById('bulk_action_inputs');
            if (!form || !actInp || !box) return;
            actInp.name = actionName;
            actInp.value = '1';
            box.innerHTML = '';
            document.querySelectorAll('.rule-select-cb:checked').forEach(function(cb) {
                var inp = document.createElement('input');
                inp.type = 'hidden'; inp.name = 'rule_ids[]'; inp.value = cb.value;
                box.appendChild(inp);
            });
            form.submit();
        }

        if (selAll) {
            selAll.addEventListener('change', function() {
                document.querySelectorAll('.rule-select-cb').forEach(function(cb) { cb.checked = selAll.checked; });
                updateBulkBtns();
            });
        }
        document.querySelectorAll('.rule-select-cb').forEach(function(cb) {
            cb.addEventListener('change', updateBulkBtns);
        });
        if (btnDelSel) {
            btnDelSel.addEventListener('click', function() { submitBulk('delete_selected'); });
        }
        if (btnTogSel) {
            btnTogSel.addEventListener('click', function() { submitBulk('toggle_selected'); });
        }
    })();

    (function() {
        var form = document.getElementById('mac_rule_form');
        var btnCancel = document.getElementById('btn_cancel_form');
        if (!form || !btnCancel) return;

        function checkFormDirty() {
            var mac = (document.getElementById('mac_input').value || '').trim();
            var descr = (document.getElementById('descr_input').value || '').trim();
            var type = document.getElementById('block_type').value;
            var iface = form.querySelector('[name="interface"]').value;
            var dis = form.querySelector('[name="disabled"]').checked;
            var port = (form.querySelector('[name="port"]').value || '').trim();
            var dhcp = document.getElementById('dhcp_search') ? document.getElementById('dhcp_search').value : '';
            var arp = document.getElementById('arp_search') ? document.getElementById('arp_search').value : '';

            var isModified = (mac !== '' || descr !== '' || type !== 'ipv6' || iface !== 'any' || dis || port !== '' || dhcp !== '' || arp !== '');
            btnCancel.disabled = !isModified;
        }

        form.addEventListener('input', checkFormDirty);
        form.addEventListener('change', checkFormDirty);

        btnCancel.addEventListener('click', function() {
            form.reset();
            document.getElementById('mac_input').value = '';
            document.getElementById('descr_input').value = '';
            document.getElementById('block_type').value = 'ipv6';
            form.querySelector('[name="proto"]').value = 'both';
            form.querySelector('[name="ipver"]').value = 'both';
            form.querySelector('[name="port"]').value = '';
            form.querySelector('[name="interface"]').value = 'any';
            form.querySelector('[name="disabled"]').checked = false;
            togglePortFields();

            ['dhcp_search', 'arp_search'].forEach(function(id) {
                var inp = document.getElementById(id);
                if (inp) {
                    inp.value = '';
                    var clr = inp.parentNode.querySelector('.combo-clear-btn');
                    if (clr) clr.style.display = 'none';
                }
            });
            btnCancel.disabled = true;
        });

        checkFormDirty();
    })();
</script>

<?php include("foot.inc"); ?>
