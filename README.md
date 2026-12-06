# pfsense-mac-filter
Layer 2 MAC address filtering (ipfw) GUI addon for pfSense with DHCP and ARP search/pick

## Features

- **Native pfSense GUI Integration:** Adds a **Firewall → MAC Filter** menu entry in the pfSense webGUI, storing all rules directly in `/conf/config.xml`.
- **Multiple Block Modes:**
  - **IPv6 Only (`0x86dd`):** Drop all IPv6 traffic for a specific MAC (useful for forcing dual-stack devices onto IPv4 routing/VPN policies).
  - **IPv4 Only (`0x0800`):** Drop all IPv4 traffic while keeping IPv6 active.
  - **Full L2 Ban:** Drop all Ethernet frames (ARP, IPv4, IPv6) for complete network isolation.
  - **Specific Port (`TCP`/`UDP`):** Block traffic to a specific port (e.g., `UDP/53` or `TCP/53` to prevent hardcoded DNS bypass).
- **Interface Scoping:** Apply rules globally across all kernel interfaces (`Any`) or restrict them to a specific physical port or VLAN subinterface.
- **Live DHCP & ARP Search/Pick:** Instantly search and auto-fill MAC addresses and hostnames from your configured **DHCP Static Mappings** or the live **ARP Table**.
- **Safe Workflow & Backup:**
  - Staged **Apply Changes / Cancel** workflow (reverts unapplied edits without losing disabled rules).
  - One-click **Export JSON** and **Import JSON** (`Merge` or `Replace` modes).
  - Live kernel rule counters (`ipfw set 5`) displayed directly on the page.
- **Persistent Across Reboots:** Automatically registers a startup entry in **Services → Shellcmd**.

## Screenshot

![Firewall → MAC Filter GUI](docs/screenshot.png)

> Run the installer in the pfSense shell (**Diagnostics → Command Prompt** or SSH).  
> After installation, reload the webGUI page and open **Firewall → MAC Filter**.

## Install

```sh
curl -sL https://raw.githubusercontent.com/f-link4/pfsense-mac-filter/main/install_mac_filter.sh | sh
```

## Uninstall

```sh
curl -sL https://raw.githubusercontent.com/f-link4/pfsense-mac-filter/main/uninstall_mac_filter.sh | sh
```

## Support

If this project saves you time, consider buying me a cookie:

[![Ko-fi](https://img.shields.io/badge/🍪%20Buy%20me%20a%20Cookie-ffdd00?style=for-the-badge&logoColor=black)](https://ko-fi.com/f_link4)
