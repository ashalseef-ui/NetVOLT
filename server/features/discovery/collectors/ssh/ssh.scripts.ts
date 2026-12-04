import {
  AssetInterface,
  EndpointArtifact,
  EndpointConnection,
  HardwareComponent,
  IpRouteEntry,
  SoftwareItem,
  VlanDefinition,
} from "../../../../core/types/domain.js";

export interface EndpointAuditResult {
  success: boolean;
  error?: string;
  sshHostKey?: string;
  sshHostKeyStatus?: "first_seen" | "verified" | "mismatch";
  osFamily?: string;
  osVersion?: string;
  kernelVersion?: string;
  architecture?: string;
  firmwareVersion?: string;
  domainWorkgroup?: string;
  uptime?: string;
  hostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>;
  software: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">>;
  connections?: Array<Omit<EndpointConnection, "id" | "asset_id" | "last_seen">>;
  artifacts?: Array<Omit<EndpointArtifact, "id" | "asset_id" | "last_seen">>;
  interfaces?: Array<Omit<AssetInterface, "id" | "asset_id" | "last_seen">>;
  ipRoutes?: Array<Omit<IpRouteEntry, "id" | "asset_id" | "stale" | "last_seen">>;
  arpTable?: Array<{ ip_address: string; mac_address: string; interface_name: string }>;
  vlans?: Array<Omit<VlanDefinition, "id" | "asset_id" | "last_seen">>;
}

export const LINUX_AUDIT_CMD = [
  "export HISTFILE=/dev/null HISTSIZE=0 2>/dev/null || true",
  "echo '===HOSTNAME==='; hostname -f 2>/dev/null || hostname 2>/dev/null || true",
  "echo '===OS==='; cat /etc/os-release 2>/dev/null | grep -E '^(NAME|PRETTY_NAME|VERSION_ID)=' || uname -a",
  "echo '===KERNEL==='; uname -r 2>/dev/null || true; uname -m 2>/dev/null || true; (uptime -p 2>/dev/null || uptime 2>/dev/null || true)",
  "echo '===DMI==='; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name /sys/class/dmi/id/product_serial /sys/class/dmi/id/bios_version /sys/class/dmi/id/board_vendor /sys/class/dmi/id/board_name 2>/dev/null || true",
  "echo '===CPU==='; grep -m1 'model name' /proc/cpuinfo 2>/dev/null || sysctl -n machdep.cpu.brand_string 2>/dev/null || true; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || true; (lscpu 2>/dev/null | grep -E '^(Vendor ID|Model name|Socket\\(s\\)|Core\\(s\\) per socket|Thread\\(s\\) per core|CPU max MHz|CPU MHz|L3 cache):' || true)",
  "echo '===MEM==='; free -b 2>/dev/null || sysctl -n hw.memsize 2>/dev/null || true",
  "echo '===MEM_SLOTS==='; sudo -n dmidecode -t memory 2>/dev/null | head -n 140 || true",
  "echo '===DISK==='; (df -B1 -P -T -x tmpfs -x devtmpfs -x squashfs 2>/dev/null || df -B1 -P -x tmpfs -x devtmpfs 2>/dev/null) | tail -n +2 || true",
  "echo '===BLKDEV==='; lsblk -b -dn -o NAME,SIZE,TRAN,ROTA,SERIAL,MODEL 2>/dev/null || true",
  "echo '===GPU==='; lspci 2>/dev/null | grep -iE 'vga|3d|display' | head -n 8 || true",
  "echo '===NIC==='; for d in /sys/class/net/*; do n=$(basename \"$d\"); [ \"$n\" = \"lo\" ] && continue; m=$(basename \"$(readlink $d/master 2>/dev/null)\" 2>/dev/null); echo \"$n|$(cat $d/address 2>/dev/null)|$(cat $d/operstate 2>/dev/null)|$(cat $d/speed 2>/dev/null)|$(cat $d/ifindex 2>/dev/null)|$(cat $d/mtu 2>/dev/null)|$(cat $d/duplex 2>/dev/null)|$(cat $d/carrier 2>/dev/null)|$(cat $d/statistics/rx_errors 2>/dev/null)|$(cat $d/statistics/tx_errors 2>/dev/null)|$(cat $d/statistics/rx_dropped 2>/dev/null)|$(cat $d/statistics/tx_dropped 2>/dev/null)|$(cat $d/statistics/rx_bytes 2>/dev/null)|$(cat $d/statistics/tx_bytes 2>/dev/null)|$m\"; done 2>/dev/null || true",
  "echo '===IP4==='; ip -o -4 addr show 2>/dev/null || true",
  "echo '===ROUTE==='; ip -4 route show 2>/dev/null || netstat -rn 2>/dev/null || true",
  "echo '===NEIGH==='; ip -4 neigh show 2>/dev/null || arp -an 2>/dev/null || true",
  "echo '===VLAN==='; (bridge vlan show 2>/dev/null || cat /proc/net/vlan/config 2>/dev/null || true) | head -n 120",
  "echo '===PKG==='; (dpkg-query -W -f='${Package}\\t${Version}\\t${Maintainer}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n' 2>/dev/null || apk info -v 2>/dev/null || true) | head -n 2500",
  "echo '===EXTRA_PKG==='; (snap list 2>/dev/null | tail -n +2 | awk '{print $1\"\\t\"$2\"\\tCanonical Snap\"}'; flatpak list --app --columns=name,version,origin 2>/dev/null) | head -n 400 || true",
  "echo '===SVC==='; systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | head -n 350 || true",
  "echo '===SOCKETS==='; (ss -tunapH 2>/dev/null || ss -tunap 2>/dev/null | tail -n +2 || netstat -tunap 2>/dev/null | tail -n +3 || true) | head -n 200",
  "echo '===TIMERS==='; (systemctl list-timers --all --no-pager --no-legend 2>/dev/null | head -n 40; for f in /etc/cron.d/* /etc/cron.daily/* /etc/cron.hourly/*; do [ -e \"$f\" ] && echo \"CRON|$f\"; done 2>/dev/null) || true",
  "echo '===POSTURE==='; (who 2>/dev/null | head -n 10 | awk '{print \"USER|\" $1 \"|\" $2 \"|\" $3}'; echo \"FW|$( (sudo -n ufw status 2>/dev/null || firewall-cmd --state 2>/dev/null || echo unavailable) | head -n 1)\"; echo \"MAC|$(getenforce 2>/dev/null || aa-enabled 2>/dev/null || echo unavailable)\"; awk -F: '$3>=1000 && $3<65534 && $7 !~ /(nologin|false)/ {print \"LOCALUSER|\" $1 \"|\" $6 \"|\" $7}' /etc/passwd 2>/dev/null | head -n 30; grep -vE '^(#|$)' /etc/exports 2>/dev/null | head -n 25 | awk '{print \"EXPORT|\" $1 \"|\" $2}') || true",
  "echo '===GHOST==='; for rt in python3 python java node go ruby php docker podman; do p=$(command -v $rt 2>/dev/null); if [ -n \"$p\" ]; then v=$($rt --version 2>&1 | head -n 1); [ -z \"$v\" ] && v=$($rt -version 2>&1 | head -n 1); [ -z \"$v\" ] && v=$($rt version 2>&1 | head -n 1); echo \"RT|$rt|$p|$v\"; fi; done; ps -eo pid,comm,args 2>/dev/null | awk '$3 ~ /^\\/(opt|tmp|home|var\\/tmp|srv)\\//{print \"PROC|\" $1 \"|\" $2 \"|\" $3}' | head -n 40; find /opt /usr/local/bin /srv -maxdepth 2 -type f -executable 2>/dev/null | head -n 50 | while read -r bin; do echo \"BIN|$bin\"; done || true",
].join("; ");
