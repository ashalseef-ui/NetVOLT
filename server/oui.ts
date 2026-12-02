// Standard IEEE OUI Prefix -> Vendor lookup for discovered MAC addresses
const OUI_MAP: Record<string, string> = {
  "00:00:0C": "Cisco Systems",
  "00:1A:2B": "Ayecom Technology",
  "00:1B:63": "Apple, Inc.",
  "00:1C:42": "Parallels, Inc.",
  "00:1D:D8": "Microsoft Corporation",
  "00:1E:67": "Intel Corporate",
  "00:25:90": "Super Micro Computer",
  "00:50:56": "VMware, Inc.",
  "00:0C:29": "VMware, Inc.",
  "00:05:69": "VMware, Inc.",
  "00:15:5D": "Microsoft Hyper-V",
  "02:42:AC": "Docker Container Virtual NIC",
  "08:00:27": "Oracle VirtualBox",
  "18:E8:29": "Ubiquiti Inc.",
  "24:5A:4C": "Ubiquiti Inc.",
  "42:00:4E": "Google Cloud Virtual NIC",
  "52:54:00": "QEMU / KVM Virtual NIC",
  "60:22:32": "Ubiquiti Inc.",
  "70:69:79": "Synology Incorporated",
  "00:11:32": "Synology Incorporated",
  "74:AC:B9": "Ubiquiti Inc.",
  "78:8A:20": "Ubiquiti Inc.",
  "80:2A:A8": "Ubiquiti Inc.",
  "B4:FB:E4": "Ubiquiti Inc.",
  "B8:27:EB": "Raspberry Pi Foundation",
  "DC:A6:32": "Raspberry Pi Trading Ltd",
  "E4:5F:01": "Raspberry Pi Trading Ltd",
  "D8:3A:DD": "Raspberry Pi Trading Ltd",
  "2C:CF:67": "Raspberry Pi Ltd",
  "00:1E:C9": "Dell Inc.",
  "14:FE:B5": "Dell Inc.",
  "D4:BE:D9": "Dell Inc.",
  "30:05:5C": "Brother / HP Peripheral",
  "3C:D9:2B": "Hewlett Packard",
  "94:57:A5": "Hewlett Packard Enterprise",
  "00:17:A4": "Hewlett Packard",
  "C8:D3:FF": "Hewlett Packard",
  "48:21:0B": "Intel Corporate",
  "AC:E2:D3": "HP Inc.",
  "F4:5C:89": "Apple, Inc.",
  "3C:22:FB": "Apple, Inc.",
  "A4:83:E7": "Apple, Inc.",
  "F0:18:98": "Apple, Inc.",
  "CC:2D:E0": "Routerboard / MikroTik",
  "4C:5E:0C": "Routerboard / MikroTik",
  "D4:CA:6D": "Routerboard / MikroTik",
  "E4:8D:8C": "Routerboard / MikroTik",
  "00:0F:E2": "Hangzhou H3C",
  "00:E0:4C": "Realtek Semiconductor",
  "10:C3:7B": "ASUSTek Computer",
  "50:C7:BF": "TP-Link Technologies",
  "C0:25:E9": "TP-Link Technologies",
  "E8:94:F6": "TP-Link Technologies",
  "20:4E:7F": "Netgear",
  "A0:40:A0": "Netgear",
  "34:97:F6": "ASUSTek Computer",
  "00:1F:C6": "ASUSTek Computer",
  "00:26:B9": "Dell Inc.",
  "00:14:22": "Dell Inc.",
  "00:1A:A0": "Dell Inc.",
  "00:24:E8": "Dell Inc.",
  "00:18:8B": "Dell Inc.",
  "9C:B6:D0": "Rivet Networks",
  "7C:10:C9": "ASUSTek Computer",
  "00:08:9B": "ICP Electronics (QNAP)",
  "24:5E:BE": "QNAP Systems, Inc.",
  "00:04:4B": "NVIDIA Corporation",
  "48:B0:2D": "NVIDIA Corporation",
};

export function lookupMacVendor(mac: string): string {
  if (!mac || mac === "Unknown") return "Unknown";
  const normalized = mac.trim().toUpperCase().replace(/-/g, ":");
  const prefix = normalized.slice(0, 8);
  if (OUI_MAP[prefix]) return OUI_MAP[prefix];

  // Check locally administered bit (second hex char in 2, 6, A, E)
  const secondChar = normalized[1];
  if (secondChar && ["2", "6", "A", "E"].includes(secondChar)) {
    return "Locally Administered / Private MAC";
  }
  return "Unknown Vendor";
}
