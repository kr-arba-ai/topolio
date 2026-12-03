/** Colour of each packet kind in the event list and the animation. */
const KIND_COLORS: Record<string, string> = {
  ARP: '#d97706',
  ICMP: '#2563eb',
  DHCP: '#059669',
  STP: '#9333ea',
  LACP: '#0891b2',
  HSRP: '#db2777',
  DNS: '#7c3aed',
  TCP: '#475569',
  HTTP: '#ea580c',
  NTP: '#0d9488',
  OSPF: '#16a34a',
  RIP: '#ca8a04',
  GRE: '#0284c7',
  ESP: '#4f46e5',
  ISAKMP: '#a21caf',
  TELNET: '#b45309',
  SSH: '#15803d',
  SNMP: '#be185d',
  SYSLOG: '#57534e',
  FIREWALL: '#b91c1c',
  DROP: '#dc2626',
};

export function kindColor(kind: string): string {
  return KIND_COLORS[kind] ?? '#64748b';
}

/** Simulated clock in seconds, like "0.400". */
export function formatTime(ms: number): string {
  return (ms / 1000).toFixed(3);
}
