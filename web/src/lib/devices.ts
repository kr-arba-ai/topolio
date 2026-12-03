import type { DeviceKind } from '../api/protocol';

/** How each device type looks and is described in the editor. */
export const DEVICE_INFO: Record<DeviceKind, { icon: string; label: string; title: string }> = {
  router: { icon: 'router', label: '라우터', title: '라우터 NR-1000 (기가비트 이더넷 3포트)' },
  firewall: {
    icon: 'security',
    label: '방화벽',
    title: '방화벽 NF-5500 (기가비트 8포트, nameif·security-level·상태 추적·object NAT·ACL·DHCP)',
  },
  l3_switch: {
    icon: 'lan',
    label: 'L3 스위치',
    title: 'L3 스위치 NS-3600 (패스트 이더넷 24포트 + 기가비트 2포트, SVI·ip routing·HSRP·LACP)',
  },
  switch: { icon: 'device_hub', label: 'L2 스위치', title: 'L2 스위치 NS-2400 (패스트 이더넷 24포트 + 기가비트 2포트, VLAN·STP·LACP)' },
  pc: { icon: 'desktop_windows', label: 'PC', title: 'PC (패스트 이더넷 1포트, 명령 프롬프트·웹 브라우저)' },
  server: { icon: 'dns', label: '서버', title: '서버 SV-100 (DNS·DHCP·웹(HTTP)·NTP·Syslog 서비스)' },
};

/** PCs and servers: IP settings, command prompt and web browser instead of IOS. */
export function isHost(kind: DeviceKind): boolean {
  return kind === 'pc' || kind === 'server';
}

export const DEVICE_KINDS = Object.keys(DEVICE_INFO) as DeviceKind[];

export function isDeviceKind(value: string): value is DeviceKind {
  return value in DEVICE_INFO;
}

/** The mask a host gets by default for an address (A: /8, B: /16, C: /24). */
export function classfulMask(ip: string): string {
  const first = Number(ip.split('.')[0]);
  if (!Number.isInteger(first)) return '';
  if (first < 128) return '255.0.0.0';
  if (first < 192) return '255.255.0.0';
  if (first < 224) return '255.255.255.0';
  return '';
}
