export interface Settings {
  site_title: string;
  require_login: boolean;
  allow_registration: boolean;
  same_account_passwordless: boolean;
}
export interface User {
  guid: string;
  name: string;
  display_name: string;
  email: string;
  is_admin: boolean;
  status: number;
  note: string;
  device_count: number;
  created_at: number;
}
export interface Device {
  peer_id: string;
  user_guid: string;
  user_name: string;
  device_name: string;
  os: string;
  version: string;
  ip: string;
  alias: string;
  note: string;
  status: number;
  online: boolean;
  last_heartbeat_at: number;
}
export interface Remark {
  user_guid: string;
  user_name: string;
  peer_id: string;
  alias: string;
  note: string;
  updated_at: number;
}
export interface Audit {
  id: number;
  created_at: number;
  kind: string;
  peer_id: string;
  action: string;
  ip: string;
}
export interface Overview {
  admin: User;
  settings: Settings;
  stats: {
    total_users: number;
    active_users: number;
    total_devices: number;
    online_devices: number;
    bound_devices: number;
    active_sessions: number;
  };
  server: { key: string; rendezvous_port: number; api_port: number };
  recent_audits: Audit[];
}
export type Api = <T>(path: string, init?: RequestInit) => Promise<T>;
