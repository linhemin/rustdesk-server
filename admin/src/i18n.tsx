import { createContext, useContext } from 'react';

export type Language = 'zh' | 'en';
const labels = {
  console: ['管理控制台', 'Admin console'], overview: ['总览', 'Overview'], users: ['用户管理', 'Users'],
  devices: ['设备管理', 'Devices'], remarks: ['备注同步', 'Remarks'], settings: ['服务器设置', 'Settings'],
  overviewDesc: ['掌握服务器运行状况，集中管理远程访问。', 'Monitor your server and manage remote access in one place.'],
  usersDesc: ['管理账号、角色与访问权限。', 'Manage accounts, roles, and access permissions.'],
  devicesDesc: ['查看设备在线状态与账号归属。', 'Monitor device availability and account ownership.'],
  remarksDesc: ['管理用户的设备别名与同步备注。', 'Manage device aliases and notes synced to each user.'],
  settingsDesc: ['配置访问策略与管理员账号安全。', 'Configure access policies and administrator security.'],
  login: ['登录控制台', 'Sign in'], loginDesc: ['使用管理员账号安全登录服务器。', 'Sign in with your server administrator account.'],
  username: ['用户名', 'Username'], password: ['密码', 'Password'], adminRequired: ['需要管理员账号', 'Administrator account required'],
  logout: ['退出登录', 'Sign out'], refresh: ['刷新', 'Refresh'], search: ['搜索', 'Search'], save: ['保存更改', 'Save changes'],
  cancel: ['取消', 'Cancel'], edit: ['编辑', 'Edit'], remove: ['删除', 'Delete'], confirmDelete: ['确认删除？此操作不可撤销。', 'Delete this item? This cannot be undone.'],
  saved: ['更改已保存', 'Changes saved'], deleted: ['已删除', 'Deleted'], actions: ['操作', 'Actions'],
  totalUsers: ['用户总数', 'Total users'], onlineDevices: ['在线设备', 'Online devices'], boundDevices: ['已绑定设备', 'Bound devices'],
  sessions: ['活跃会话', 'Active sessions'], enabled: ['已启用', 'Enabled'], disabled: ['已禁用', 'Disabled'],
  totalDevices: ['设备总数', 'Total devices'], serverInfo: ['服务器信息', 'Server information'], publicKey: ['服务器公钥', 'Server public key'],
  rdvPort: ['ID 服务端口', 'Rendezvous port'], apiPort: ['API 服务端口', 'API port'], accessPolicy: ['访问策略', 'Access policies'],
  requireLogin: ['连接前必须登录', 'Require sign-in before connecting'], allowRegistration: ['允许新用户注册', 'Allow new user registration'],
  passwordless: ['同账号免密连接', 'Same-account passwordless access'],
  requireLoginHelp: ['仅允许已登录的用户发起连接。', 'Only signed-in users can initiate connections.'],
  allowRegistrationHelp: ['允许客户端自行创建账号。', 'Allow users to create accounts from their clients.'],
  passwordlessHelp: ['同一账号下的设备可免密连接。', 'Allow passwordless connections between devices on the same account.'],
  recentActivity: ['最近活动', 'Recent activity'], time: ['时间', 'Time'], kind: ['类型', 'Type'], action: ['行为', 'Action'],
  newUser: ['新建用户', 'Create user'], displayName: ['显示名称', 'Display name'], email: ['邮箱', 'Email'],
  role: ['角色', 'Role'], admin: ['管理员', 'Administrator'], member: ['普通用户', 'Member'], status: ['状态', 'Status'],
  note: ['备注', 'Note'], owner: ['所属用户', 'Owner'], unbound: ['未绑定', 'Unbound'], alias: ['别名', 'Alias'],
  device: ['设备', 'Device'], platform: ['系统 / 版本', 'Platform / version'], online: ['在线', 'Online'], offline: ['离线', 'Offline'],
  lastSeen: ['最后在线', 'Last seen'], newRemark: ['新建备注', 'Create remark'], updated: ['更新时间', 'Updated'],
  siteTitle: ['站点名称', 'Site title'], accountSecurity: ['账号安全', 'Account security'], currentPassword: ['当前密码', 'Current password'],
  newPassword: ['新密码', 'New password'], confirmPassword: ['确认新密码', 'Confirm new password'],
  changePassword: ['修改密码', 'Change password'], passwordMismatch: ['两次输入的密码不一致', 'The passwords do not match'],
  optionalPassword: ['留空则保留当前密码', 'Leave empty to keep the current password'],
  required: ['此项为必填项', 'This field is required'], minPassword: ['密码至少为 6 个字符', 'Use at least 6 characters'],
  live: ['实时同步正常', 'Live sync connected'], connecting: ['正在连接同步', 'Connecting to live sync'], syncOffline: ['同步断开，正在重连', 'Sync offline, reconnecting'],
  retry: ['重试', 'Retry'], loadError: ['无法加载数据', 'Unable to load data'],
  noData: ['暂无数据', 'No data yet'], noResults: ['没有匹配结果', 'No matching results'],
  securityDesc: ['管理员操作仅对当前服务器生效。', 'Administrator actions apply to this server only.'],
  theme: ['切换明暗主题', 'Toggle color theme'], language: ['切换语言', 'Change language'], menu: ['展开导航', 'Open navigation'],
  dirtySettings: ['服务器设置已更新；未保存的编辑已保留。刷新将加载服务器版本。', 'Settings changed on the server. Your unsaved edits are preserved; refresh to load the server version.'],
} as const;
export type Label = keyof typeof labels;
export const I18nContext = createContext<Language>('zh');
export function useT() {
  const language = useContext(I18nContext);
  return (key: Label) => labels[key][language === 'zh' ? 0 : 1];
}
export const formatTime = (seconds: number) => seconds ? new Date(seconds * 1000).toLocaleString() : '—';
