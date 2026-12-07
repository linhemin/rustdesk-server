import { useCallback, useEffect, useMemo, useState } from 'react';
import { App as AntApp, Avatar, Badge, Breadcrumb, Button, ConfigProvider, Drawer, Dropdown, Layout, Menu, Select, Space, Tag, Typography, theme } from 'antd';
import { componentLocale } from './locales/antd';
import { direction, languages, localeTag, resolveLanguage } from './lib/i18n';
import { DashboardOutlined, DesktopOutlined, GlobalOutlined, LogoutOutlined, MenuFoldOutlined, MenuOutlined, MoonOutlined, ReloadOutlined, SafetyCertificateOutlined, SettingOutlined, SunOutlined, SyncOutlined, TeamOutlined, UserOutlined } from '@ant-design/icons';
import { I18nContext, useT, type Label, type Language } from './i18n';
import { createApi } from './lib/api';
import { useResource } from './lib/useResource';
import { useLiveSync } from './lib/useLiveSync';
import type { Overview as OverviewData } from './types';
import { Login } from './pages/Login';
import { Overview } from './pages/Overview';
import { Users } from './pages/Users';
import { Devices } from './pages/Devices';
import { Remarks } from './pages/Remarks';
import { Settings } from './pages/Settings';

type Page = 'overview' | 'users' | 'devices' | 'remarks' | 'settings';
const pages: Page[] = ['overview', 'users', 'devices', 'remarks', 'settings'];
function readPage(): Page {
  const hash = location.hash.slice(1) as Page;
  return pages.includes(hash) ? hash : 'overview';
}

export default function App() {
  const [language, setLanguage] = useState<Language>(() => resolveLanguage(localStorage.getItem('hbbs_lang'), navigator.languages));
  const [dark, setDark] = useState(() => localStorage.getItem('hbbs_theme') === 'dark');
  useEffect(() => {
    localStorage.setItem('hbbs_lang', language);
    localStorage.setItem('hbbs_theme', dark ? 'dark' : 'light');
    document.documentElement.lang = localeTag(language);
    document.documentElement.dir = direction(language);
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  }, [language, dark]);
  return <I18nContext.Provider value={language}><ConfigProvider locale={componentLocale(language)} direction={direction(language)} theme={{
    algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
    token: { colorPrimary: '#3064db', borderRadius: 10, fontFamily: "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', sans-serif", colorBgLayout: dark ? '#101722' : '#f4f6fa' },
    components: { Layout: { headerBg: dark ? '#17202e' : '#fff' }, Table: { headerBg: dark ? '#1c293b' : '#f8fafd' } },
  }}><AntApp><Console language={language} setLanguage={setLanguage} dark={dark} setDark={setDark} /></AntApp></ConfigProvider></I18nContext.Provider>;
}

function Console({ language, setLanguage, dark, setDark }: { language: Language; setLanguage: (lang: Language) => void; dark: boolean; setDark: (dark: boolean) => void }) {
  const t = useT();
  const [token, setToken] = useState(() => localStorage.getItem('hbbs_admin_token') || '');
  const [page, setPage] = useState<Page>(readPage);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [revision, setRevision] = useState(0);
  const refresh = useCallback(() => setRevision(value => value + 1), []);
  const signOut = useCallback(() => { localStorage.removeItem('hbbs_admin_token'); setToken(''); }, []);
  const api = useMemo(() => createApi(token, signOut), [token, signOut]);
  const load = useCallback(() => token ? api<OverviewData>('/api/admin/overview') : Promise.resolve(undefined), [api, token]);
  const { data, error, loading } = useResource(load, revision);
  const sync = useLiveSync(token, refresh, signOut);
  useEffect(() => { const handleHash = () => setPage(readPage()); window.addEventListener('hashchange', handleHash); return () => window.removeEventListener('hashchange', handleHash); }, []);
  useEffect(() => { document.title = data?.settings.site_title || 'RustDesk ID Server'; }, [data?.settings.site_title]);
  function navigate(next: string) { location.hash = next; setPage(next as Page); setMobileMenu(false); }
  async function logout() { try { await api('/api/logout', { method: 'POST', body: '{}' }); } finally { signOut(); } }
  const icons = [<DashboardOutlined />, <TeamOutlined />, <DesktopOutlined />, <SyncOutlined />, <SettingOutlined />];
  const menu = <Menu theme="dark" mode="inline" selectedKeys={[page]} items={pages.map((key, index) => ({ key, icon: icons[index], label: t(key) }))} onClick={({ key }) => navigate(key)} />;
  const brand = <div className="brand"><span className="brand-mark">R</span>{!collapsed && <span>RustDesk <small>SERVER</small></span>}</div>;
  const preferences = <Space size={4}>
    <GlobalOutlined /><Select className="language-select" aria-label={t('language')} title={t('language')} value={language} onChange={setLanguage} options={languages} showSearch optionFilterProp="label" popupMatchSelectWidth={220} />
    <Button type="text" aria-label={t('theme')} title={t('theme')} icon={dark ? <SunOutlined /> : <MoonOutlined />} onClick={() => setDark(!dark)} />
  </Space>;
  if (!token) return <><div className="login-preferences">{preferences}</div><Login onLogin={value => { localStorage.setItem('hbbs_admin_token', value); setToken(value); }} /></>;
  return <Layout className="console-layout">
    <Layout.Sider width={232} collapsedWidth={80} collapsed={collapsed} className="desktop-sider" theme="dark">
      {brand}<div className="nav-caption">{!collapsed && t('console')}</div>{menu}
      <div className="sider-footer"><SafetyCertificateOutlined /> {!collapsed && t('selfHosted')}<Button type="text" aria-label={t('menu')} icon={<MenuFoldOutlined rotate={collapsed ? 180 : 0} />} onClick={() => setCollapsed(!collapsed)} /></div>
    </Layout.Sider>
    <Drawer open={mobileMenu} onClose={() => setMobileMenu(false)} placement={direction(language) === 'rtl' ? 'right' : 'left'} width={260} title="RustDesk" className="mobile-drawer">{menu}</Drawer>
    <Layout className="main-layout">
      <Layout.Header className="console-header"><Space><Button className="mobile-menu-button" type="text" aria-label={t('menu')} icon={<MenuOutlined />} onClick={() => setMobileMenu(true)} />
        <Breadcrumb items={[{ title: t('console') }, { title: t(page) }]} /></Space>
        <Space size={16}>{preferences}<span className="header-divider" />
          <Dropdown menu={{ items: [{ key: 'logout', label: t('logout'), icon: <LogoutOutlined />, onClick: () => { void logout().catch(() => {}); } }] }} trigger={['click']}>
            <Button type="text" className="account-button"><Avatar size="small" icon={<UserOutlined />} /><span>{data?.admin.name || t('admin')}</span></Button>
          </Dropdown>
        </Space>
      </Layout.Header>
      <Layout.Content className="console-content">
        <div className="page-heading"><div><Space size={10}><Typography.Title level={2}>{t(page)}</Typography.Title><Tag className="server-tag">hbbs</Tag></Space><p>{t(`${page}Desc` as Label)}</p></div>
          <Button icon={<ReloadOutlined spin={loading} />} onClick={refresh}>{t('refresh')}</Button></div>
        {page === 'overview' && <Overview data={data} error={error} reload={refresh} />}
        {page === 'users' && <Users api={api} revision={revision} />}
        {page === 'devices' && <Devices api={api} revision={revision} />}
        {page === 'remarks' && <Remarks api={api} revision={revision} />}
        {page === 'settings' && (data ? <Settings api={api} settings={data.settings} onSaved={refresh} /> : <Overview data={data} error={error} reload={refresh} />)}
        <footer className="console-footer"><span>{data?.settings.site_title || 'RustDesk ID Server'}</span><Badge status={sync === 'live' ? 'success' : sync === 'offline' ? 'warning' : 'processing'} text={t(sync === 'offline' ? 'syncOffline' : sync)} /></footer>
      </Layout.Content>
    </Layout>
  </Layout>;
}
