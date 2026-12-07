import { Card, Col, Descriptions, Row, Skeleton, Statistic, Typography } from 'antd';
import { ApiOutlined, DesktopOutlined, LinkOutlined, TeamOutlined } from '@ant-design/icons';
import { useT } from '../i18n';
import { AuditTable } from '../components/AuditTable';
import { ResourceError } from '../components/ResourceError';
import type { Overview as OverviewData } from '../types';

export function Overview({ data, error, reload }: { data?: OverviewData; error: string; reload: () => void }) {
  const t = useT();
  const stats = data?.stats;
  return <>
    <ResourceError error={error} retry={reload} />
    <Row gutter={[20, 20]} className="stat-grid">
      {[
        { title: t('totalUsers'), value: stats?.total_users, icon: <TeamOutlined />, caption: `${stats?.active_users ?? '—'} ${t('enabled')}`, color: 'blue' },
        { title: t('onlineDevices'), value: stats?.online_devices, icon: <DesktopOutlined />, caption: `${stats?.total_devices ?? '—'} ${t('totalDevices')}`, color: 'green' },
        { title: t('boundDevices'), value: stats?.bound_devices, icon: <LinkOutlined />, caption: t('devices'), color: 'purple' },
        { title: t('sessions'), value: stats?.active_sessions, icon: <ApiOutlined />, caption: t('console'), color: 'orange' },
      ].map(item => <Col xs={24} sm={12} xl={6} key={item.title}><Card className="stat-card">
        <span className={`stat-icon ${item.color}`}>{item.icon}</span>
        <Statistic title={item.title} value={item.value ?? '—'} /><div className="stat-caption">{item.caption}</div>
      </Card></Col>)}
    </Row>
    {!data ? <Skeleton active /> : <>
      <Row gutter={[20, 20]}>
        <Col xs={24} xl={14}><Card title={t('serverInfo')} className="info-card">
          <Descriptions column={2} items={[
            { key: 'rdv', label: t('rdvPort'), children: <span className="mono">{data.server.rendezvous_port}</span> },
            { key: 'api', label: t('apiPort'), children: <span className="mono">{data.server.api_port}</span> },
          ]} />
          <div className="key-label">{t('publicKey')}</div>
          <Typography.Paragraph className="server-key mono" copyable={{ text: data.server.key }}>{data.server.key || '—'}</Typography.Paragraph>
        </Card></Col>
        <Col xs={24} xl={10}><Card title={t('accessPolicy')} className="info-card">
          {[
            [t('requireLogin'), data.settings.require_login], [t('allowRegistration'), data.settings.allow_registration],
            [t('passwordless'), data.settings.same_account_passwordless],
          ].map(([label, enabled]) => <div className="policy-summary" key={String(label)}><span>{label}</span>
            <span className={enabled ? 'status-enabled' : 'muted'}>{enabled ? t('enabled') : t('disabled')}</span></div>)}
        </Card></Col>
      </Row>
      <Card title={t('recentActivity')} className="section-card table-card"><AuditTable data={data.recent_audits} /></Card>
    </>}
  </>;
}
