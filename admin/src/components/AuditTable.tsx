import { Table, Tag } from 'antd';
import { useFormatTime, useT } from '../i18n';
import type { Audit } from '../types';

export function AuditTable({ data }: { data: Audit[] }) {
  const t = useT();
  const formatTime = useFormatTime();
  return <Table rowKey="id" dataSource={data} pagination={{ pageSize: 5, hideOnSinglePage: true }} scroll={{ x: 650 }}
    locale={{ emptyText: t('noData') }} columns={[
      { title: t('time'), dataIndex: 'created_at', render: formatTime },
      { title: t('kind'), dataIndex: 'kind', render: value => <Tag color="blue">{value}</Tag> },
      { title: 'Peer ID', dataIndex: 'peer_id', render: value => <span className="mono">{value || '—'}</span> },
      { title: t('action'), dataIndex: 'action' }, { title: 'IP', dataIndex: 'ip' },
    ]} />;
}
