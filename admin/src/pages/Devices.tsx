import { useCallback, useState } from 'react';
import { App, Badge, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd';
import { DesktopOutlined, SearchOutlined } from '@ant-design/icons';
import type { Api, Device, User } from '../types';
import { useFormatTime, useT } from '../i18n';
import { errorMessage, jsonBody } from '../lib/api';
import { useResource } from '../lib/useResource';
import { ResourceError } from '../components/ResourceError';

export function Devices({ api, revision }: { api: Api; revision: number }) {
  const t = useT();
  const formatTime = useFormatTime();
  const { message } = App.useApp();
  const [query, setQuery] = useState('');
  const [editing, setEditing] = useState<Device>();
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm();
  const load = useCallback(async () => {
    const [devices, users] = await Promise.all([
      api<{ data: Device[] }>('/api/admin/devices?q=' + encodeURIComponent(query)), api<{ data: User[] }>('/api/admin/users'),
    ]);
    return { devices: devices.data, users: users.data };
  }, [api, query]);
  const { data, loading, error, reload } = useResource(load, revision);
  async function save(values: { user_guid: string; alias: string; note: string; enabled: boolean }) {
    if (!editing) return;
    setSaving(true);
    try {
      const { enabled, ...rest } = values;
      await api('/api/admin/devices/' + encodeURIComponent(editing.peer_id), { method: 'PUT', body: jsonBody({ ...rest, status: enabled ? 1 : 0 }) });
      setEditing(undefined); message.success(t('saved')); void reload();
    } catch (err) { message.error(errorMessage(err)); }
    finally { setSaving(false); }
  }
  async function remove(device: Device) {
    try {
      await api('/api/admin/devices/' + encodeURIComponent(device.peer_id), { method: 'DELETE' });
      message.success(t('deleted')); void reload();
    } catch (err) { message.error(errorMessage(err)); }
  }
  return <>
    <ResourceError error={error} retry={reload} />
    <Card className="table-card"><div className="table-toolbar"><Input.Search prefix={<SearchOutlined />} placeholder={`${t('search')} Peer ID / ${t('device')}`} allowClear onSearch={setQuery} className="table-search" /></div>
      <Table<Device> rowKey="peer_id" dataSource={data?.devices} loading={loading} scroll={{ x: 1100 }} pagination={{ defaultPageSize: 10, showSizeChanger: true }} locale={{ emptyText: query ? t('noResults') : t('noData') }} columns={[
        { title: t('device'), dataIndex: 'peer_id', render: (id, device) => <Space><DesktopOutlined className="device-icon" /><div><Typography.Text strong>{device.alias || device.device_name || id}</Typography.Text><div className="mono muted">{id}</div></div></Space> },
        { title: t('owner'), dataIndex: 'user_name', render: name => name || <span className="muted">{t('unbound')}</span> },
        { title: t('platform'), dataIndex: 'os', render: (os, device) => <>{os || '—'}<div className="muted">{device.version}</div></> },
        { title: 'IP', dataIndex: 'ip' },
        { title: t('status'), dataIndex: 'online', render: (online, device) => <Space direction="vertical" size={0}><Badge status={online ? 'success' : 'default'} text={online ? t('online') : t('offline')} />{device.status !== 1 && <Tag>{t('disabled')}</Tag>}</Space> },
        { title: t('lastSeen'), dataIndex: 'last_heartbeat_at', render: formatTime },
        { title: t('actions'), key: 'actions', render: (_, device) => <Space><Button type="link" size="small" onClick={() => { form.setFieldsValue({ ...device, enabled: device.status === 1 }); setEditing(device); }}>{t('edit')}</Button>
          <Popconfirm title={t('confirmDelete')} onConfirm={() => remove(device)} okText={t('remove')} cancelText={t('cancel')}><Button type="text" size="small" danger>{t('remove')}</Button></Popconfirm></Space> },
      ]} /></Card>
    <Modal open={!!editing} title={`${t('edit')} · ${editing?.peer_id || ''}`} onCancel={() => setEditing(undefined)} onOk={() => form.submit()} confirmLoading={saving} okText={t('save')} cancelText={t('cancel')}>
      <Form form={form} layout="vertical" onFinish={save}>
        <Form.Item label={t('owner')} name="user_guid"><Select showSearch optionFilterProp="label" options={[{ value: '', label: t('unbound') }, ...(data?.users || []).map(user => ({ value: user.guid, label: user.name }))]} /></Form.Item>
        <Form.Item label={t('alias')} name="alias"><Input /></Form.Item>
        <Form.Item label={t('note')} name="note"><Input.TextArea rows={3} /></Form.Item>
        <Form.Item label={t('enabled')} name="enabled" valuePropName="checked"><Switch /></Form.Item>
      </Form>
    </Modal>
  </>;
}
