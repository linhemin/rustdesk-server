import { useCallback, useState } from 'react';
import { App, Button, Card, Form, Input, Modal, Select, Table } from 'antd';
import { PlusOutlined, SearchOutlined } from '@ant-design/icons';
import type { Api, Remark, User } from '../types';
import { useFormatTime, useT } from '../i18n';
import { errorMessage, jsonBody } from '../lib/api';
import { useResource } from '../lib/useResource';
import { ResourceError } from '../components/ResourceError';

export function Remarks({ api, revision }: { api: Api; revision: number }) {
  const t = useT();
  const formatTime = useFormatTime();
  const { message } = App.useApp();
  const [query, setQuery] = useState('');
  const [editing, setEditing] = useState<Remark | null | undefined>();
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm<Remark>();
  const load = useCallback(async () => {
    const [remarks, users] = await Promise.all([api<{ data: Remark[] }>('/api/admin/remarks'), api<{ data: User[] }>('/api/admin/users')]);
    return { remarks: remarks.data, users: users.data };
  }, [api]);
  const { data, loading, error, reload } = useResource(load, revision);
  function open(remark: Remark | null) {
    form.resetFields();
    if (remark) form.setFieldsValue(remark);
    setEditing(remark);
  }
  async function save(values: Remark) {
    setSaving(true);
    try {
      await api('/api/admin/remarks', { method: 'PUT', body: jsonBody({ ...values, peer_id: values.peer_id.trim() }) });
      setEditing(undefined); message.success(t('saved')); void reload();
    } catch (err) { message.error(errorMessage(err)); }
    finally { setSaving(false); }
  }
  const filtered = data?.remarks.filter(remark => [remark.user_name, remark.peer_id, remark.alias, remark.note].some(value => value?.toLowerCase().includes(query.toLowerCase())));
  return <>
    <ResourceError error={error} retry={reload} />
    <Card className="table-card"><div className="table-toolbar">
      <Input prefix={<SearchOutlined />} placeholder={`${t('search')} ${t('remarks')}`} allowClear onChange={event => setQuery(event.target.value)} className="table-search" />
      <Button type="primary" icon={<PlusOutlined />} onClick={() => open(null)}>{t('newRemark')}</Button>
    </div><Table<Remark> rowKey={row => `${row.user_guid}:${row.peer_id}`} dataSource={filtered} loading={loading} scroll={{ x: 800 }} pagination={{ defaultPageSize: 10 }} locale={{ emptyText: query ? t('noResults') : t('noData') }} columns={[
      { title: t('owner'), dataIndex: 'user_name' }, { title: 'Peer ID', dataIndex: 'peer_id', className: 'mono' },
      { title: t('alias'), dataIndex: 'alias' }, { title: t('note'), dataIndex: 'note', ellipsis: true },
      { title: t('updated'), dataIndex: 'updated_at', render: formatTime },
      { title: t('actions'), render: (_, remark) => <Button type="link" size="small" onClick={() => open(remark)}>{t('edit')}</Button> },
    ]} /></Card>
    <Modal open={editing !== undefined} title={editing ? t('edit') : t('newRemark')} onCancel={() => setEditing(undefined)} onOk={() => form.submit()} confirmLoading={saving} okText={t('save')} cancelText={t('cancel')}>
      <Form form={form} layout="vertical" onFinish={save} requiredMark={false}>
        <Form.Item label={t('owner')} name="user_guid" rules={[{ required: true, message: t('required') }]}><Select disabled={!!editing} showSearch optionFilterProp="label" options={data?.users.map(user => ({ value: user.guid, label: user.name }))} /></Form.Item>
        <Form.Item label="Peer ID" name="peer_id" rules={[{ required: true, whitespace: true, message: t('required') }]}><Input disabled={!!editing} /></Form.Item>
        <Form.Item label={t('alias')} name="alias"><Input /></Form.Item>
        <Form.Item label={t('note')} name="note"><Input.TextArea rows={3} /></Form.Item>
      </Form>
    </Modal>
  </>;
}
