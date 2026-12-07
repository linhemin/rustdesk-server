import { useCallback, useState } from 'react';
import { App, Avatar, Button, Card, Form, Input, Modal, Popconfirm, Space, Switch, Table, Tag, Typography } from 'antd';
import { PlusOutlined, SearchOutlined, UserOutlined } from '@ant-design/icons';
import type { Api, User } from '../types';
import { useT } from '../i18n';
import { errorMessage, jsonBody } from '../lib/api';
import { useResource } from '../lib/useResource';
import { ResourceError } from '../components/ResourceError';

type UserValues = Omit<User, 'status'> & { password?: string; enabled: boolean };
export function Users({ api, revision }: { api: Api; revision: number }) {
  const t = useT();
  const { message } = App.useApp();
  const [query, setQuery] = useState('');
  const [editing, setEditing] = useState<User | null | undefined>();
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm<UserValues>();
  const load = useCallback(() => api<{ data: User[] }>('/api/admin/users?q=' + encodeURIComponent(query)), [api, query]);
  const { data, loading, error, reload } = useResource(load, revision);
  function open(user: User | null) {
    form.resetFields();
    form.setFieldsValue(user ? { ...user, enabled: user.status === 1 } : { enabled: true, is_admin: false });
    setEditing(user);
  }
  async function save(values: UserValues) {
    setSaving(true);
    try {
      const { enabled, password, ...rest } = values;
      await api('/api/admin/users' + (editing ? '/' + encodeURIComponent(editing.guid) : ''), {
        method: editing ? 'PUT' : 'POST', body: jsonBody({ ...rest, ...(password ? { password } : {}), status: enabled ? 1 : 0 }),
      });
      setEditing(undefined); message.success(t('saved')); void reload();
    } catch (err) { message.error(errorMessage(err)); }
    finally { setSaving(false); }
  }
  async function remove(user: User) {
    try {
      await api('/api/admin/users/' + encodeURIComponent(user.guid), { method: 'DELETE' });
      message.success(t('deleted')); void reload();
    } catch (err) { message.error(errorMessage(err)); }
  }
  return <>
    <ResourceError error={error} retry={reload} />
    <Card className="table-card"><div className="table-toolbar">
      <Input.Search prefix={<SearchOutlined />} placeholder={`${t('search')} ${t('users')}`} allowClear onSearch={setQuery} className="table-search" />
      <Button type="primary" icon={<PlusOutlined />} onClick={() => open(null)}>{t('newUser')}</Button>
    </div><Table<User> rowKey="guid" loading={loading} dataSource={data?.data} scroll={{ x: 850 }}
      pagination={{ defaultPageSize: 10, showSizeChanger: true, hideOnSinglePage: false }}
      locale={{ emptyText: query ? t('noResults') : t('noData') }} columns={[
        { title: t('username'), dataIndex: 'name', render: (name, user) => <Space><Avatar icon={<UserOutlined />} className="user-avatar" /><div><Typography.Text strong>{name}</Typography.Text><div className="muted">{user.display_name || '—'}</div></div></Space> },
        { title: t('email'), dataIndex: 'email', render: value => value || '—' },
        { title: t('role'), dataIndex: 'is_admin', render: value => <Tag color={value ? 'blue' : 'default'}>{value ? t('admin') : t('member')}</Tag> },
        { title: t('status'), dataIndex: 'status', render: value => <Tag color={value === 1 ? 'green' : 'default'}>{value === 1 ? t('enabled') : t('disabled')}</Tag> },
        { title: t('devices'), dataIndex: 'device_count', sorter: (a, b) => a.device_count - b.device_count },
        { title: t('note'), dataIndex: 'note', ellipsis: true },
        { title: t('actions'), key: 'actions', render: (_, user) => <Space>
          <Button type="link" size="small" onClick={() => open(user)}>{t('edit')}</Button>
          <Popconfirm title={t('confirmDelete')} onConfirm={() => remove(user)} okText={t('remove')} cancelText={t('cancel')}><Button type="text" danger size="small">{t('remove')}</Button></Popconfirm>
        </Space> },
      ]} /></Card>
    <Modal open={editing !== undefined} title={editing ? `${t('edit')} · ${editing.name}` : t('newUser')}
      onCancel={() => setEditing(undefined)} onOk={() => form.submit()} confirmLoading={saving} okText={t('save')} cancelText={t('cancel')} destroyOnClose>
      <Form form={form} layout="vertical" onFinish={save} requiredMark={false}>
        <Form.Item label={t('username')} name="name" rules={[{ required: true, whitespace: true, message: t('required') }]}><Input disabled={!!editing} autoComplete="off" /></Form.Item>
        <Form.Item label={t('displayName')} name="display_name"><Input /></Form.Item>
        <Form.Item label={t('email')} name="email" rules={[{ type: 'email' }]}><Input type="email" /></Form.Item>
        <Form.Item label={t('password')} name="password" extra={editing ? t('optionalPassword') : undefined}
          rules={[{ required: !editing, message: t('required') }, { min: 6, message: t('minPassword') }]}><Input.Password autoComplete="new-password" /></Form.Item>
        <Form.Item label={t('note')} name="note"><Input.TextArea rows={2} /></Form.Item>
        <Space size="large"><Form.Item label={t('admin')} name="is_admin" valuePropName="checked"><Switch /></Form.Item>
          {editing && <Form.Item label={t('enabled')} name="enabled" valuePropName="checked"><Switch /></Form.Item>}</Space>
      </Form>
    </Modal>
  </>;
}
