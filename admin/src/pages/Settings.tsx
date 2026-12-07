import { useEffect, useRef, useState } from 'react';
import { Alert, App, Button, Card, Col, Form, Input, Row } from 'antd';
import { LockOutlined, SaveOutlined } from '@ant-design/icons';
import type { Api, Settings as ServerSettings } from '../types';
import { useT } from '../i18n';
import { errorMessage, jsonBody } from '../lib/api';
import { PolicyFields } from '../components/PolicyFields';

export function Settings({ api, settings, onSaved }: { api: Api; settings: ServerSettings; onSaved: () => void }) {
  const t = useT();
  const { message } = App.useApp();
  const [form] = Form.useForm<ServerSettings>();
  const [passwordForm] = Form.useForm();
  const [saving, setSaving] = useState(false);
  const [changing, setChanging] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [stale, setStale] = useState(false);
  const serverVersion = JSON.stringify(settings);
  const previousVersion = useRef(serverVersion);
  useEffect(() => {
    if (dirty && serverVersion !== previousVersion.current) setStale(true);
    previousVersion.current = serverVersion;
  }, [serverVersion, dirty]);
  useEffect(() => { if (!dirty) form.setFieldsValue(settings); }, [settings, form, dirty]);
  async function save(values: ServerSettings) {
    if (stale) return;
    setSaving(true);
    try {
      await api('/api/admin/settings', { method: 'PUT', body: jsonBody({ ...values, site_title: values.site_title.trim() }) });
      setDirty(false); setStale(false); message.success(t('saved')); onSaved();
    } catch (err) { message.error(errorMessage(err)); }
    finally { setSaving(false); }
  }
  async function changePassword(values: { old_password: string; new_password: string }) {
    setChanging(true);
    try {
      await api('/api/admin/password', { method: 'POST', body: jsonBody({ old_password: values.old_password, new_password: values.new_password }) });
      passwordForm.resetFields(); message.success(t('saved'));
    } catch (err) { message.error(errorMessage(err)); }
    finally { setChanging(false); }
  }
  return <Row gutter={[20, 20]}>
    <Col xs={24} xl={14}><Card title={t('accessPolicy')}>
      {stale && <Alert type="info" message={t('dirtySettings')} action={<Button onClick={() => { form.setFieldsValue(settings); setDirty(false); setStale(false); }}>{t('refresh')}</Button>} />}
      <Form form={form} layout="vertical" onFinish={save} onValuesChange={() => setDirty(true)} requiredMark={false}>
        <Form.Item label={t('siteTitle')} name="site_title" rules={[{ required: true, whitespace: true, message: t('required') }]}><Input maxLength={120} /></Form.Item>
        <PolicyFields />
        <Button type="primary" htmlType="submit" disabled={stale} loading={saving} icon={<SaveOutlined />} className="save-button">{t('save')}</Button>
      </Form>
    </Card></Col>
    <Col xs={24} xl={10}><Card title={<><LockOutlined /> {t('accountSecurity')}</>}>
      <Form form={passwordForm} layout="vertical" onFinish={changePassword} requiredMark={false}>
        <Form.Item label={t('currentPassword')} name="old_password" rules={[{ required: true, message: t('required') }]}><Input.Password autoComplete="current-password" /></Form.Item>
        <Form.Item label={t('newPassword')} name="new_password" rules={[{ required: true, message: t('required') }, { min: 6, message: t('minPassword') }]}><Input.Password autoComplete="new-password" /></Form.Item>
        <Form.Item label={t('confirmPassword')} name="confirm_password" dependencies={['new_password']} rules={[
          { required: true, message: t('required') },
          ({ getFieldValue }) => ({ validator: (_, value) => !value || value === getFieldValue('new_password') ? Promise.resolve() : Promise.reject(new Error(t('passwordMismatch'))) }),
        ]}><Input.Password autoComplete="new-password" /></Form.Item>
        <Button htmlType="submit" loading={changing}>{t('changePassword')}</Button>
      </Form>
    </Card></Col>
  </Row>;
}
