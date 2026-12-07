import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Typography } from 'antd';
import { LockOutlined, SafetyCertificateOutlined, UserOutlined } from '@ant-design/icons';
import { useT } from '../i18n';
import { createApi, errorMessage, jsonBody } from '../lib/api';
import type { User } from '../types';

export function Login({ onLogin }: { onLogin: (token: string) => void }) {
  const t = useT();
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  async function submit(values: { username: string; password: string }) {
    setError(''); setLoading(true);
    const api = createApi('', () => {});
    try {
      const result = await api<{ access_token: string; user: User }>('/api/login', {
        method: 'POST', body: jsonBody({ ...values, username: values.username.trim() }),
      });
      if (!result.user?.is_admin) {
        // A non-admin login still creates a session. Revoke it before rejecting.
        await createApi(result.access_token, () => {})('/api/logout', { method: 'POST', body: '{}' }).catch(() => {});
        throw new Error(t('adminRequired'));
      }
      onLogin(result.access_token);
    } catch (err) { setError(errorMessage(err)); }
    finally { setLoading(false); }
  }
  return <main className="login-page"><div className="login-story">
    <div className="brand"><span className="brand-mark">R</span><span>RustDesk <small>SERVER</small></span></div>
    <div><div className="eyebrow">SELF-HOSTED · IN YOUR CONTROL</div>
      <h1>{t('console')}</h1><p>{t('overviewDesc')}</p></div>
    <span className="login-foot"><SafetyCertificateOutlined /> {t('securityDesc')}</span>
  </div><div className="login-form-wrap"><Card className="login-card" bordered={false}>
    <Typography.Title level={2}>{t('login')}</Typography.Title><Typography.Paragraph type="secondary">{t('loginDesc')}</Typography.Paragraph>
    {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 24 }} />}
    <Form layout="vertical" onFinish={submit} requiredMark={false} size="large">
      <Form.Item label={t('username')} name="username" rules={[{ required: true, whitespace: true, message: t('required') }]}>
        <Input prefix={<UserOutlined />} autoComplete="username" autoFocus />
      </Form.Item>
      <Form.Item label={t('password')} name="password" rules={[{ required: true, message: t('required') }]}>
        <Input.Password prefix={<LockOutlined />} autoComplete="current-password" />
      </Form.Item>
      <Button type="primary" htmlType="submit" block loading={loading}>{t('login')}</Button>
    </Form>
  </Card></div></main>;
}
