import { Form, Switch, Typography } from 'antd';
import { useT } from '../i18n';

export function PolicyFields() {
  const t = useT();
  return <>{(['require_login', 'allow_registration', 'same_account_passwordless'] as const).map((key, index) => {
    const titles = ['requireLogin', 'allowRegistration', 'passwordless'] as const;
    const helps = ['requireLoginHelp', 'allowRegistrationHelp', 'passwordlessHelp'] as const;
    return <div className="policy-row" key={key}>
      <div><Typography.Text strong>{t(titles[index])}</Typography.Text><div className="muted">{t(helps[index])}</div></div>
      <Form.Item name={key} valuePropName="checked" noStyle><Switch aria-label={t(titles[index])} /></Form.Item>
    </div>;
  })}</>;
}
