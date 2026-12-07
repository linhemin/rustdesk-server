import { Alert, Button } from 'antd';
import { useT } from '../i18n';

export function ResourceError({ error, retry }: { error: string; retry: () => void }) {
  const t = useT();
  return error ? <Alert className="resource-error" type="error" showIcon message={t('loadError')} description={error}
    action={<Button onClick={retry}>{t('retry')}</Button>} /> : null;
}
