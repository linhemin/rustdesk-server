import { createContext, useContext } from 'react';
import { formatTime, translate } from './lib/i18n';
import type { Label, Language } from './lib/i18n';

export type { Label, Language } from './lib/i18n';
export const I18nContext = createContext<Language>('en');
export function useT() {
  const language = useContext(I18nContext);
  return (key: Label) => translate(language, key);
}
export function useFormatTime() {
  const language = useContext(I18nContext);
  return (seconds: number) => formatTime(seconds, language);
}
