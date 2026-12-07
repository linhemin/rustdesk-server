import english from '../locales/en.json' with { type: 'json' };
import chinese from '../locales/zh-cn.json' with { type: 'json' };
import client from '../locales/client.json' with { type: 'json' };
import admin from '../locales/admin.json' with { type: 'json' };
import registry from '../locales/languages.json' with { type: 'json' };

export type Language = keyof typeof client | 'en' | 'zh-cn';
export type Label = keyof typeof english;
export const languages = registry as { value: Language; label: string }[];
export const catalogs = {
  en: english,
  'zh-cn': chinese,
  ...Object.fromEntries(Object.entries(client).map(([code, messages]) => [code, {
    ...messages, ...admin[code as keyof typeof admin],
  }])),
} as Record<Language, Partial<Record<Label, string>>>;

export function translate(language: Language, key: Label): string {
  return catalogs[language]?.[key]?.trim() || english[key];
}

export function localeTag(language: Language): string {
  return language === 'kz' ? 'kk' : language === 'ge' ? 'ka' : language;
}

export function direction(language: Language): 'rtl' | 'ltr' {
  return ['ar', 'he', 'fa', 'ur'].includes(language) ? 'rtl' : 'ltr';
}

function matchLanguage(value: string): Language | undefined {
  const code = value.toLowerCase().replaceAll('_', '-');
  if (Object.prototype.hasOwnProperty.call(catalogs, code)) return code as Language;
  const base = code.split('-')[0];
  if (base === 'zh') return !code.includes('hans') && /(?:^|-)(?:tw|hk|mo|hant)(?:-|$)/.test(code) ? 'zh-tw' : 'zh-cn';
  if (base === 'pt') return code === 'pt' || code.startsWith('pt-br') ? 'pt-br' : 'pt-pt';
  const aliases: Record<string, Language> = { kk: 'kz', ka: 'ge', no: 'nb', nn: 'nb', iw: 'he', in: 'id' };
  if (Object.prototype.hasOwnProperty.call(aliases, base)) return aliases[base];
  return Object.prototype.hasOwnProperty.call(catalogs, base) ? base as Language : undefined;
}

export function resolveLanguage(saved: string | null, preferred: readonly string[]): Language {
  // Preserve the original console's saved "zh" preference while accepting client locale IDs.
  if (saved) {
    const match = matchLanguage(saved);
    if (match) return match;
  }
  for (const language of preferred) {
    const match = matchLanguage(language);
    if (match) return match;
  }
  return 'en';
}

export function formatTime(seconds: number, language: Language): string {
  return seconds ? new Date(seconds * 1000).toLocaleString(localeTag(language)) : '—';
}
