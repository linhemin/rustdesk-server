import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { catalogs, direction, formatTime, languages, localeTag, resolveLanguage, translate } from './i18n.ts';

test('every client language has translated admin screens and safe English fallback', () => {
  assert.equal(languages.length, 53);
  assert.equal(new Set(languages.map(language => language.value)).size, 53);
  assert.equal(Object.keys(catalogs).length, 53);
  for (const { value } of languages) {
    for (const key of Object.keys(catalogs.en) as (keyof typeof catalogs.en)[]) {
      assert.ok(translate(value, key).trim(), `${value}.${key}`);
      // Core admin strings are complete; inherited client strings may be untranslated upstream.
      if (!['copy', 'copied', 'close', 'select'].includes(key)) assert.ok(catalogs[value][key]?.trim(), `${value}.${key}`);
    }
    assert.doesNotThrow(() => formatTime(1735689600, value));
  }
  assert.equal(translate('fr', 'overview'), "Vue d'ensemble");
  assert.equal(translate('ja', 'users'), 'ユーザー');
  assert.equal(translate('toString' as 'en', 'overview'), 'Overview');
  const imported = JSON.parse(readFileSync(new URL('../locales/client.json', import.meta.url), 'utf8'));
  for (const [language, labels] of Object.entries(imported)) {
    assert.equal(translate(language as 'fr', 'settings'), (labels as { settings: string }).settings || 'Settings');
  }
});

test('saved choices, legacy Chinese and browser locale aliases resolve to client language IDs', () => {
  assert.equal(resolveLanguage('ja', ['en-US']), 'ja');
  assert.equal(resolveLanguage('zh', ['en-US']), 'zh-cn');
  assert.equal(resolveLanguage(null, ['xx', 'zh-Hant-HK']), 'zh-tw');
  assert.equal(resolveLanguage(null, ['zh-SG']), 'zh-cn');
  assert.equal(resolveLanguage(null, ['pt-BR']), 'pt-br');
  assert.equal(resolveLanguage(null, ['pt-PT']), 'pt-pt');
  assert.equal(resolveLanguage(null, ['kk-KZ']), 'kz');
  assert.equal(resolveLanguage(null, ['ka-GE']), 'ge');
  assert.equal(resolveLanguage('unsupported', ['no-NO']), 'nb');
  assert.equal(resolveLanguage('constructor', ['toString', 'unsupported']), 'en');
  const hasOwn = Object.hasOwn;
  try {
    Object.defineProperty(Object, 'hasOwn', { value: undefined });
    assert.equal(resolveLanguage('fr', ['en-US']), 'fr');
    assert.equal(resolveLanguage(null, ['kk-KZ']), 'kz');
    assert.equal(resolveLanguage(null, ['ja-JP']), 'ja');
  } finally { Object.defineProperty(Object, 'hasOwn', { value: hasOwn }); }
});

test('RTL and date formatting follow the selected locale rather than the browser default', () => {
  for (const language of ['ar', 'he', 'fa', 'ur'] as const) assert.equal(direction(language), 'rtl');
  assert.equal(direction('ja'), 'ltr');
  assert.equal(localeTag('kz'), 'kk');
  assert.equal(localeTag('ge'), 'ka');
  assert.equal(formatTime(0, 'en'), '—');
  assert.equal(formatTime(1735689600, 'de'), new Date(1735689600000).toLocaleString('de'));
});
