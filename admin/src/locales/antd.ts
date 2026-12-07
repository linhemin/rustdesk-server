import type { Locale } from 'antd/es/locale';
import { translate, type Language } from '../lib/i18n';
import en_US from 'antd/locale/en_US';
import it_IT from 'antd/locale/it_IT';
import fr_FR from 'antd/locale/fr_FR';
import de_DE from 'antd/locale/de_DE';
import nl_NL from 'antd/locale/nl_NL';
import nb_NO from 'antd/locale/nb_NO';
import zh_CN from 'antd/locale/zh_CN';
import zh_TW from 'antd/locale/zh_TW';
import pt_PT from 'antd/locale/pt_PT';
import pt_BR from 'antd/locale/pt_BR';
import es_ES from 'antd/locale/es_ES';
import et_EE from 'antd/locale/et_EE';
import eu_ES from 'antd/locale/eu_ES';
import hu_HU from 'antd/locale/hu_HU';
import bg_BG from 'antd/locale/bg_BG';
import ru_RU from 'antd/locale/ru_RU';
import sk_SK from 'antd/locale/sk_SK';
import id_ID from 'antd/locale/id_ID';
import cs_CZ from 'antd/locale/cs_CZ';
import da_DK from 'antd/locale/da_DK';
import tr_TR from 'antd/locale/tr_TR';
import vi_VN from 'antd/locale/vi_VN';
import pl_PL from 'antd/locale/pl_PL';
import ja_JP from 'antd/locale/ja_JP';
import ko_KR from 'antd/locale/ko_KR';
import kk_KZ from 'antd/locale/kk_KZ';
import uk_UA from 'antd/locale/uk_UA';
import ur_PK from 'antd/locale/ur_PK';
import fa_IR from 'antd/locale/fa_IR';
import ca_ES from 'antd/locale/ca_ES';
import gl_ES from 'antd/locale/gl_ES';
import el_GR from 'antd/locale/el_GR';
import sv_SE from 'antd/locale/sv_SE';
import sr_RS from 'antd/locale/sr_RS';
import th_TH from 'antd/locale/th_TH';
import sl_SI from 'antd/locale/sl_SI';
import ro_RO from 'antd/locale/ro_RO';
import lt_LT from 'antd/locale/lt_LT';
import lv_LV from 'antd/locale/lv_LV';
import ar_EG from 'antd/locale/ar_EG';
import he_IL from 'antd/locale/he_IL';
import hr_HR from 'antd/locale/hr_HR';
import ta_IN from 'antd/locale/ta_IN';
import ka_GE from 'antd/locale/ka_GE';
import fi_FI from 'antd/locale/fi_FI';
import ml_IN from 'antd/locale/ml_IN';
import hi_IN from 'antd/locale/hi_IN';
import az_AZ from 'antd/locale/az_AZ';

const official: Partial<Record<Language, Locale>> = {
  'en': en_US,
  'it': it_IT,
  'fr': fr_FR,
  'de': de_DE,
  'nl': nl_NL,
  'nb': nb_NO,
  'zh-cn': zh_CN,
  'zh-tw': zh_TW,
  'pt-pt': pt_PT,
  'pt-br': pt_BR,
  'es': es_ES,
  'et': et_EE,
  'eu': eu_ES,
  'hu': hu_HU,
  'bg': bg_BG,
  'ru': ru_RU,
  'sk': sk_SK,
  'id': id_ID,
  'cs': cs_CZ,
  'da': da_DK,
  'tr': tr_TR,
  'vi': vi_VN,
  'pl': pl_PL,
  'ja': ja_JP,
  'ko': ko_KR,
  'kz': kk_KZ,
  'uk': uk_UA,
  'ur': ur_PK,
  'fa': fa_IR,
  'ca': ca_ES,
  'gl': gl_ES,
  'el': el_GR,
  'sv': sv_SE,
  'sr': sr_RS,
  'th': th_TH,
  'sl': sl_SI,
  'ro': ro_RO,
  'lt': lt_LT,
  'lv': lv_LV,
  'ar': ar_EG,
  'he': he_IL,
  'hr': hr_HR,
  'ta': ta_IN,
  'ge': ka_GE,
  'fi': fi_FI,
  'ml': ml_IN,
  'hi': hi_IN,
  'az': az_AZ,
};

// Ant Design does not ship these five client locales. Cover the components used here.
const pagination = {
  be: [' / старонка', 'Памер старонкі', 'Перайсці да', 'старонка', 'Папярэдняя старонка', 'Наступная старонка', 'Папярэднія 5 старонак', 'Наступныя 5 старонак', 'Папярэднія 3 старонкі', 'Наступныя 3 старонкі'],
  eo: [' / paĝo', 'Paĝograndeco', 'Iri al', 'Paĝo', 'Antaŭa paĝo', 'Sekva paĝo', 'Antaŭaj 5 paĝoj', 'Sekvaj 5 paĝoj', 'Antaŭaj 3 paĝoj', 'Sekvaj 3 paĝoj'],
  sq: [' / faqe', 'Madhësia e faqes', 'Shko te', 'Faqe', 'Faqja e mëparshme', 'Faqja tjetër', '5 faqet e mëparshme', '5 faqet e ardhshme', '3 faqet e mëparshme', '3 faqet e ardhshme'],
  sc: [' / pàgina', 'Mannària de sa pàgina', 'Bae a', 'Pàgina', 'Pàgina pretzedente', 'Pàgina imbeniente', '5 pàginas pretzedentes', '5 pàginas imbenientes', '3 pàginas pretzedentes', '3 pàginas imbenientes'],
  gu: [' / પૃષ્ઠ', 'પૃષ્ઠનું કદ', 'પર જાઓ', 'પૃષ્ઠ', 'પહેલાનું પૃષ્ઠ', 'આગળનું પૃષ્ઠ', 'પહેલાંના 5 પૃષ્ઠો', 'આગળનાં 5 પૃષ્ઠો', 'પહેલાંના 3 પૃષ્ઠો', 'આગળનાં 3 પૃષ્ઠો'],
};

export function componentLocale(language: Language): Locale {
  const locale = official[language];
  if (locale) return locale;
  const p = pagination[language as keyof typeof pagination];
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  return {
    ...en_US, locale: language,
    global: { placeholder: t('select'), close: t('close') },
    Pagination: { ...en_US.Pagination, items_per_page: p[0], page_size: p[1], jump_to: p[2], jump_to_confirm: '', page: p[3], prev_page: p[4], next_page: p[5], prev_5: p[6], next_5: p[7], prev_3: p[8], next_3: p[9] },
    Empty: { description: t('noData') },
    Select: { notFoundContent: t('noResults') },
    Modal: { okText: t('save'), justOkText: t('save'), cancelText: t('cancel') },
    Popconfirm: { okText: t('save'), cancelText: t('cancel') },
    Text: { ...en_US.Text, edit: t('edit'), copy: t('copy'), copied: t('copied') },
  };
}
