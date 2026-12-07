# hbbs admin console

The `/admin` console is a **React 18 + TypeScript** application built with
**Vite** and **Ant Design 5**. It uses hbbs's existing `/api` endpoints; it does
not introduce a separate backend, CDN, or production Node process.

## Develop

Use Node.js 22 or 24 LTS and npm. From this directory:

```sh
npm install
npm run dev
```

Vite proxies `/api` to `http://127.0.0.1:21114`. The development server binds to
loopback by default, keeping that proxy local. To use another local hbbs API,
set `ADMIN_API_URL` before running the development server. Set `ADMIN_USERNAME`
and `ADMIN_PASSWORD` when initializing a **new development database**; existing
accounts are not overwritten. Open Vite's `/admin/` URL and sign in as an admin.

## Build and verify

```sh
npm ci
npm test
npm run build
```

Commit both source changes and `dist/`. hbbs embeds `dist/index.html`,
`dist/assets/admin.js`, and `dist/assets/admin.css` at compile time. Checked-in
assets preserve `cargo build --release` and existing cross-platform packaging
without requiring Node on Rust-only build machines. The admin workflow rebuilds
and checks the assets for drift. Do not edit generated files by hand.

Run `cargo test --test account_api` from the repository root for real HTTP
integration coverage, including the embedded HTML, JavaScript, and CSS routes.

## Structure

- `src/pages/`: overview, users, devices, remarks, settings, and sign-in screens.
- `src/components/`: shared Ant Design table, policy, and error components.
- `src/lib/`: typed HTTP client, race-safe resource loading, authenticated SSE.
- `src/i18n.tsx`: translation hooks; `src/lib/i18n.ts`: locale detection and formatting.
- `src/locales/`: RustDesk client language registry, shared strings, admin catalogs,
  and Ant Design component locale configuration.

Theme, language, and the existing `hbbs_admin_token` storage key are retained.
Navigation uses URL hashes so reloads and browser history work on the embedded
server without a catch-all route. Live sync reconnects after disconnection and
stops on logout. Server errors stay visible, failed mutations keep dialogs open,
and destructive actions require confirmation.

## Component references

- [Ant Design: React with Vite](https://ant.design/docs/react/use-with-vite/)
- [Layout](https://ant.design/components/layout/), [Table](https://ant.design/components/table/)
- [Form](https://ant.design/components/form/), [ConfigProvider](https://ant.design/components/config-provider/)

Components are installed locally and bundled; no external network access is
needed to load the production console.

## Localization

The searchable language selector offers all 53 languages in the RustDesk client
registry, including its native display names and codes (`kz`, `ge`, `zh-cn`, etc.).
The first visit follows browser language preferences; selections persist in
`hbbs_lang`, including migration of the original `zh` preference. Arabic, Hebrew,
Persian, and Urdu use RTL layout. Dates follow the selected language.

`en.json` and `zh-cn.json` are the base catalogs. `client.json` reuses shared
translations from the client; `admin.json` contains admin-specific translations.
Missing or blank client strings fall back to English. All custom admin labels
are translated, but translations have not been reviewed by native speakers.

To update the checked-in client registry and shared translations (no client
checkout is required for regular builds):

```sh
python3 scripts/import-client-locales.py /path/to/rustdesk
npm test
npm run build
```

Ant Design supplies 48 matching locales. Belarusian, Esperanto, Albanian,
Sardinian, and Gujarati use local pagination, selection, empty-state, dialog,
and text-action translations for the components used by this console. Other
unused Ant Design components retain the English fallback for those five locales.
Backend error messages, audit event codes, product names, and administrator-entered
content are not translated.
