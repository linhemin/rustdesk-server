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
- `src/i18n.tsx`: Chinese/English labels; Ant Design locale follows the selection.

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
