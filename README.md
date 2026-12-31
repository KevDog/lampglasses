# Lampglasses

Portfolio site for lampglasses.art. One Cloudflare Worker serves the public page, the Studio (upload page) and a small API. Photos are stored in R2 and post details in D1.

| Path | Purpose |
| --- | --- |
| `public/index.html` | Public one-page site. Each piece has its own address at `/work/<id>`. |
| `public/studio.html` | Studio: add, edit, hide and delete work. Served at `/studio`. |
| `src/worker.js` | API (`/api/posts`, `/api/admin/*`) and image delivery (`/img/*`). |
| `schema.sql` | D1 table definition. |

## Already done

- D1 database `lampglasses` created and `schema.sql` applied.
- R2 bucket `lampglasses-media` created.
- Both are referenced in `wrangler.jsonc`.

## Remaining setup (Cloudflare dashboard)

1. **Deploy.** Workers & Pages → Create → import this repository. No build command; deploy command `npx wrangler deploy`. Every push to `main` then redeploys.
2. **Domain.** Open the Worker → Settings → Domains & Routes → add the custom domain `lampglasses.art`.
3. **Studio sign-in.** Zero Trust → Access controls → Applications → add a self-hosted application covering two paths: `lampglasses.art/studio` and `lampglasses.art/api/admin`. Add an Allow policy listing the permitted email addresses, with One-time PIN as the login method.
4. **Connect sign-in to the Worker.** Copy the application's AUD tag and the team domain into `TEAM_DOMAIN` and `POLICY_AUD` in `wrangler.jsonc`, then push. Until both are set, the Studio API refuses every request.
5. **Email.** Email → Email Routing → route `clara@lampglasses.art` to an existing inbox.

## Security notes

- The Worker verifies the Cloudflare Access token itself on every Studio request, so the Studio API stays closed even if the Access application is misconfigured.
- `ALLOWED_EMAILS` (optional, comma separated) adds a second check on the signed-in address.
- Uploads are limited to JPEG, PNG and WebP, 8 MB per file and 10 photos per post. The Studio shrinks photos in the browser before upload.

## Local development

```
npm install
npm run db:local
echo "DEV_BYPASS_AUTH=true" > .dev.vars
npm run dev
```

`DEV_BYPASS_AUTH` is honored only on `localhost`.

## Not built yet

Picking posts from Instagram and posting to Instagram from the Studio.
