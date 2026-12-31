# Lampglasses

Portfolio site for lampglasses.art. One Cloudflare Worker serves the public page, the Studio (upload page) and a small API. Photos are stored in R2 and post details in D1.

| Path | Purpose |
| --- | --- |
| `public/index.html` | Public one-page site. Each piece has its own address at `/work/<id>`. |
| `public/studio.html` | Studio: add, edit, hide and delete work. Served at `/studio`. |
| `src/worker.js` | API (`/api/posts`, `/api/admin/*`) and image delivery (`/img/*`). |
| `schema.sql` | D1 table definitions. |
| `scripts/hash-password.mjs` | Creates the Studio password hash. |

## Already done

- D1 database `lampglasses` created and `schema.sql` applied.
- R2 bucket `lampglasses-media` created.
- Both are referenced in `wrangler.jsonc`.

## Remaining setup (Cloudflare dashboard)

1. **Deploy.** Workers & Pages → Create → import this repository. No build command; deploy command `npx wrangler deploy`. Every push to `main` then redeploys.
2. **Domain.** Open the Worker → Settings → Domains & Routes → add the custom domain `lampglasses.art`.
3. **Studio password.** Run `node scripts/hash-password.mjs` on your own computer. It prints a new password and its hash. Open the Worker → Settings → Variables and Secrets → add a **Secret** named `STUDIO_PASSWORD_HASH` with the hash as its value. Give the password to Clara; it is not stored anywhere.
4. **Remove Cloudflare Access.** If an Access application still covers `lampglasses.art/studio`, delete it, or it will keep asking for an emailed code before the Studio loads.
5. **Email.** Email → Email Routing → route `clara@lampglasses.art` to an existing inbox.

## Security notes

- The Studio is protected by one password. Only its PBKDF2 hash is stored, as a Worker secret; the password itself is never saved.
- Signing in sets a session cookie that lasts 30 days. Changing the password signs every device out.
- Five wrong passwords from one address, or thirty from all addresses combined, lock sign-in for 15 minutes.
- To change the password, run the script again and replace the secret.
- Uploads are limited to JPEG, PNG and WebP, 8 MB per file and 10 photos per post. The Studio shrinks photos in the browser before upload.

## Local development

```
npm install
npm run db:local
node scripts/hash-password.mjs "a local test password"
echo "STUDIO_PASSWORD_HASH='<the hash it printed>'" > .dev.vars
npm run dev
```

## Not built yet

Picking posts from Instagram and posting to Instagram from the Studio.
