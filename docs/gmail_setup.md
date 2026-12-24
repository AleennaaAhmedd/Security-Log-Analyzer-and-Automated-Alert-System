# Gmail API and Google Cloud setup (step by step)

Google changes the console screens from time to time. The names below can differ slightly.

1. Open https://console.cloud.google.com and sign in with the Google account you use for the project.
2. Top bar > project list > **New project**. Name it `security-log-analyzer`. Create it and select it.
3. Menu > **APIs & Services > Library**. Search **Gmail API** > **Enable**.
4. Menu > **APIs & Services > OAuth consent screen** (new console: **Google Auth Platform**).
   - Get started / Configure: App name `Security Log Analyzer`, user support e-mail = your e-mail.
   - Audience / User type: **External**. Contact e-mail = your e-mail. Accept the policy and create.
   - **Audience** page: publishing status stays **Testing**. Under **Test users** click **Add users** and add every Gmail address that will connect (your own address, and your teacher's if he will try it).
   - **Data Access** page: **Add or remove scopes** > add `https://www.googleapis.com/auth/gmail.readonly` (restricted scope, read-only) > Save.
5. **APIs & Services > Credentials > Create credentials > OAuth client ID**.
   - Application type: **Web application**. Name: `slp-web`.
   - **Authorized redirect URIs**: `http://localhost:8000/gmail/callback/`  (exactly, with the slash at the end).
   - Create. Copy the **Client ID** and **Client secret**.
6. Open your `.env` file and fill in:
   ```
   GOOGLE_CLIENT_ID=paste-the-client-id
   GOOGLE_CLIENT_SECRET=paste-the-client-secret
   GOOGLE_REDIRECT_URI=http://localhost:8000/gmail/callback/
   ```
   Never commit `.env` and never paste the secret into a document or screenshot.
7. Restart the server, log in to the platform, open **Gmail Security** > **Connect Gmail**.
8. Google shows "Google hasn't verified this app". This is normal for Testing mode. Click **Advanced > Go to Security Log Analyzer (unsafe)**, then allow **read-only** access.
9. Back in the platform click **Analyse my latest e-mails**.

Important facts
- In Testing mode refresh tokens expire after 7 days. The platform then shows "Reconnect needed". Click **Reconnect Gmail**.
- To let any Gmail user connect, Google requires an app verification (and a security assessment for the restricted Gmail scope). This is not needed for a university demonstration with test users.
- Remove the permission any time at https://myaccount.google.com/permissions or with **Disconnect Gmail** in the platform.
- If Google shows `redirect_uri_mismatch`, the URI in step 5 and in `.env` are not exactly the same.
- If the page says "Access blocked: app has not completed verification", the Gmail address is not in the **Test users** list.

## Optional: PostgreSQL
Install PostgreSQL, create a database and user, install `psycopg[binary]` and set in `.env`:
```
DB_ENGINE=postgres
DB_NAME=securitylog
DB_USER=...
DB_PASSWORD=...
DB_HOST=localhost
DB_PORT=5432
```
Then run `manage.py migrate` again. (The tests of this project ran on SQLite.)

## Deployment notes (not part of the demonstration)
Use a production WSGI server, HTTPS, `DJANGO_DEBUG=0`, a strong `DJANGO_SECRET_KEY`, your real host in `DJANGO_ALLOWED_HOSTS`, `DJANGO_CSRF_TRUSTED_ORIGINS`, `DJANGO_SSL_REDIRECT=1`, a separate `TOKEN_ENCRYPTION_KEY`, SMTP settings, and `manage.py collectstatic`.
