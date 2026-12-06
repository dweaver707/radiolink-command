# RadioLink Command 0.1 — deployable pilot

This is a server-backed, mobile-responsive account portal and simulated radio console. It is NOT connected to radio hardware and must not be used for emergency communications. All radio names are illustrative.

## Publish on Render (recommended first deployment)
1. Unzip this archive. Create a private repository at https://github.com/new and upload the contents of the radiolink directory (app.py, requirements.txt, templates, static, etc.) into its root. Do not upload credentials or a database.
2. At https://dashboard.render.com/ create a Web Service and connect that repository. Select Python runtime, a paid instance, build command `pip install -r requirements.txt`, and start command `uvicorn app:app --host 0.0.0.0 --port $PORT`.
3. Add a persistent disk in Advanced settings, mount path `/var/data`, size 1 GB or more. Do not deploy on ephemeral storage: the account database would be lost on restart/redeploy.
4. Set environment variables in the dashboard:
   - `DATABASE_PATH=/var/data/radio.db`
   - `COOKIE_SECURE=1`
   - `ADMIN_EMAIL=` your administrator email
   - `ADMIN_PASSWORD=` your unique, randomly generated password, at least 14 characters (prefer 24+)
5. Deploy. Open the HTTPS URL assigned by Render. Do not use a real agency's name or allow actual personnel data until authorized and reviewed. Sign in as the administrator using the configured email and password. Initial credentials create the admin only when the database is empty; changing the environment password does not reset an existing account.
6. Test with a separate browser and fictitious operator account. Review request, save channel permissions, approve and issue code. Privately deliver the code after verifying identity by an independent method. The operator activates the browser with email, password and code. Check permissions and revoke access. You may optionally connect your own custom domain via Render.

Hosting docs: https://render.com/docs/web-services and https://render.com/docs/disks.

## Local testing
Python 3.11 or 3.12 recommended. Run `pip install -r requirements.txt` then set ADMIN_EMAIL, ADMIN_PASSWORD, COOKIE_SECURE=0 and optionally DATABASE_PATH in your shell. Run `uvicorn app:app --host 127.0.0.1 --port 8000` and open http://127.0.0.1:8000. Never set COOKIE_SECURE=0 on a public deployment. A Dockerfile is also included for self-hosting; use a persistent writable volume at /app/data, HTTPS via a reverse proxy, and runtime environment variables. 

## Account and device policy
- Users request access and choose their own password. Admin approval is mandatory. No public admin signup.
- Approval generates a cryptographically random 16-character hexadecimal activation code, valid for 24 hours, one use only. The administrator sees it once and must deliver it privately. Codes are stored hashed. No automated email or SMS is implemented.
- User must provide email, password and code. A random browser credential is stored in an HttpOnly cookie. This binds the account to one browser profile, not a hardware serial number or cryptographic hardware identity. Clearing cookies or changing browser requires a new code. Reissue immediately revokes previous browser credentials and sessions. Admin sign-in is password-only in this pilot; add MFA before real use.
- Accounts are disabled by admin, sessions are revoked server-side, and channel assignments are filtered server-side. Each account belongs to one network at a time. Admin can create additional networks and channels. Per-channel RX or RX/TX flags and priority/monitor/volume preferences are provided. Radio simulation preferences are session-page-only, not persistent; refresh to see assignment changes. No actual RF access is granted by any permission.
- Passwords use salted scrypt, sessions and device tokens are random and hashed in the database. Form CSRF protection, secure cookies, throttling and security headers are included. This is not a comprehensive security audit. Proxy IP handling, stronger abuse protections, MFA, recovery and password reset, identity verification, per-device inventory, backup/restore, dependency scanning and security testing must be addressed before a production public-safety rollout. Admin must manually verify identity; email ownership is not verified by the site. Audit records are ordinary SQLite records, not immutable forensic logs.
- No proprietary JPS protocols are implemented. No WebRTC, real audio, physical PTT, patching, background mobile audio, live gateway status or radio recordings are implemented. The console visualizes simulated audio gain only. This release is for evaluation, not dispatch.

## Tests
Install httpx for the included test (`pip install httpx`) and run `python test_flow.py`. It creates a temporary database and exercises account request, denial before approval, admin-only access, assignments, activation, code replay denial, browser isolation and revocation. It does not test cloud deployment, browser UI rendering or production security.

## Project contents
- app.py: FastAPI backend, SQLite data storage, approval/device workflow and administrator routes.
- templates/: responsive server-rendered web pages.
- static/: CSS and radio simulation JavaScript.
- requirements.txt / Dockerfile: installation and container deployment.
- test_flow.py: isolated account-flow integration test.
