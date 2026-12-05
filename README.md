# 🛡️ SecureCloud

**Cloud storage that checks every file for threats before it keeps it.**

Most file-storage services simply save whatever you upload. SecureCloud inspects each file first. Safe files are stored and can be previewed and shared. Dangerous ones are locked away in quarantine, and SecureCloud tells you in plain words *why* the file was flagged.

### 👉 Try it live: **[securecloud-xur0.onrender.com](https://securecloud-xur0.onrender.com)**

> The demo runs on a free hosting plan. If nobody has used it for a while, the first page load can take up to a minute while the server wakes up. Your account and files are saved permanently: they are kept in a cloud database, so they are still there after the server sleeps, restarts or is updated. See [Where your data is kept](#where-your-data-is-kept).

---

## Try it in two minutes

1. Open the [live site](https://securecloud-xur0.onrender.com) and choose **Register** to create a free account.
2. Upload a normal file, such as a PDF, an image or a text document. It is scanned, marked **Clean**, and you can preview, download or share it.
3. Upload the harmless test file [`suspicious_invoice_receipt.pdf.sh`](demo_test_files/suspicious_invoice_receipt.pdf.sh) from this repository. It pretends to be a PDF but is really a script. SecureCloud spots the trick, gives it a high threat score and puts it in **quarantine**, so it can't be opened or shared.
4. Click the **Multi-Factor Risk Radar** button next to a file to see how it scored on each check. Administrators get a full **Security Details** report for every file in the admin portal.
5. Share a clean file with a password and open the link in a private window: the file only opens after the right password is entered.
6. **See the admin side:** on the sign-in page, switch to **Admin SOC Portal** and choose **Register** to create your own administrator account. The security center shows the quarantined file, the alert it raised, your activity in the audit log, and the one-click responses.

The files in [`demo_test_files/`](demo_test_files) are safe to use. They only *look* suspicious.

---

## What you can do with it

| | |
|---|---|
| 📁 **Store files** | Your own private file space with storage limits, previews for documents, spreadsheets, slides, images and video, version history and a recycle bin. |
| 🔍 **Automatic threat checks** | Every upload is checked for disguised file types (like `invoice.pdf.exe`), hidden programs, signs of packed or encrypted malware, and by a machine-learning model trained on file features. Each file gets a threat score from 0–100%. |
| 🚫 **Quarantine** | Files judged dangerous are isolated. They can't be previewed, downloaded or shared until a security administrator reviews them. |
| 🔗 **Safe sharing** | Share links that expire, can require a password, can be view-only, and can be revoked at any time. |
| 🔐 **Confidential vault** | Lock sensitive files with a PIN. They are encrypted, and too many wrong PIN attempts lock the file. |
| 👤 **Account security** | Two-step sign-in with one-time codes, password reset, sessions that end when you log out, and protection against password-guessing. |
| 🛰️ **Security center for admins** | Admins can register their own account from the Admin portal. A separate admin portal showing threats, user risk levels, suspicious activity, audit logs and active sessions, with one-click responses: quarantine a file, revoke links, block an address, require two-step sign-in, or suspend an account. |

## Who it's for

- **Students and educators** learning how real cloud security works, end to end.
- **Hackathon judges and reviewers** who want a working demo rather than slides.
- **Small teams** exploring what "scan before you store" protection looks like.
- **Developers** looking for a readable example of a secure FastAPI + React application.

## How it works

```
   You upload a file
          │
          ▼
   1. Is it really what its name says?   (checks the file's actual contents, not just the extension)
   2. Does it match known malware?       (ClamAV antivirus, when available)
   3. Does it contain risky patterns?     (hidden programs, scripts, scrambled data)
   4. What does the ML model think?       (scores the file from its structure)
          │
          ▼
   Clean ─────────────► stored, previewable, shareable
   Suspicious ────────► stored with a warning
   Dangerous ─────────► quarantined + security alert for admins
```

## Good to know

SecureCloud is an educational and demonstration project, not a replacement for commercial antivirus:

- It analyses files **without running them**. It does not watch how a program behaves.
- The antivirus-signature step only runs when a ClamAV server is connected. Otherwise the app says so and relies on the other checks.
- Accounts and files are stored permanently in a PostgreSQL database. The free demo database holds about 500 MB in total, so keep test uploads small. See [Where your data is kept](#where-your-data-is-kept).

## Where your data is kept

Everything you create on the live site is stored **permanently** in a PostgreSQL database hosted by [Supabase](https://supabase.com):

| What | Where it lives |
|---|---|
| Accounts, sign-in sessions and settings | Database tables |
| Your uploaded files, their older versions and recycle-bin items | Database, in a dedicated file-storage table |
| Vault files (PIN-locked) | Database, encrypted before they are saved |
| Quarantined files | Database, kept apart so they can't be opened or shared |
| Share links, alerts and the audit log | Database tables |

What this means for you:

- **Nothing is lost when the server restarts.** The hosting service clears the server's own disk every time it sleeps, restarts or installs an update. Because both your records *and* your files' contents are in the database, none of that touches your data. This was tested by fully redeploying the live site and checking that every account was still there.
- **One place, nothing to get out of sync.** A file's details and its contents are saved together, so you never end up with a file listed but missing, or the other way round.
- **Locked down.** Only the SecureCloud server can read the tables. Supabase's public web access to the database is switched off for every table, and vault files are encrypted on top of that.
- **Kept awake.** Free Supabase projects pause after a week without use, so an automatic daily health check keeps the database active.
- **Size limit.** The free database holds about **500 MB in total**, including file contents, so keep demo uploads small. Each upload is also capped in size.

Running it on your own computer? It uses a small database file and a folder on your disk instead (see below), and you can point it at your own PostgreSQL database at any time. For your own online copy, see [Put your own copy online](#put-your-own-copy-online).

## Built with

**Backend:** Python, FastAPI, SQLAlchemy, LightGBM (machine learning) · **Frontend:** React, Vite, Tailwind CSS · **Hosting:** Docker on Render · **Storage:** PostgreSQL on Supabase for the live site (records and file contents); SQLite and local disk when run on your own computer; optional S3-compatible storage for large volumes

## Run it on your own computer

You need Python 3.11+ and Node.js 20+.

```bash
pip install -r requirements-dev.txt
npm --prefix frontend ci
npm --prefix frontend run build
python backend/run.py
```

Then open <http://127.0.0.1:8000>. Your data is saved on your computer, in `securecloud.db` and the `storage/` folder inside the project. Two demo accounts are created automatically:

| Portal | Email | Password |
|---|---|---|
| User | `analyst@securecloud.com` | `UserPass123!` |
| Admin | `admin@securecloud.com` | `AdminPass123!` |

These defaults are for trying it on your own computer. Before putting a copy online, set your own passwords with the `DEMO_ADMIN_PASSWORD` and `DEMO_USER_PASSWORD` settings. To limit who can create admin accounts, set `ADMIN_REGISTRATION_CODE` (an invite code) or `ALLOW_ADMIN_SELF_REGISTRATION=false`.

## Put your own copy online

1. Create a free project at [supabase.com](https://supabase.com).
2. In the project, click **Connect** and copy the **Session pooler** connection string. Replace `[YOUR-PASSWORD]` (including the brackets) with your database password.
3. Click **[Deploy to Render](https://render.com/deploy?repo=https://github.com/S-Mitun/SECURECLOUD)** and paste that string into the `DATABASE_URL` field. The free plan is enough.

That single setting makes everything permanent: the app creates its tables on first start and stores both records and files in your database. If you leave `DATABASE_URL` empty, the site still works, but everything is erased whenever the server restarts.

Need more than 500 MB? Add an S3-compatible bucket (such as Cloudflare R2 or Supabase Storage) with the `S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` and `S3_BUCKET` settings. File contents then go to the bucket, and accounts stay in the database.

## Learn more

- 📘 **[Project overview guide](docs/SecureCloud_Project_Overview_Guide.docx)**: a plain-language explanation for stakeholders and evaluators.
- 🛠️ **[Developer guide](docs/DEVELOPER_GUIDE.md)**: architecture, security design, configuration, testing, deployment and the roadmap.
- 🩺 **[Live status](https://securecloud-xur0.onrender.com/health)**: whether the demo server and its components are running.

---

Released under the MIT License.
