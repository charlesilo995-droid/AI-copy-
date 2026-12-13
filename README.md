# AI Copy

AI Copy is a mobile-first creator studio prototype for turning authorized audio into an original short-form video concept.

## Live Cloudflare Pages site\n\nhttps://ai-copy-studio-f19.pages.dev\n\nThe project is connected to the `main` branch. Each push triggers a deployment.\n\n## Backend foundation

- Cloudflare D1 database: `ai-copy-db`
- Database tables for users, sessions, saved projects and video-generation jobs
- Pages Functions API for account registration, sign-in, sign-out, session lookup and project saving
- Passwords are hashed server-side with PBKDF2; session tokens are stored as SHA-256 hashes and delivered in HttpOnly, Secure, SameSite cookies
- API health endpoint: `/api/health`

**Still pending:** email verification and password-reset email delivery are not enabled yet. Account creation currently works without verified-email enforcement. Audio/reference files are not uploaded or stored yet; local browser previews are temporary. Do not use this prototype as a production account or media-storage service until those controls are completed.

## Current prototype

- Responsive dark creator dashboard
- Local audio file selection and playback preview
- Visual style selection
- Creative prompt input
- Optional image/video reference preview
- Export target guidance for TikTok, Instagram Reels, YouTube Shorts and Facebook Reels
- Three-scene storyboard builder for each selected creative style\n- Copyable production prompt for a future video-generation provider\n- Sign-in and account creation interface connected to the API\n- Save-project action for signed-in users\n- Clear notice that AI rendering and social publishing integrations are not connected yet

**Important:** The current version is a front-end prototype. It does not yet generate AI videos, upload media to a server, or publish to social accounts. Do not treat the Generate button as a completed rendering service.

## Deploy on Cloudflare Pages

1. Open Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git.
2. Select the `charlesilo995-droid/AI-copy-` GitHub repository.
3. Choose the `main` branch.
4. Framework preset: **None**.
5. Build command: leave blank.
6. Build output directory: `/`.
7. Save and deploy.

Every push to `main` can then trigger a new Pages deployment.

## Next engineering milestones

1. Add authenticated user accounts and a database for projects and generation jobs.
2. Add private object storage for user audio and reference media.
3. Connect a licensed AI video-generation provider through server-side Cloudflare Workers.
4. Add job status, retries, usage limits and secure billing before enabling paid generation.
5. Add official, authorized social publishing integrations where each platform supports them.

Never put provider API keys in browser code or commit them to GitHub. Store secrets in Cloudflare environment variables/secrets.
