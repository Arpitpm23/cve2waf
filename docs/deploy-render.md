# Deploy on Render (free demo)

Render's free web-service plan can host CVE2WAF as a real Docker web app: the UI, API, SSE
stream, evidence collection and live probe all work. The included Blueprint is a **public demo**
with no login. It is not suitable for production or for sensitive targets.

## One shared instance, not one per user

Render free runs **one instance shared by every visitor**. It cold-starts on the first request
after 15 minutes of inactivity, but it does not create an isolated instance per user or per run.
`CVE2WAF_MAX_CONCURRENT_RUNS=1` serialises analyses, and provider keys are held only for the
lifetime of their job, but all jobs share the same process and 512 MB of memory.

If you need per-user isolation, run one service per user/team, self-host the container, or use a
platform that supports isolated jobs. The free Render plan is a shared demo, not a multi-tenant
sandbox.

## What the free plan gives you

| Resource | Free plan |
|---|---|
| Compute | 0.1 CPU, 512 MB RAM |
| Public URL | `https://<service>.onrender.com` |
| Custom domain | Yes, with managed TLS |
| HTTP/SSE response time | Up to 100 minutes |
| Idle behaviour | Spins down after 15 minutes without inbound traffic; ~1 minute cold start |
| Filesystem | Ephemeral — runs are lost on restart, redeploy or spin-down |
| Persistent disk | Not available on free |
| Instance hours | 750 per workspace per month |
| Outbound traffic | Counts against the workspace allowance; unusual volume can suspend a free service |

The app keeps jobs in memory and writes completed artifacts to `CVE2WAF_RUNS_DIR`. On free
Render that directory is ephemeral, so download reports before the service restarts.

## One-click Blueprint

1. Sign in to [Render](https://dashboard.render.com).
2. Choose **New → Blueprint** and connect the `Arpitpm23/cve2waf` repository.
3. Apply the Blueprint and wait for the Docker build.
4. Open the `onrender.com` URL. No login is required; visitors use their own provider keys.

The Blueprint already sets the safe defaults:

- `CVE2WAF_ALLOW_PRIVATE_TARGETS=0` — no loopback, private or link-local targets.
- `CVE2WAF_ALLOW_SERVER_KEYS=0` — every run must supply its own provider key.
- one concurrent run and a small job/evidence budget for the 512 MB instance.
- no authentication — the demo is open to anyone with the URL.

To gate the demo later, set both `CVE2WAF_BASIC_AUTH_USER` and
`CVE2WAF_BASIC_AUTH_PASSWORD` in the Render dashboard. You can also put Cloudflare Access or
another authenticating proxy in front.

## Manual web-service setup

If you prefer the dashboard over the Blueprint:

1. **New → Web Service**, connect the repository, and choose **Docker**.
2. Select the **Free** instance type.
3. Set **Health Check Path** to `/api/health`.
4. Add the environment variables from `render.yaml`.
5. Deploy.

Render sets `PORT=10000`; the Dockerfile listens on `${PORT:-8000}` and its health check follows
the same variable.

## Security checklist

- Keep `CVE2WAF_ALLOW_PRIVATE_TARGETS=0`. The app still blocks cloud-metadata and link-local
  addresses unconditionally, but public deployments must not reach private networks.
- Keep `CVE2WAF_ALLOW_SERVER_KEYS=0` so visitors cannot spend a shared provider key.
- The public demo can be used as a request relay. If it attracts abuse, enable Basic auth,
  put Cloudflare Access / rate limiting in front, or disable the live probe and keep the
  evidence-only flow.
- Use a scoped provider key with a hard spending limit for each run.
- Remember that the authorisation checkbox is an attestation, not a technical control. Users
  must only test systems they are allowed to test.
- Do not put real customer data or long-lived credentials in run artifacts.

For stricter isolation, add an allow-list of test-site domains at your proxy or fork, or disable
the live probe on the public instance and use the evidence-only flow.

## Persistent runs and production

The free plan is not production-grade. For an always-on deployment:

- Upgrade to a paid Render instance and attach a persistent disk at `/data/runs`, or
- Use a small VPS (for example Oracle Cloud's Always Free ARM instance) with Docker and a
  reverse proxy, or
- Run the container on Google Cloud Run with Cloud Storage for artifacts.

In every case, put authentication, TLS, rate limiting and egress policy in front of the probe.

## Custom domain

In Render, open the service → **Settings → Custom Domains**, add your domain, and create the
CNAME/A records Render shows. TLS is managed automatically. Set `CVE2WAF_PUBLIC_URL` to the
public URL if you want OpenRouter attribution.
