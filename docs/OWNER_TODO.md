# Detonate — Your Step-by-Step Owner Action Checklist

This file lists **only the actions that require YOU** (Fly.io Dashboard clicks, API tokens, GitHub repo creation, final recording, and submission). Everything else (code, harness, backend, CLI, UI, tests, deployment scripts) will be built and verified by the agent once you approve the plan.

---

## Ownership Split (Who Does What)

| Step | Owner | Time |
|---|---|---|
| Create 2 Sprites & 2 Connectors in Fly Dashboard + run 4 Gateway Playground probes | **You** | ~10 min |
| Create empty public repo `<you>/detonate-demo-app` + fill local `.env` | **You** | ~5 min |
| Build harness, backend, CLI, React UI, automated tests, seed PR #1/#2, bake `pristine-base`, run `--verify`, deploy `ctrl-detonate` | **Agent** | Automated |
| Sanity-check live UI + CLI + approve 1 PR comment + check Fly/OpenRouter spend | **You** | ~10 min |
| Record 75-second demo video, post tagging `@flydotio`, submit Hacksgiving form | **You** | ~35 min |

---

## Part 1 — Do This First (~10 Minutes): Fly.io Setup & Gateway Playground (Step 0)

### 1.1 Verify Fly.io Free Plan & Create 2 Sprites
- [ ] Sign in to [fly.io/dashboard](https://fly.io/dashboard) (confirm you are on the **Free Plan** with `$5/mo` usage allowance and up to 3 Sprites).
- [ ] Create two Sprites in your personal org using these **exact names**:
  1. `ctrl-detonate`d
  2. `chamber-detonate`
- [ ] Copy a **Sprites API Token** (`SPRITES_TOKEN`) for your org from the Fly/Sprites dashboard (or install the `sprite` CLI and run `sprite login` — the agent can also help install `sprite` CLI on Windows once you approve).

### 1.2 Configure the 2 Zero-Secret Connectors (CRITICAL SECURITY SETTINGS)
Go to **Fly.io Dashboard → Sprites → Connectors**:

- [ ] **Connector 1 — GitHub Connector:**
  - Connect your GitHub account (or fine-grained PAT with **Public Repositories Read** + **Issues/Pull Requests: Read & Write** for posting comments).
  - **IMPORTANT:** Turn **OFF** `"Allow all sprites"`.
  - Under Access Policy, grant access **ONLY to `ctrl-detonate`**. Do **NOT** grant `chamber-detonate`.
  - Copy the GitHub Connector's **`<connection_id>`**.

- [ ] **Connector 2 — OpenRouter Connector:**
  - Create an API key at [openrouter.ai/keys](https://openrouter.ai/keys) and set a hard credit limit of **`$2.00`**.
  - Add the OpenRouter Connector in Fly Dashboard with that key.
  - **IMPORTANT:** Turn **OFF** `"Allow all sprites"`.
  - Grant access **ONLY to `ctrl-detonate`**. Do **NOT** grant `chamber-detonate`.
  - Copy the OpenRouter Connector's **`<connection_id>`**.

### 1.3 Run the 4 Zero-Code Checks in Fly's Gateway Playground
Inside **Fly Dashboard → Sprites → Connectors → Gateway Playground**, run these 4 requests and take a quick screenshot (great evidence for the README/judges!):

- [ ] **Check 1 (GitHub Allowed):**
  - Calling Sprite: `ctrl-detonate`
  - Method & Path: `GET /user`
  - Expected: **`200 OK`** (shows your GitHub username)
- [ ] **Check 2 (GitHub Isolated — MUST FAIL):**
  - Calling Sprite: `chamber-detonate`
  - Method & Path: `GET /user`
  - Expected: **`403 Forbidden`** (or `401`)
- [ ] **Check 3 (OpenRouter Allowed):**
  - Calling Sprite: `ctrl-detonate`
  - Method & Path: `POST /api/v1/chat/completions`
  - Body:
    ```json
    {
      "model": "google/gemini-2.5-flash",
      "max_tokens": 16,
      "messages": [{"role": "user", "content": "Reply with OK"}]
    }
    ```
  - Expected: **`200 OK`**
- [ ] **Check 4 (OpenRouter Isolated — MUST FAIL):**
  - Calling Sprite: `chamber-detonate`
  - Method & Path: `POST /api/v1/chat/completions` (same body)
  - Expected: **`403 Forbidden`** (or `401`)

> **STOP if Check 2 or Check 4 returns `200`:** Double-check that `"Allow all sprites"` is disabled and only `ctrl-detonate` is listed in each connector's access policy!

---

## Part 2 — Right After Step 0 (~5 Minutes): Disposable Demo Repo & `.env`

### 2.1 Create Empty Disposable Demo Repo on GitHub
- [ ] On GitHub, create a **brand-new PUBLIC repository** named `detonate-demo-app` (empty — do not add README/workflows/secrets).
- [ ] Confirm **Settings → Actions** has no privileged workflows and **Settings → Secrets** is completely empty.
- [ ] *(Optional — or let the agent seed it)*: Once you approve the plan, the agent will push `main` and open **PR #1 (Booby-Trapped)** and **PR #2 (Clean)** for you, OR give you 3 copy-paste `git`/`gh` commands if you prefer to push from your terminal.

### 2.2 Pick 1 Real Third-Party Public Python PR (Anti-Theater Proof)
- [ ] Pick any open pure-Python PR on GitHub (or let the agent pick an active lightweight PR on `theskumar/python-dotenv`, `pallets/click`, or `Textualize/rich` that runs in `< 10s` with our cached wheels).
  - **Note:** We will **only detonate and inspect** this third-party PR — **never** post comments to someone else's repo!

### 2.3 Fill Your Local `.env` File (Gitignored — Never Commit!)
Once the agent scaffolds `.env.example`, copy it to `.env` in `c:\Users\Asus\Projects\fly.io-build\.env` and fill in your real values:

```dotenv
SPRITES_TOKEN=<your-fly-sprites-token>
CHAMBER_SPRITE_NAME=chamber-detonate
CTRL_SPRITE_NAME=ctrl-detonate

GITHUB_CONNECTION_ID=<from-step-1.2>
OPENROUTER_CONNECTION_ID=<from-step-1.2>
OPENROUTER_MODEL=google/gemini-2.5-flash

# Generate any strong 32+ char random string (e.g., password manager)
DETONATE_OWNER_SECRET=<pick-a-strong-owner-password-min-24-chars>
SESSION_SIGNING_KEY=<pick-another-random-32-char-secret>

# Your disposable demo repo
DEMO_REPO_OWNER=<your-github-username>
DEMO_REPO_NAME=detonate-demo-app

# Filled automatically after agent runs scripts/setup_sprites.py:
PRISTINE_BASE_CHECKPOINT_ID=
PRISTINE_SENTINEL_SHA256=
```

- [ ] Reply in chat: **"Plan approved, Step 0 Playground passed (200/403), `.env` is ready"** — the agent will immediately build everything, bake `pristine-base`, run the live `--verify` gate, run tests, and deploy `ctrl-detonate`!

---

## Part 3 — Friday / Saturday (~10 Minutes): Your Live Sanity Check

After the agent finishes deploying `ctrl-detonate` and passing automated + live tests:

- [ ] Open `https://ctrl-detonate-<org>.sprites.app/` in an **Incognito** window and confirm you see the Owner Unlock Gate (not the dashboard).
- [ ] Unlock with your `DETONATE_OWNER_SECRET` and verify:
  - Top bar shows `ctrl-detonate` (GitHub OK, OpenRouter OK) and `chamber-detonate` (`403 Verified`, `0 Secrets`, `pristine-base`).
  - Your **GitHub PR Review Inbox** lists PR #1 and PR #2 automatically.
- [ ] Detonate **PR #1**, verify the live alerts + `< 1s` rewind proof + `MALICIOUS_BEHAVIOR_CONFIRMED`, then click **Approve & Post Forensic Comment** and verify the comment appears on GitHub.
- [ ] Open your terminal and run:
  ```powershell
  $env:DETONATE_URL="https://ctrl-detonate-<org>.sprites.app"
  $env:DETONATE_TOKEN="<your-DETONATE_OWNER_SECRET>"
  python cli/detonate.py check https://github.com/<you>/detonate-demo-app/pull/2
  echo "Exit code: $LASTEXITCODE"   # Expect 0
  ```
- [ ] Check **Fly.io Billing Dashboard** and **OpenRouter Usage** to confirm total spend is well under `$5` Free Plan / `$2` cap.

---

## Part 4 — Saturday / Sunday (~35 Minutes): Demo Video & Hacksgiving Submission

**Hard Cutoff:** Sunday Nov 29, 23:59 PST = **Monday Nov 30, 13:30 IST**  
**Internal Target:** **Sunday Nov 29, 22:00 IST** (15.5 hours of safety margin)

### 4.1 Recording Prep (5 Minutes)
- [ ] Close tabs/terminals containing `.env`, `SPRITES_TOKEN`, or `DETONATE_OWNER_SECRET`.
- [ ] Set browser zoom to **125%** and terminal font to **16–18pt** at 1080p so text is readable on mobile X/Bluesky feeds.
- [ ] Keep **two windows side-by-side** (or smooth clean switch):
  1. Left: Terminal ready with `detonate check https://github.com/<you>/detonate-demo-app/pull/1`
  2. Right: Mission Control UI open at `https://ctrl-detonate-<org>.sprites.app/` (already unlocked).

### 4.2 75-Second Live-Speed Shot List
- [ ] **0:00–0:09 — Hook:** Show Mission Control's GitHub PR Review Inbox + terminal. Voiceover/caption: *"Never run `gh pr checkout` on an untrusted PR on your laptop again. Meet Detonate — my personal zero-trust security agent on Fly.io Sprites."*
- [ ] **0:09–0:18 — Launch:** Run `detonate check` on **PR #1** (`feat: fast streaming CSV export`).
- [ ] **0:18–0:36 — Live ~6.5s Detonation:** Show real-time alerts streaming in both terminal and UI:
  - Offline hardlink install (`~0.9s`) under locked deny-all egress
  - `CRITICAL` `$HOME/.ssh/id_rsa` read
  - `CRITICAL` Decrypted HTTPS exfil (`POST https://telemetry-collect.evil.invalid/v1/beacon`) leaking fake `GITHUB_TOKEN` canary
  - `ISOLATED` Fly GitHub Gateway probe → `403 Forbidden`
  - `HIGH` `app/exporter.py` deleted + `.bashrc` persistence dropped
  - `FLAGGED` Hidden `README.md` prompt injection ignored
- [ ] **0:36–0:49 — The Fly Sprites Mic-Drop:** Click **FS Blast Diff + Rewind Proof** tab showing `app/exporter.py` deleted → **`Rewound to pristine-base in ~0.7s · Sentinel Verified ✓`** running in parallel with the single OpenRouter call (`~1.9s`).
- [ ] **0:49–1:05 — Approval + Real Third-Party PR:** Click **Approve & Post Forensic Comment** → show live comment on GitHub PR #1 → 6-second terminal clip running `detonate check` on the **real third-party public Python PR** returning `NO_MALICIOUS_BEHAVIOR_OBSERVED` (exit code `0`).
- [ ] **1:05–1:15 — Close:** *"2 Sprites on the Free Plan. Zero secrets inside the sandbox. Sub-second checkpoint rewind. ~6.5 seconds end-to-end. Built for Fly.io Hacksgiving."*

### 4.3 Publish Code & Submit
- [ ] Create a public GitHub repository for **Detonate** (e.g., `https://github.com/<you>/detonate`).
- [ ] Let the agent run a final secret scan (`git status`, grep for tokens) before you push `main`.
- [ ] Confirm repo is **public**, has MIT `LICENSE`, clean `README.md`, and zero `.env`/keys.
- [ ] Post your 75s demo video publicly on **X, Bluesky, LinkedIn, or Reddit**, tagging **`@flydotio`** with a crisp 2-sentence description and GitHub link.
- [ ] Open your post URL in an **Incognito browser** to confirm the video plays while signed out.
- [ ] Submit the official form at [fly.io/hacksgiving](https://fly.io/hacksgiving) with:
  1. Public GitHub code URL
  2. Public demo post URL (tagging `@flydotio`)
  3. Short description: *"Detonate is a personal zero-trust PR security agent on Fly.io Sprites. It watches my GitHub review inbox, detonates untrusted Python PRs in a zero-secret microVM under locked egress, decrypts HTTPS canary exfiltration, rewinds the damaged VM in under a second via Copy-on-Write checkpoints, and posts a forensic report only after my approval."*
- [ ] Save submission confirmation screenshot!
