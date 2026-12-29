# Terms of Service

**Effective Date:** 2026-12-29

By accessing or using **PatchPilot × Detonate** (the "Service"), you agree to these Terms of Service.

## 1. Service Description

PatchPilot × Detonate provides automated static pull-request analysis and isolated runtime verification in ephemeral sandboxes to help engineering teams identify security, logic, and supply-chain risks before merging code.

## 2. Accounts & Authorization

- You must sign in with an authorized GitHub or Google account and only connect repositories you own or are explicitly authorized to administer.
- You are responsible for maintaining the security of your account credentials and any GitHub App installations linked to your account.

## 3. Bring Your Own Key (BYOK)

- When you provide an LLM provider API key (Gemini, OpenRouter, OpenAI, or Anthropic), you remain solely responsible for compliance with that provider's terms, usage quotas, and billing.
- The Service encrypts BYOK credentials at rest and uses them exclusively to perform pull-request analysis on your behalf.

## 4. Automated Verdicts & No Warranty

- Verification verdicts (`Safe to merge`, `Needs a look`, `Blocked`) and suggested code patches are decision-support signals, not a guarantee of absolute security or correctness.
- **THE SERVICE IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, OR NON-INFRINGEMENT.** You remain responsible for final code review and merge decisions.

## 5. Limitation of Liability

To the maximum extent permitted by applicable law, the authors and contributors of PatchPilot × Detonate shall not be liable for any indirect, incidental, special, consequential, or punitive damages, or any loss of data, profits, or revenue arising from your use of the Service.

## 6. Acceptable Use & Termination

Your use of the Service is subject to the [Acceptable Use Policy](./ACCEPTABLE_USE_POLICY.md). We may suspend or terminate access immediately if you violate these Terms or attempt to compromise sandbox or Control Plane isolation.
