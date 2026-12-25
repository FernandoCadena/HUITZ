---
name: bb-business-logic
description: "Business-logic testing workflow (ported from HexStrike AI): auth bypass, authorization flaws, business-process manipulation and input-validation bypass — mostly manual reasoning, not scanners. Invoke when the app has auth, roles, carts/orders, or multi-step flows that automated scanners miss."
phase: exploitation
offensive: true
tags: [bugbounty, business-logic, auth, authorization, race-condition, idor]
---

# Business-logic testing

Scanners miss logic bugs — these need reasoning about the app's intended flow and
then breaking an assumption. Work the categories; most are manual. Prove each by
effect (you reached a state/resource you should not).

## Authentication bypass
- Password-reset token reuse / predictability / no expiry.
- JWT algorithm confusion (`alg:none`, HS/RS confusion) — `jwt_tool` or manual.
- Session fixation; session not rotated after login.
- OAuth flow manipulation (redirect_uri, state, code reuse).

## Authorization flaws
- Horizontal privesc: access another user's object (IDOR on the discovered params).
- Vertical privesc: reach admin functions as a low-priv user.
- RBAC bypass: force-browse role-gated endpoints; tamper role in token/cookie.

## Business-process manipulation
- **Race conditions**: fire the same state-changing request concurrently (coupon,
  balance, withdrawal). Prove a double-spend / limit bypass.
- Price / quantity manipulation (negative, overflow, decimal, currency).
- Workflow state manipulation: skip or reorder steps (pay→ship without pay).

## Input-validation bypass
- File-upload restriction bypass (see `bb-file-upload`).
- Content-Type / size-limit bypass.

## Discipline
- These are intrusive against real state — stay in scope, use approval gates for
  anything that changes server data, and prove the effect (the unauthorized
  object, the extra item, the skipped payment). record_finding with that effect.

Credit: workflow design adapted from HexStrike AI (MIT); see this folder's NOTICE.
