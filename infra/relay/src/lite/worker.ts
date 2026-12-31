/* oxlint-disable effecttsgo/global-date, effecttsgo/global-console, effecttsgo/crypto-random-uuid -- A plain Worker outside the relay's Effect runtime. */
// One-person Cloudflare Worker relay over D1 using shared secrets instead of Clerk.
// Publish and DPoP proofs are not verified: RELAY_ENVIRONMENT_CREDENTIAL and RELAY_CLIENT_SECRET
// are the trust boundary, every registered device is the owner's, and connect.ts handles tunnels.

import type {
  RelayAgentActivityAggregateState,
  RelayAgentActivityState,
  RelayAgentAwarenessPreferences,
  RelayDeliveryResult,
} from "@t3tools/contracts/relay";

import {
  makeAggregateState,
  TERMINAL_AGENT_ACTIVITY_DISPLAY_TTL_MS,
} from "../agentActivity/agentActivityAggregate.ts";
import {
  isExpiredAgentActivityState,
  isTerminalPhase,
} from "../agentActivity/agentActivityPayloads.ts";
import * as Apns from "./apns.ts";
import * as Connect from "./connect.ts";
import { chooseDelivery, type Delivery, type Target } from "./deliver.ts";

export interface Env {
  readonly DB: D1Database;
  readonly RELAY_CLIENT_SECRET: string;
  readonly RELAY_ENVIRONMENT_CREDENTIAL: string;
  readonly APNS_TEAM_ID: string;
  readonly APNS_KEY_ID: string;
  readonly APNS_PRIVATE_KEY: string;
  /** Ed25519 PKCS#8 PEM; servers hold its public half as their `cloudMintPublicKey`. */
  readonly RELAY_MINT_PRIVATE_KEY: string;
  /** Lets the owner's admin page read the relay's state (GET /v1/admin/state); optional. */
  readonly RELAY_ADMIN_TOKEN?: string;
}

const ACCESS_TOKEN_TTL_SECONDS = 60 * 60;
const CLIENT_SCOPES = new Set(["mobile:registration", "environment:connect", "environment:status"]);
const PHASES = new Set([
  "starting",
  "running",
  "waiting_for_approval",
  "waiting_for_input",
  "completed",
  "failed",
  "stale",
]);

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

const unauthorized = () => json({ _tag: "RelayUnauthorizedError", message: "Unauthorized." }, 401);
const badRequest = (message: string) => json({ _tag: "RelayBadRequestError", message }, 400);

const encoder = new TextEncoder();

async function sameSecret(a: string, b: string): Promise<boolean> {
  if (!a || !b) return false;
  // Compare digests so the comparison takes the same time whatever the lengths.
  const [x, y] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  // Workers add timingSafeEqual to SubtleCrypto; fall back to constant-time XOR in Node tests.
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (a: ArrayBuffer, b: ArrayBuffer) => boolean;
  };
  if (subtle.timingSafeEqual) return subtle.timingSafeEqual(x, y);
  const bx = new Uint8Array(x);
  const by = new Uint8Array(y);
  let diff = bx.length ^ by.length;
  for (let i = 0; i < bx.length; i += 1) diff |= bx[i]! ^ by[i]!;
  return diff === 0;
}

async function hmac(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
  return Array.from(signature, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** An access token is `t3l.<expiry>.<hmac>`, so the relay keeps no session table. */
async function issueAccessToken(env: Env, nowSeconds: number): Promise<string> {
  const expires = nowSeconds + ACCESS_TOKEN_TTL_SECONDS;
  return `t3l.${expires}.${await hmac(env.RELAY_CLIENT_SECRET, `access:${expires}`)}`;
}

async function verifyAccessToken(
  env: Env,
  header: string | null,
  nowSeconds: number,
): Promise<boolean> {
  const token = header?.replace(/^(DPoP|Bearer)\s+/i, "").trim() ?? "";
  const [prefix, expires, signature] = token.split(".");
  if (prefix !== "t3l" || !expires || !signature || Number(expires) < nowSeconds) return false;
  return sameSecret(signature, await hmac(env.RELAY_CLIENT_SECRET, `access:${expires}`));
}

function bearer(request: Request): string {
  return (
    request.headers
      .get("authorization")
      ?.replace(/^Bearer\s+/i, "")
      .trim() ?? ""
  );
}

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** The published state, checked loosely: a newer server may add fields this relay doesn't know. */
function parseState(
  value: unknown,
  environmentId: string,
  threadId: string,
): RelayAgentActivityState | null | "invalid" {
  if (value === null) return null;
  if (typeof value !== "object") return "invalid";
  const state = value as Record<string, unknown>;
  const required = [
    "projectTitle",
    "threadTitle",
    "headline",
    "modelTitle",
    "updatedAt",
    "deepLink",
  ];
  if (
    state.environmentId !== environmentId ||
    state.threadId !== threadId ||
    typeof state.phase !== "string" ||
    !PHASES.has(state.phase) ||
    !required.every((field) => nonEmpty(state[field]))
  ) {
    return "invalid";
  }
  return state as unknown as RelayAgentActivityState;
}

function parseJson<T>(text: string | null): T | null {
  if (text === null) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

async function activeStates(env: Env): Promise<RelayAgentActivityState[]> {
  const { results } = await env.DB.prepare("SELECT state_json FROM activity_rows").all<{
    state_json: string;
  }>();
  return results.flatMap((row) => {
    const state = parseJson<RelayAgentActivityState>(row.state_json);
    return state ? [state] : [];
  });
}

interface TargetRow {
  device_id: string;
  bundle_id: string | null;
  aps_environment: string | null;
  push_token: string | null;
  preferences_json: string;
  activity_push_token: string | null;
  armed_at: string | null;
  last_aggregate_json: string | null;
  last_delivery_at: string | null;
}

async function targets(env: Env, deviceId?: string): Promise<TargetRow[]> {
  const sql = `SELECT d.device_id, d.bundle_id, d.aps_environment, d.push_token, d.preferences_json,
      l.activity_push_token, l.armed_at, l.last_aggregate_json, l.last_delivery_at
    FROM devices d LEFT JOIN live_activities l ON l.device_id = d.device_id
    WHERE d.platform = 'ios'${deviceId ? " AND d.device_id = ?1" : ""}`;
  const statement = deviceId ? env.DB.prepare(sql).bind(deviceId) : env.DB.prepare(sql);
  return (await statement.all<TargetRow>()).results;
}

function toTarget(row: TargetRow): Target {
  return {
    deviceId: row.device_id,
    pushToken: row.push_token,
    preferences: parseJson<RelayAgentAwarenessPreferences>(row.preferences_json),
    activityPushToken: row.activity_push_token,
    armedAt: row.armed_at,
    lastAggregate: parseJson<RelayAgentActivityAggregateState>(row.last_aggregate_json),
    lastDeliveryAt: row.last_delivery_at,
  };
}

function liveActivityEnvironmentId(target: Target): string | undefined {
  const value = target.preferences?.liveActivityEnvironmentId;
  return nonEmpty(value) ? value.trim() : undefined;
}

function credentials(env: Env): Apns.ApnsCredentials {
  return { teamId: env.APNS_TEAM_ID, keyId: env.APNS_KEY_ID, privateKeyPem: env.APNS_PRIVATE_KEY };
}

async function deliver(
  env: Env,
  row: TargetRow,
  delivery: Delivery,
  now: Date,
): Promise<RelayDeliveryResult> {
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const request =
    delivery.kind === "push_notification"
      ? Apns.notificationRequest(delivery.notification)
      : delivery.kind === "live_activity_update"
        ? Apns.liveActivityRequest({
            event: "update",
            state: delivery.aggregate,
            alert: delivery.alert,
            nowSeconds,
          })
        : Apns.liveActivityRequest({ event: "end", state: null, alert: null, nowSeconds });
  const result = await Apns.send(
    credentials(env),
    {
      token: delivery.token,
      bundleId: row.bundle_id ?? "",
      environment: row.aps_environment === "sandbox" ? "sandbox" : "production",
    },
    request,
    nowSeconds,
  );
  const at = now.toISOString();
  if (result.ok && delivery.kind === "live_activity_update") {
    await env.DB.prepare(
      "UPDATE live_activities SET last_aggregate_json = ?2, last_delivery_at = ?3 WHERE device_id = ?1",
    )
      .bind(row.device_id, JSON.stringify(delivery.aggregate), at)
      .run();
  } else if (
    delivery.kind !== "push_notification" &&
    (result.ok || Apns.isPermanentTokenFailure(result))
  ) {
    await env.DB.prepare(
      "UPDATE live_activities SET activity_push_token = NULL, last_aggregate_json = NULL, last_delivery_at = ?2, ended_at = ?2 WHERE device_id = ?1",
    )
      .bind(row.device_id, at)
      .run();
  } else if (delivery.kind === "push_notification" && Apns.isPermanentTokenFailure(result)) {
    await env.DB.prepare("UPDATE devices SET push_token = NULL WHERE device_id = ?1")
      .bind(row.device_id)
      .run();
  }
  if (!result.ok) {
    console.error("APNs delivery failed", {
      deviceId: row.device_id,
      kind: delivery.kind,
      status: result.status,
      reason: result.reason,
    });
  }
  return {
    deviceId: row.device_id,
    kind: delivery.kind,
    ok: result.ok,
    apnsStatus: result.status === 0 ? null : result.status,
    apnsReason: result.reason,
    apnsId: result.apnsId,
  };
}

/** Sends each target what it should get for `state` (null for a replay or a removed thread). */
async function fanOut(
  env: Env,
  rows: TargetRow[],
  state: RelayAgentActivityState | null,
  replay: boolean,
  publishedEnvironmentId?: string,
): Promise<RelayDeliveryResult[]> {
  const now = new Date();
  const nowMs = now.getTime();
  const states = await activeStates(env);
  const terminalState = state && isTerminalPhase(state) ? state : null;
  const aggregates = new Map<string | undefined, RelayAgentActivityAggregateState | null>();
  const aggregateFor = (environmentId: string | undefined) => {
    if (!aggregates.has(environmentId)) {
      aggregates.set(
        environmentId,
        makeAggregateState({
          environmentId,
          activeStates: states,
          terminalState,
          nowMs,
        }),
      );
    }
    return aggregates.get(environmentId) ?? null;
  };
  const results = await Promise.all(
    rows.map((row) => {
      const target = toTarget(row);
      const filterEnvironmentId = target.activityPushToken
        ? liveActivityEnvironmentId(target)
        : undefined;
      // An excluded publish can still send a normal notification without touching the filtered card.
      const excluded = Boolean(
        !replay &&
        publishedEnvironmentId &&
        filterEnvironmentId &&
        filterEnvironmentId !== publishedEnvironmentId,
      );
      const delivery = chooseDelivery({
        target: excluded ? { ...target, activityPushToken: null } : target,
        aggregate: excluded ? null : aggregateFor(filterEnvironmentId),
        state,
        nowMs,
        replay,
      });
      return delivery ? deliver(env, row, delivery, now) : null;
    }),
  );
  return results.filter((result): result is RelayDeliveryResult => result !== null);
}

async function publish(
  request: Request,
  env: Env,
  environmentId: string,
  threadId: string,
): Promise<Response> {
  if (!(await sameSecret(bearer(request), env.RELAY_ENVIRONMENT_CREDENTIAL))) return unauthorized();
  const body = parseJson<{ state?: unknown }>(await request.text());
  // `state: null` removes the thread, so a body without `state` must not read as one.
  if (body === null || typeof body !== "object" || !("state" in body)) {
    console.error("Rejected a publish without a state", { environmentId, threadId });
    return badRequest("A publish needs a state, or null to remove the thread.");
  }
  const state = parseState(body.state, environmentId, threadId);
  if (state === "invalid") {
    console.error("Rejected a publish the relay couldn't read", { environmentId, threadId });
    return badRequest("The agent activity state isn't one this relay can read.");
  }
  if (state) {
    await env.DB.prepare(
      `INSERT INTO activity_rows (environment_id, thread_id, state_json, updated_at) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT (environment_id, thread_id) DO UPDATE SET state_json = ?3, updated_at = ?4`,
    )
      .bind(environmentId, threadId, JSON.stringify(state), state.updatedAt)
      .run();
  } else {
    await env.DB.prepare("DELETE FROM activity_rows WHERE environment_id = ?1 AND thread_id = ?2")
      .bind(environmentId, threadId)
      .run();
  }
  const deliveries = await fanOut(env, await targets(env), state, false, environmentId);
  return json({ ok: true, deliveries });
}

async function exchangeToken(request: Request, env: Env): Promise<Response> {
  const form = new URLSearchParams(await request.text());
  if (!(await sameSecret(form.get("subject_token") ?? "", env.RELAY_CLIENT_SECRET)))
    return unauthorized();
  const scope = (form.get("scope") ?? "").trim();
  const scopes = scope.split(/\s+/).filter(Boolean);
  if (scopes.length === 0 || !scopes.every((name) => CLIENT_SCOPES.has(name))) {
    return json(
      {
        _tag: "RelayForbiddenError",
        message: `This relay grants ${[...CLIENT_SCOPES].join(", ")}.`,
      },
      403,
    );
  }
  return json({
    access_token: await issueAccessToken(env, Math.floor(Date.now() / 1000)),
    issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
    token_type: "DPoP",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    scope,
  });
}

async function registerDevice(request: Request, env: Env): Promise<Response> {
  const body = parseJson<Record<string, unknown>>(await request.text());
  if (!body || !nonEmpty(body.deviceId) || !nonEmpty(body.label) || !nonEmpty(body.platform)) {
    return badRequest("A device needs an id, a label and a platform.");
  }
  const optional = (value: unknown) => (nonEmpty(value) ? value.trim() : null);
  await env.DB.prepare(
    `INSERT INTO devices (device_id, label, platform, bundle_id, aps_environment, push_token, preferences_json, updated_at, registration_json)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
     ON CONFLICT (device_id) DO UPDATE SET label = ?2, platform = ?3, bundle_id = ?4, aps_environment = ?5,
       push_token = ?6, preferences_json = ?7, updated_at = ?8, registration_json = ?9`,
  )
    .bind(
      body.deviceId.trim(),
      body.label.trim(),
      body.platform.trim(),
      optional(body.bundleId),
      optional(body.apsEnvironment),
      optional(body.pushToken),
      JSON.stringify(body.preferences ?? null),
      new Date().toISOString(),
      // Kept for the app's device list; the tokens stay in their own columns only.
      JSON.stringify({ ...body, pushToken: undefined, pushToStartToken: undefined }),
    )
    .run();
  return json({ ok: true });
}

async function registerLiveActivity(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  const body = parseJson<Record<string, unknown>>(await request.text());
  if (!body || !nonEmpty(body.deviceId) || !nonEmpty(body.activityPushToken)) {
    return badRequest("A Live Activity needs a device id and a push token.");
  }
  const deviceId = body.deviceId.trim();
  const token = body.activityPushToken.trim();
  // Mirror the managed relay: a missing device cannot receive deliveries, so tell the app to re-register it.
  const device = await env.DB.prepare("SELECT device_id FROM devices WHERE device_id = ?1")
    .bind(deviceId)
    .first<{ device_id: string }>();
  if (!device) {
    return json(
      {
        _tag: "RelayMobileDeviceNotRegisteredError",
        code: "mobile_device_not_registered",
        traceId: crypto.randomUUID(),
      },
      404,
    );
  }
  // A new token is a new card: what the old one showed doesn't carry over.
  await env.DB.prepare(
    `INSERT INTO live_activities (device_id, activity_push_token, armed_at) VALUES (?1, ?2, ?3)
     ON CONFLICT (device_id) DO UPDATE SET
       armed_at = CASE WHEN activity_push_token IS ?2 THEN coalesce(armed_at, ?3) ELSE ?3 END,
       last_aggregate_json = CASE WHEN activity_push_token IS ?2 THEN last_aggregate_json ELSE NULL END,
       last_delivery_at = CASE WHEN activity_push_token IS ?2 THEN last_delivery_at ELSE NULL END,
       activity_push_token = ?2, ended_at = NULL`,
  )
    .bind(deviceId, token, new Date().toISOString())
    .run();
  // Paint the new card with what's happening now.
  ctx.waitUntil(targets(env, deviceId).then((rows) => fanOut(env, rows, null, true)));
  return json({ ok: true });
}

async function snapshot(env: Env, environmentId?: string): Promise<Response> {
  const states = await activeStates(env);
  const nowMs = Date.now();
  return json({
    aggregate: makeAggregateState({
      activeStates: states,
      terminalState: null,
      nowMs,
    }),
    ...(environmentId
      ? {
          liveActivityAggregate: makeAggregateState({
            environmentId,
            activeStates: states,
            terminalState: null,
            nowMs,
          }),
        }
      : {}),
  });
}

async function unregisterDevice(env: Env, deviceId: string): Promise<Response> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM live_activities WHERE device_id = ?1").bind(deviceId),
    env.DB.prepare("DELETE FROM devices WHERE device_id = ?1").bind(deviceId),
  ]);
  return json({ ok: true });
}

/** Every 5 minutes: forget expired and long-finished threads, and end cards with nothing left to show. */
async function sweep(env: Env): Promise<void> {
  const nowMs = Date.now();
  const { results } = await env.DB.prepare(
    "SELECT environment_id, thread_id, state_json FROM activity_rows",
  ).all<{
    environment_id: string;
    thread_id: string;
    state_json: string;
  }>();
  const stale = results.filter((row) => {
    const state = parseJson<RelayAgentActivityState>(row.state_json);
    if (!state || isExpiredAgentActivityState(state, nowMs)) return true;
    return (
      isTerminalPhase(state) &&
      nowMs - Date.parse(state.updatedAt) > TERMINAL_AGENT_ACTIVITY_DISPLAY_TTL_MS
    );
  });
  if (stale.length > 0) {
    await env.DB.batch(
      stale.map((row) =>
        env.DB.prepare(
          "DELETE FROM activity_rows WHERE environment_id = ?1 AND thread_id = ?2",
        ).bind(row.environment_id, row.thread_id),
      ),
    );
  }
  // An idle card gets no more publishes to clear its finished rows, so end it here.
  const idleBefore = new Date(nowMs - TERMINAL_AGENT_ACTIVITY_DISPLAY_TTL_MS).toISOString();
  const idle = (await targets(env)).filter(
    (row) => row.activity_push_token && (row.last_delivery_at ?? row.armed_at ?? "") < idleBefore,
  );
  if (idle.length === 0) return;
  const states = await activeStates(env);
  const toEnd = idle.filter(
    (row) =>
      makeAggregateState({
        environmentId: liveActivityEnvironmentId(toTarget(row)),
        activeStates: states,
        terminalState: null,
        nowMs,
      }) === null,
  );
  if (toEnd.length > 0) await fanOut(env, toEnd, null, true);
}

async function environmentRow(
  env: Env,
  environmentId: string,
): Promise<Connect.EnvironmentRow | null> {
  return env.DB.prepare(
    "SELECT environment_id, label, http_base_url, ws_base_url, lan_url, linked_at FROM environments WHERE environment_id = ?1",
  )
    .bind(environmentId)
    .first<Connect.EnvironmentRow>();
}

/** A server says where the app finds it: its tunnel and, optionally, its LAN address. */
async function registerEnvironment(
  request: Request,
  env: Env,
  environmentId: string,
): Promise<Response> {
  if (!(await sameSecret(bearer(request), env.RELAY_ENVIRONMENT_CREDENTIAL))) return unauthorized();
  const body = parseJson<Record<string, unknown>>(await request.text());
  const httpBaseUrl = nonEmpty(body?.httpBaseUrl) ? body.httpBaseUrl.trim() : "";
  if (!body || !nonEmpty(body.label) || !httpBaseUrl.startsWith("https://")) {
    return badRequest("An environment needs a label and an https tunnel URL.");
  }
  const base = new URL(httpBaseUrl);
  const wsBaseUrl = new URL(base);
  wsBaseUrl.protocol = "wss:";
  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO environments (environment_id, label, http_base_url, ws_base_url, lan_url, linked_at, updated_at, runtime_json)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)
     ON CONFLICT (environment_id) DO UPDATE SET label = ?2, http_base_url = ?3, ws_base_url = ?4, lan_url = ?5,
       updated_at = ?6, runtime_json = ?7`,
  )
    .bind(
      environmentId,
      body.label.trim(),
      base.toString(),
      wsBaseUrl.toString(),
      nonEmpty(body.lanUrl) ? body.lanUrl.trim() : null,
      now,
      body.endpointRuntime && typeof body.endpointRuntime === "object"
        ? JSON.stringify(body.endpointRuntime)
        : null,
    )
    .run();
  return json({ ok: true });
}

async function listEnvironments(env: Env): Promise<Response> {
  const { results } = await env.DB.prepare(
    "SELECT environment_id, label, http_base_url, ws_base_url, lan_url, linked_at FROM environments ORDER BY linked_at",
  ).all<Connect.EnvironmentRow>();
  return json({ environments: results.map(Connect.recordOf) });
}

async function listDevices(env: Env, version: 1 | 2): Promise<Response> {
  const { results } = await env.DB.prepare(
    "SELECT device_id, label, platform, preferences_json, registration_json, updated_at FROM devices ORDER BY updated_at DESC",
  ).all<{
    device_id: string;
    label: string;
    platform: string;
    preferences_json: string;
    registration_json: string | null;
    updated_at: string;
  }>();
  const devices = results.flatMap((row) => {
    const registration = parseJson<Record<string, unknown>>(row.registration_json) ?? {};
    const preferences = parseJson<RelayAgentAwarenessPreferences>(row.preferences_json);
    const iosMajorVersion =
      typeof registration.iosMajorVersion === "number" ? registration.iosMajorVersion : null;
    // Version 1 clients decode iOS devices only.
    if (version === 1 && (row.platform !== "ios" || iosMajorVersion === null)) return [];
    return [
      {
        deviceId: row.device_id,
        label: row.label,
        platform: row.platform,
        iosMajorVersion,
        ...(version === 2
          ? {
              androidApiLevel:
                typeof registration.androidApiLevel === "number"
                  ? registration.androidApiLevel
                  : null,
            }
          : {}),
        appVersion: nonEmpty(registration.appVersion) ? registration.appVersion : null,
        notifications: {
          enabled: preferences?.notificationsEnabled ?? false,
          notifyOnApproval: preferences?.notifyOnApproval ?? false,
          notifyOnInput: preferences?.notifyOnInput ?? false,
          notifyOnCompletion: preferences?.notifyOnCompletion ?? false,
          notifyOnFailure: preferences?.notifyOnFailure ?? false,
        },
        liveActivities: { enabled: preferences?.liveActivitiesEnabled ?? false },
        updatedAt: row.updated_at,
      },
    ];
  });
  return json({ devices });
}

async function connectEnvironment(
  request: Request,
  env: Env,
  environmentId: string,
): Promise<Response> {
  const row = await environmentRow(env, environmentId);
  if (!row)
    return json({ _tag: "RelayEnvironmentNotFoundError", message: "No such environment." }, 404);
  const body = parseJson<Record<string, unknown>>(await request.text()) ?? {};
  const thumbprint = nonEmpty(body.clientProofKeyThumbprint)
    ? body.clientProofKeyThumbprint
    : nonEmpty(body.clientKeyThumbprint)
      ? body.clientKeyThumbprint
      : null;
  if (!thumbprint) return badRequest("Connecting needs the client's proof key thumbprint.");
  const minted = await Connect.mintCredential({
    key: await Connect.mintKey(env.RELAY_MINT_PRIVATE_KEY),
    issuer: Connect.relayIssuer(request.url),
    row,
    clientProofKeyThumbprint: thumbprint,
    deviceId: nonEmpty(body.deviceId) ? body.deviceId : null,
  });
  if (!minted.ok) {
    console.error("Minting a connect credential failed", {
      environmentId,
      status: minted.status,
      error: minted.error,
    });
    return json({ _tag: "RelayEnvironmentUnavailableError", message: minted.error }, 502);
  }
  return json({
    environmentId,
    endpoint: Connect.endpointOf(row),
    credential: minted.value.credential,
    expiresAt: minted.value.expiresAt,
  });
}

async function environmentStatus(
  request: Request,
  env: Env,
  environmentId: string,
): Promise<Response> {
  const row = await environmentRow(env, environmentId);
  if (!row)
    return json({ _tag: "RelayEnvironmentNotFoundError", message: "No such environment." }, 404);
  const health = await Connect.checkHealth({
    key: await Connect.mintKey(env.RELAY_MINT_PRIVATE_KEY),
    issuer: Connect.relayIssuer(request.url),
    row,
  });
  const checkedAt = new Date().toISOString();
  return json(
    health.ok
      ? {
          environmentId,
          endpoint: Connect.endpointOf(row),
          status: "online",
          checkedAt: health.value.checkedAt ?? checkedAt,
          descriptor: health.value.descriptor,
        }
      : {
          environmentId,
          endpoint: Connect.endpointOf(row),
          status: "offline",
          checkedAt,
          error: health.error,
          ...(health.status === null ? {} : { endpointStatus: health.status }),
        },
  );
}

async function unlinkEnvironment(
  env: Env,
  environmentId: string,
  linkedAt: string | null,
): Promise<Response> {
  if (linkedAt !== null) {
    const row = await environmentRow(env, environmentId);
    if (!row || row.linked_at !== linkedAt) return json({ ok: false });
    await env.DB.prepare("DELETE FROM environments WHERE environment_id = ?1 AND linked_at = ?2")
      .bind(environmentId, linkedAt)
      .run();
    return json({ ok: true });
  }
  await env.DB.prepare("DELETE FROM environments WHERE environment_id = ?1")
    .bind(environmentId)
    .run();
  return json({ ok: true });
}

/**
 * The server registers the tunnel it runs, and asks for it again when cloudflared is rejected.
 * This relay doesn't rotate tunnels, so it acknowledges one and hands back the registered config.
 */
async function managedTunnel(
  request: Request,
  env: Env,
  environmentId: string,
  action: "register" | "recover",
): Promise<Response> {
  if (!(await sameSecret(bearer(request), env.RELAY_ENVIRONMENT_CREDENTIAL))) return unauthorized();
  const row = await env.DB.prepare(
    "SELECT environment_id, label, http_base_url, ws_base_url, lan_url, linked_at, runtime_json FROM environments WHERE environment_id = ?1",
  )
    .bind(environmentId)
    .first<Connect.EnvironmentRow & { runtime_json: string | null }>();
  if (action === "register") return json({ status: "ready" });
  const runtime = parseJson<Record<string, unknown>>(row?.runtime_json ?? null);
  if (!row || !runtime) {
    return json(
      {
        _tag: "RelayEnvironmentNotFoundError",
        message: "No tunnel is registered for this environment.",
      },
      404,
    );
  }
  return json({ endpoint: Connect.endpointOf(row), endpointRuntime: runtime });
}

/**
 * Everything the relay holds, for the owner's admin page: servers (checked through their tunnels
 * now), devices without their push tokens, Live Activities, thread states and the aggregate.
 */
async function adminState(request: Request, env: Env): Promise<Response> {
  if (!env.RELAY_ADMIN_TOKEN || !(await sameSecret(bearer(request), env.RELAY_ADMIN_TOKEN))) {
    return unauthorized();
  }
  const now = new Date();
  const [environments, devices, states] = await Promise.all([
    env.DB.prepare(
      "SELECT environment_id, label, http_base_url, ws_base_url, lan_url, linked_at, updated_at, runtime_json FROM environments ORDER BY linked_at",
    ).all<Connect.EnvironmentRow & { updated_at: string; runtime_json: string | null }>(),
    env.DB.prepare(
      `SELECT d.device_id, d.label, d.platform, d.bundle_id, d.aps_environment, d.push_token IS NOT NULL AS has_push_token,
         d.preferences_json, d.registration_json, d.updated_at,
         l.activity_push_token IS NOT NULL AS has_live_activity, l.armed_at, l.last_delivery_at, l.ended_at
       FROM devices d LEFT JOIN live_activities l ON l.device_id = d.device_id ORDER BY d.updated_at DESC`,
    ).all<Record<string, unknown>>(),
    activeStates(env),
  ]);
  const key = await Connect.mintKey(env.RELAY_MINT_PRIVATE_KEY);
  const issuer = Connect.relayIssuer(request.url);
  const checked = await Promise.all(
    environments.results.map(async (row) => {
      const health = await Connect.checkHealth({ key, issuer, row });
      const runtime = parseJson<Record<string, unknown>>(row.runtime_json);
      const descriptor = health.ok
        ? (health.value.descriptor as Record<string, unknown> | null)
        : null;
      return {
        environmentId: row.environment_id,
        label: row.label,
        httpBaseUrl: row.http_base_url,
        lanUrl: row.lan_url,
        linkedAt: row.linked_at,
        updatedAt: row.updated_at,
        tunnel: runtime
          ? { tunnelId: runtime.tunnelId ?? null, tunnelName: runtime.tunnelName ?? null }
          : null,
        status: health.ok ? "online" : "offline",
        error: health.ok ? null : health.error,
        serverLabel: descriptor?.label ?? null,
        serverVersion: descriptor?.serverVersion ?? null,
        platform: descriptor?.platform ?? null,
      };
    }),
  );
  return json({
    checkedAt: now.toISOString(),
    relay: {
      issuer,
      apns: {
        teamId: env.APNS_TEAM_ID,
        keyId: env.APNS_KEY_ID,
        // A placeholder key id means pushes can't reach Apple yet.
        configured: !/^TEST/.test(env.APNS_KEY_ID),
      },
    },
    environments: checked,
    devices: devices.results.map((row) => {
      const registration =
        parseJson<Record<string, unknown>>(row.registration_json as string | null) ?? {};
      return {
        deviceId: row.device_id,
        label: row.label,
        platform: row.platform,
        bundleId: row.bundle_id,
        apsEnvironment: row.aps_environment,
        appVersion: registration.appVersion ?? null,
        osMajorVersion: registration.iosMajorVersion ?? registration.androidApiLevel ?? null,
        hasPushToken: Boolean(row.has_push_token),
        preferences: parseJson(row.preferences_json as string),
        updatedAt: row.updated_at,
        liveActivity: {
          active: Boolean(row.has_live_activity),
          armedAt: row.armed_at ?? null,
          lastDeliveryAt: row.last_delivery_at ?? null,
          endedAt: row.ended_at ?? null,
        },
      };
    }),
    threads: states.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)),
    aggregate: makeAggregateState({
      activeStates: states,
      terminalState: null,
      nowMs: now.getTime(),
    }),
  });
}

const PUBLISH = /^\/v1\/environments\/([^/]+)\/threads\/([^/]+)\/agent-activity$/;
const WAKE = /^\/v1\/environments\/[^/]+\/hooks\/wake$/;
const LIVE_ACTIVITY_PREFERENCE = /^\/v1\/environments\/[^/]+\/live-activity-preference$/;
const MINT_KEY_READINESS = /^\/v1\/environments\/[^/]+\/mint-key-readiness$/;
const DEVICE = /^\/v1\/mobile\/devices\/([^/]+)$/;
const ENVIRONMENT = /^\/v1\/environments\/([^/]+)\/(connect|status|registration)$/;
const TUNNEL = /^\/v1\/environments\/([^/]+)\/tunnel(\/recovery)?$/;
const ENVIRONMENT_LINK = /^\/v1\/client\/environment-links\/([^/]+)$/;

export async function handle(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;
  const nowSeconds = Math.floor(Date.now() / 1000);

  if (path === "/health") return json({ ok: true });
  if (path === "/v1/admin/state" && method === "GET") return adminState(request, env);

  const published = PUBLISH.exec(path);
  if (published && method === "POST") {
    return publish(
      request,
      env,
      decodeURIComponent(published[1]!),
      decodeURIComponent(published[2]!),
    );
  }
  // Only tunnels hold webhooks, and this relay runs none.
  if (WAKE.test(path) && method === "POST") {
    return (await sameSecret(bearer(request), env.RELAY_ENVIRONMENT_CREDENTIAL))
      ? json({ pending: false })
      : unauthorized();
  }
  // One person's relay: the device's own preference already decides, so there is nothing to keep.
  if (LIVE_ACTIVITY_PREFERENCE.test(path) && method === "POST") {
    return (await sameSecret(bearer(request), env.RELAY_ENVIRONMENT_CREDENTIAL))
      ? json({ ok: true })
      : unauthorized();
  }
  // Relay lite holds one static mint key, so there is never an older key to retire.
  if (MINT_KEY_READINESS.test(path) && method === "POST") {
    return (await sameSecret(bearer(request), env.RELAY_ENVIRONMENT_CREDENTIAL))
      ? json({ manifests: [] })
      : unauthorized();
  }
  if (path === "/v1/client/dpop-token" && method === "POST") return exchangeToken(request, env);
  // Servers verify the relay's mint JWTs with this; it is public by design.
  if (path === "/v1/mint-public-key" && method === "GET") {
    return json({ publicKey: (await Connect.mintKey(env.RELAY_MINT_PRIVATE_KEY)).publicKeyPem });
  }
  if (path === "/v1/cloud-mint-keys" && method === "GET") return json({ manifests: [] });

  const tunnel = TUNNEL.exec(path);
  if (tunnel && method === "POST") {
    return managedTunnel(
      request,
      env,
      decodeURIComponent(tunnel[1]!),
      tunnel[2] ? "register" : "recover",
    );
  }

  const environment = ENVIRONMENT.exec(path);
  if (environment && method === "POST") {
    const environmentId = decodeURIComponent(environment[1]!);
    if (environment[2] === "registration") return registerEnvironment(request, env, environmentId);
    if (!(await verifyAccessToken(env, request.headers.get("authorization"), nowSeconds)))
      return unauthorized();
    return environment[2] === "connect"
      ? connectEnvironment(request, env, environmentId)
      : environmentStatus(request, env, environmentId);
  }

  // What the managed relay checks with a Clerk session takes the client token here.
  if (
    path === "/v1/environments" ||
    path.startsWith("/v1/client/") ||
    path === "/v2/client/devices"
  ) {
    if (!(await sameSecret(bearer(request), env.RELAY_CLIENT_SECRET))) return unauthorized();
    if (path === "/v1/environments" && method === "GET") return listEnvironments(env);
    if (path === "/v1/client/devices" && method === "GET") return listDevices(env, 1);
    if (path === "/v2/client/devices" && method === "GET") return listDevices(env, 2);
    const link = ENVIRONMENT_LINK.exec(path);
    if (link && method === "DELETE") {
      const linkedAt = url.searchParams.get("linkedAt")?.trim() || null;
      return unlinkEnvironment(env, decodeURIComponent(link[1]!), linkedAt);
    }
  }
  // The app's telemetry goes to the relay's origin; there's nowhere to keep it, so it's dropped.
  if (path === "/v1/mobile/observe") return new Response(null, { status: 204 });

  if (path.startsWith("/v1/mobile/")) {
    if (!(await verifyAccessToken(env, request.headers.get("authorization"), nowSeconds)))
      return unauthorized();
    if (path === "/v1/mobile/devices" && method === "POST") return registerDevice(request, env);
    if (path === "/v1/mobile/live-activities" && method === "POST")
      return registerLiveActivity(request, env, ctx);
    if (path === "/v1/mobile/agent-activity" && method === "GET") {
      const environmentId = url.searchParams.get("liveActivityEnvironmentId")?.trim() || undefined;
      return snapshot(env, environmentId);
    }
    const device = DEVICE.exec(path);
    if (device && method === "DELETE") return unregisterDevice(env, decodeURIComponent(device[1]!));
  }
  return json({ _tag: "RelayNotFoundError", message: "Not found." }, 404);
}

export default {
  fetch: (request, env, ctx) =>
    handle(request, env, ctx).catch((error: unknown) => {
      console.error("Relay request failed", error instanceof Error ? error.stack : String(error));
      return json({ _tag: "RelayInternalError", message: "The relay failed." }, 500);
    }),
  scheduled: (_controller, env, ctx) => {
    ctx.waitUntil(sweep(env));
  },
} satisfies ExportedHandler<Env>;
