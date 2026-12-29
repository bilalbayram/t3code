import { describe, expect, it } from "@effect/vitest";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  RelayAccessTokenType,
  RelayApi,
  RelayDpopTokenExchangeGrantType,
  RelayJwtSubjectTokenType,
  RelayMobileDeviceNotRegisteredError,
} from "@t3tools/contracts/relay";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as HttpBody from "effect/http/HttpBody";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as HttpApiClient from "effect/http-api/HttpApiClient";
import * as Layer from "effect/Layer";

import { handle, type Env } from "./worker.ts";

const CLIENT_SECRET = "test-client-secret";
const ENVIRONMENT_CREDENTIAL = "test-env-credential";
const BASE_URL = "https://relay.example.com";

function makeStubDb() {
  const devices = new Set<string>();
  const liveActivities = new Map<string, string>();
  const environments = new Map<
    string,
    {
      environment_id: string;
      label: string;
      http_base_url: string;
      ws_base_url: string;
      lan_url: string | null;
      linked_at: string;
    }
  >();
  const prepare = (sql: string) => {
    let args: ReadonlyArray<unknown> = [];
    const statement = {
      bind: (...values: ReadonlyArray<unknown>) => {
        args = values;
        return statement;
      },
      first: async <T>() => {
        if (sql.includes("FROM devices WHERE device_id")) {
          const deviceId = String(args[0] ?? "");
          return (devices.has(deviceId) ? { device_id: deviceId } : null) as T | null;
        }
        if (sql.includes("FROM environments WHERE environment_id")) {
          const environmentId = String(args[0] ?? "");
          return (environments.get(environmentId) ?? null) as T | null;
        }
        return null;
      },
      all: async <T>() => ({ results: [] as T[] }),
      run: async () => {
        if (sql.includes("INSERT INTO devices")) {
          devices.add(String(args[0] ?? ""));
        } else if (sql.includes("INSERT INTO live_activities")) {
          liveActivities.set(String(args[0] ?? ""), String(args[1] ?? ""));
        } else if (
          sql.includes("DELETE FROM environments WHERE environment_id = ?1 AND linked_at = ?2")
        ) {
          const id = String(args[0] ?? "");
          const linkedAt = String(args[1] ?? "");
          if (environments.get(id)?.linked_at === linkedAt) environments.delete(id);
        } else if (sql.includes("DELETE FROM environments WHERE environment_id = ?1")) {
          environments.delete(String(args[0] ?? ""));
        }
        return { success: true };
      },
    };
    return statement;
  };
  return {
    devices,
    liveActivities,
    environments,
    db: { prepare } as unknown as D1Database,
  };
}

function makeWorkerEnv(db: D1Database): Env {
  return {
    DB: db,
    RELAY_CLIENT_SECRET: CLIENT_SECRET,
    RELAY_ENVIRONMENT_CREDENTIAL: ENVIRONMENT_CREDENTIAL,
    APNS_TEAM_ID: "TEAM123456",
    APNS_KEY_ID: "TESTKEY123",
    APNS_PRIVATE_KEY: "",
    RELAY_MINT_PRIVATE_KEY: "",
  };
}

function makeWorkerClient(env: Env) {
  const pending: Array<Promise<unknown>> = [];
  const ctx = {
    waitUntil: (promise: Promise<unknown>) => {
      pending.push(promise);
    },
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;
  const httpClient = HttpClient.make((request, url) =>
    Effect.promise(async () => {
      const headers = new Headers();
      for (const [key, value] of Object.entries(request.headers)) {
        headers.set(key, value);
      }
      let body: string | undefined;
      if (request.body._tag === "Uint8Array") {
        body = new TextDecoder().decode(request.body.body);
      } else if (HttpBody.isHttpBody(request.body) && request.body._tag === "Raw") {
        body = String(request.body.body);
      }
      const webRequest = new Request(url.toString(), {
        method: request.method,
        headers,
        ...(body === undefined ? {} : { body }),
      });
      const response = await handle(webRequest, env, ctx);
      return HttpClientResponse.fromWeb(request, response);
    }),
  );
  return {
    layer: Layer.succeed(HttpClient.HttpClient, httpClient),
    drain: () =>
      Effect.forEach(pending, (promise) => Effect.promise(() => promise), {
        concurrency: "unbounded",
        discard: true,
      }),
  };
}

describe("relay-lite worker", () => {
  it.effect(
    "returns RelayMobileDeviceNotRegisteredError until the device is registered, then stores the Live Activity",
    () =>
      Effect.gen(function* () {
        const stub = makeStubDb();
        const worker = makeWorkerClient(makeWorkerEnv(stub.db));
        const client = yield* HttpApiClient.make(RelayApi, { baseUrl: BASE_URL }).pipe(
          Effect.provide(worker.layer),
        );

        const token = yield* client.token.exchangeDpopAccessToken({
          headers: { dpop: "proof" },
          payload: {
            grant_type: RelayDpopTokenExchangeGrantType,
            subject_token: CLIENT_SECRET,
            subject_token_type: RelayJwtSubjectTokenType,
            requested_token_type: RelayAccessTokenType,
            resource: BASE_URL,
            scope: "mobile:registration",
            client_id: "t3-mobile",
          },
        });
        const headers = { authorization: `DPoP ${token.access_token}`, dpop: "proof" };

        const missing = yield* Effect.exit(
          client.mobile.registerLiveActivity({
            headers,
            payload: { deviceId: "iphone-1", activityPushToken: "activity-token-1" },
          }),
        );
        expect(Exit.isFailure(missing)).toBe(true);
        if (Exit.isFailure(missing)) {
          const failure = missing.cause.reasons.find((reason) => reason._tag === "Fail");
          expect(failure?.error).toBeInstanceOf(RelayMobileDeviceNotRegisteredError);
        }
        expect(stub.liveActivities.size).toBe(0);

        yield* client.mobile.registerDevice({
          headers,
          payload: {
            deviceId: "iphone-1",
            label: "iPhone",
            platform: "ios",
            iosMajorVersion: 26,
            bundleId: "io.example.t3code",
            apsEnvironment: "production",
            pushToken: "push-token-1",
            preferences: {
              notificationsEnabled: true,
              liveActivitiesEnabled: true,
              notifyOnApproval: true,
              notifyOnInput: true,
              notifyOnCompletion: true,
              notifyOnFailure: true,
            },
          },
        });

        const registered = yield* client.mobile.registerLiveActivity({
          headers,
          payload: { deviceId: "iphone-1", activityPushToken: "activity-token-1" },
        });
        yield* worker.drain();
        expect(registered).toEqual({ ok: true });
        expect(stub.liveActivities.get("iphone-1")).toBe("activity-token-1");
      }),
  );

  it.effect(
    "answers cloud-mint-keys publicly and authenticates mint-key-readiness with the environment credential",
    () =>
      Effect.gen(function* () {
        const stub = makeStubDb();
        const env = makeWorkerEnv(stub.db);
        const worker = makeWorkerClient(env);
        const client = yield* HttpApiClient.make(RelayApi, { baseUrl: BASE_URL }).pipe(
          Effect.provide(worker.layer),
        );
        const server = yield* HttpApiClient.make(RelayApi, {
          baseUrl: BASE_URL,
          transformClient: HttpClient.mapRequest(
            HttpClientRequest.setHeader("authorization", `Bearer ${ENVIRONMENT_CREDENTIAL}`),
          ),
        }).pipe(Effect.provide(worker.layer));

        const keys = yield* client.metadata.cloudMintKeys({ query: { after: "0" } });
        expect(keys).toEqual({ manifests: [] });

        const environmentId = EnvironmentId.make("env-1");
        const unauthenticated = yield* Effect.promise(() =>
          handle(
            new Request(`${BASE_URL}/v1/environments/${environmentId}/mint-key-readiness`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ generation: 1, keys: ["kid-1", "kid-2"] }),
            }),
            env,
            {
              waitUntil: () => {},
              passThroughOnException: () => {},
            } as unknown as ExecutionContext,
          ),
        );
        expect(unauthenticated.status).toBe(401);

        const ready = yield* server.server.mintKeyReadiness({
          params: { environmentId },
          payload: { generation: 1, keys: ["kid-1", "kid-2"] },
        });
        expect(ready).toEqual({ manifests: [] });
      }),
  );

  it.effect(
    "unlinks an environment only when linkedAt matches, or unconditionally when linkedAt is omitted",
    () =>
      Effect.gen(function* () {
        const stub = makeStubDb();
        const environmentId = EnvironmentId.make("env-unlink");
        stub.environments.set(environmentId, {
          environment_id: environmentId,
          label: "Desk",
          http_base_url: "https://desk.example.com/",
          ws_base_url: "wss://desk.example.com/",
          lan_url: null,
          linked_at: "2026-12-29T00:00:00.000Z",
        });
        const worker = makeWorkerClient(makeWorkerEnv(stub.db));
        const client = yield* HttpApiClient.make(RelayApi, { baseUrl: BASE_URL }).pipe(
          Effect.provide(worker.layer),
        );
        const headers = { authorization: `Bearer ${CLIENT_SECRET}` };

        const stale = yield* client.client.unlinkEnvironment({
          headers,
          params: { environmentId },
          query: { linkedAt: "2026-12-28T00:00:00.000Z" },
        });
        expect(stale).toEqual({ ok: false });
        expect(stub.environments.has(environmentId)).toBe(true);

        const matched = yield* client.client.unlinkEnvironment({
          headers,
          params: { environmentId },
          query: { linkedAt: "2026-12-29T00:00:00.000Z" },
        });
        expect(matched).toEqual({ ok: true });
        expect(stub.environments.has(environmentId)).toBe(false);

        const missing = yield* client.client.unlinkEnvironment({
          headers,
          params: { environmentId },
          query: { linkedAt: "2026-12-29T00:00:00.000Z" },
        });
        expect(missing).toEqual({ ok: false });

        stub.environments.set(environmentId, {
          environment_id: environmentId,
          label: "Desk",
          http_base_url: "https://desk.example.com/",
          ws_base_url: "wss://desk.example.com/",
          lan_url: null,
          linked_at: "2026-12-29T01:00:00.000Z",
        });
        const unconditional = yield* client.client.unlinkEnvironment({
          headers,
          params: { environmentId },
          query: {},
        });
        expect(unconditional).toEqual({ ok: true });
        expect(stub.environments.has(environmentId)).toBe(false);
      }),
  );
});
