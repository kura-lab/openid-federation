import express from 'express';
import session from 'express-session';
import * as client from 'openid-client';
import * as jose from 'jose';
import { keys } from './keys.ts';

const app = express();
const PORT = Number(process.env.RP_PORT ?? 3000);
const RP_ENTITY_ID = `http://localhost:${PORT}`;
const REDIRECT_URI = `${RP_ENTITY_ID}/callback`;
const OP_ISSUER = process.env.OP_ISSUER ?? 'http://localhost:3001/op';
const TRUST_ANCHOR_ID = 'http://localhost:3002/ta';
const TRUST_ANCHOR_JWKS: jose.JSONWebKeySet = { keys: [keys.ta.jwk] };

const logRp = (step: string, message: string, detail?: unknown) => {
  const time = new Date().toISOString();
  if (detail !== undefined) {
    console.log(`[${time}] [RP] ${step} ${message}`, detail);
  } else {
    console.log(`[${time}] [RP] ${step} ${message}`);
  }
};

app.use(
  session({
    secret: 'rp-session-secret-change-me',
    resave: false,
    saveUninitialized: false,
  })
);

interface EntityStatementPayload extends jose.JWTPayload {
  iss: string;
  sub: string;
  jwks?: jose.JSONWebKeySet;
  authority_hints?: string[];
  metadata?: {
    federation_entity?: {
      federation_fetch_endpoint?: string;
    };
    openid_relying_party?: Record<string, unknown>;
  };
}

async function fetchJwt(url: string): Promise<string> {
  const res = await fetch(url, {
    headers: { Accept: 'application/entity-statement+jwt, application/jwt' },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return (await res.text()).trim();
}

async function verifyEntityJwt(
  jwt: string,
  jwks: jose.JSONWebKeySet,
  expectedIss: string,
  expectedSub: string
): Promise<EntityStatementPayload> {
  const { payload } = await jose.jwtVerify(jwt, jose.createLocalJWKSet(jwks), {
    issuer: expectedIss,
    subject: expectedSub,
    typ: 'entity-statement+jwt',
  });
  return payload as EntityStatementPayload;
}

// [RP-2] Trust Chain 検証（OP -> Intermediate Authority -> Trust Anchor）
async function verifyTrustChainWithIntermediate(opEntityId: string): Promise<void> {
  logRp('[RP-2]', 'Trust Chain 検証を開始', { leaf: opEntityId, trustAnchor: TRUST_ANCHOR_ID });

  // [RP-2a] OP の Entity Configuration を取得し、自己署名と authority_hints を確認
  const opEcUrl = `${opEntityId}/.well-known/openid-federation`;
  logRp('[RP-2a]', 'OP Entity Configuration を取得中', { url: opEcUrl });
  const opEcJwt = await fetchJwt(opEcUrl);
  const opDecoded = jose.decodeJwt(opEcJwt) as EntityStatementPayload;
  const opEcPayload = await verifyEntityJwt(
    opEcJwt,
    opDecoded.jwks ?? { keys: [] },
    opEntityId,
    opEntityId
  );

  const iaEntityId = opEcPayload.authority_hints?.[0];
  if (!iaEntityId) {
    throw new Error('OP Entity Configuration missing authority_hints');
  }
  logRp('[RP-2a]', 'OP の authority_hints から Intermediate Authority を特定', { iaEntityId });

  // [RP-2b] Intermediate Authority の Entity Configuration を取得し、federation_fetch_endpoint を確認
  const iaEcUrl = `${iaEntityId}/.well-known/openid-federation`;
  logRp('[RP-2b]', 'Intermediate Authority の Entity Configuration を取得中', { url: iaEcUrl });
  const iaEcJwt = await fetchJwt(iaEcUrl);
  const iaDecoded = jose.decodeJwt(iaEcJwt) as EntityStatementPayload;
  const iaEcPayload = await verifyEntityJwt(
    iaEcJwt,
    iaDecoded.jwks ?? { keys: [] },
    iaEntityId,
    iaEntityId
  );

  const iaFetchEndpoint = iaEcPayload.metadata?.federation_entity?.federation_fetch_endpoint;
  if (!iaFetchEndpoint) {
    throw new Error('Intermediate Authority missing federation_fetch_endpoint');
  }

  // [RP-2c] IA の federation_fetch_endpoint から OP 向け Subordinate Statement を取得し、IA 鍵で検証
  const iaSubUrl = new URL(iaFetchEndpoint);
  iaSubUrl.searchParams.set('iss', iaEntityId);
  iaSubUrl.searchParams.set('sub', opEntityId);
  logRp('[RP-2c]', 'IA から OP 向け Subordinate Statement を取得・検証中', { url: iaSubUrl.toString() });

  const opSubJwt = await fetchJwt(iaSubUrl.toString());
  const opSubPayload = await verifyEntityJwt(
    opSubJwt,
    iaEcPayload.jwks ?? { keys: [] },
    iaEntityId,
    opEntityId
  );

  if (
    opSubPayload.jwks &&
    opEcPayload.jwks &&
    JSON.stringify(opSubPayload.jwks.keys) !== JSON.stringify(opEcPayload.jwks.keys)
  ) {
    throw new Error('OP JWKS mismatch between Entity Configuration and IA Subordinate Statement');
  }
  logRp('[RP-2c]', 'IA が署名した OP 向け Subordinate Statement の検証に成功');

  // [RP-2d] IA の authority_hints から Trust Anchor を特定し、TA の Entity Configuration を取得
  const taEntityId = iaEcPayload.authority_hints?.[0];
  if (!taEntityId || taEntityId !== TRUST_ANCHOR_ID) {
    throw new Error(`Untrusted or missing Trust Anchor in IA authority_hints: ${taEntityId}`);
  }
  const taEcUrl = `${taEntityId}/.well-known/openid-federation`;
  logRp('[RP-2d]', 'Trust Anchor の Entity Configuration を取得・検証中', { url: taEcUrl });

  const taEcJwt = await fetchJwt(taEcUrl);
  const taEcPayload = await verifyEntityJwt(
    taEcJwt,
    TRUST_ANCHOR_JWKS,
    taEntityId,
    taEntityId
  );

  const taFetchEndpoint = taEcPayload.metadata?.federation_entity?.federation_fetch_endpoint;
  if (!taFetchEndpoint) {
    throw new Error('Trust Anchor missing federation_fetch_endpoint');
  }

  // [RP-2e] TA の federation_fetch_endpoint から IA 向け Subordinate Statement を取得し、信頼済み TA 鍵で検証
  const taSubUrl = new URL(taFetchEndpoint);
  taSubUrl.searchParams.set('iss', taEntityId);
  taSubUrl.searchParams.set('sub', iaEntityId);
  logRp('[RP-2e]', 'TA から IA 向け Subordinate Statement を取得・検証中', { url: taSubUrl.toString() });

  const iaSubJwt = await fetchJwt(taSubUrl.toString());
  const iaSubPayload = await verifyEntityJwt(
    iaSubJwt,
    TRUST_ANCHOR_JWKS,
    taEntityId,
    iaEntityId
  );

  if (
    iaSubPayload.jwks &&
    iaEcPayload.jwks &&
    JSON.stringify(iaSubPayload.jwks.keys) !== JSON.stringify(iaEcPayload.jwks.keys)
  ) {
    throw new Error('IA JWKS mismatch between Entity Configuration and TA Subordinate Statement');
  }

  logRp('[RP-2e]', 'Trust Chain 全体の検証に成功（OP -> IA -> TA）');
}

// RP 自身の Entity Configuration エンドポイント
app.get('/.well-known/openid-federation', async (_req, res) => {
  logRp('[RP-EC]', 'GET /.well-known/openid-federation 受信 -> RP Entity Configuration を返却');
  const now = Math.floor(Date.now() / 1000);
  const jwt = await new jose.SignJWT({
    iss: RP_ENTITY_ID,
    sub: RP_ENTITY_ID,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [keys.rp.jwk] },
    metadata: {
      openid_relying_party: {
        client_name: 'Federation RP with IA',
        redirect_uris: [REDIRECT_URI],
        response_types: ['code'],
        grant_types: ['authorization_code'],
        token_endpoint_auth_method: 'none',
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.rp.jwk.kid, typ: 'entity-statement+jwt' })
    .sign(keys.rp.privateKey);

  res.type('application/entity-statement+jwt').send(jwt);
});

let oidcConfig: client.Configuration | null = null;
async function getOidcConfig(): Promise<client.Configuration> {
  if (!oidcConfig) {
    logRp('[RP-3]', 'OIDC Discovery を実行中（http:// 許可）', { issuer: OP_ISSUER });
    oidcConfig = await client.discovery(
      new URL(OP_ISSUER),
      RP_ENTITY_ID,
      undefined,
      undefined,
      {
        execute: [client.allowInsecureRequests],
      }
    );
    logRp('[RP-3]', 'OIDC Discovery 完了・キャッシュ保存');
  }
  return oidcConfig;
}

// [RP-1] 認証開始
app.get('/login', async (req, res, next) => {
  try {
    logRp('[RP-1]', 'GET /login 受信 -> Trust Chain 検証と OIDC 認証を開始');
    await verifyTrustChainWithIntermediate(OP_ISSUER);

    const config = await getOidcConfig();
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();
    const nonce = client.randomNonce();

    req.session.oidc = { codeVerifier, state, nonce };
    const authUrl = client.buildAuthorizationUrl(config, {
      redirect_uri: REDIRECT_URI,
      scope: 'openid profile',
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    });

    logRp('[RP-4]', 'OP 認可エンドポイントへリダイレクト', { authUrl: authUrl.href });
    res.redirect(authUrl.href);
  } catch (err) {
    logRp('[RP-ERR]', '/login エラー', err);
    next(err);
  }
});

// [RP-5] コールバック受信・トークン交換・IDトークン検証
app.get('/callback', async (req, res, next) => {
  try {
    logRp('[RP-5]', 'GET /callback 受信 -> 認可コード交換と ID トークン検証を開始');
    const saved = req.session.oidc;
    if (!saved) {
      res.status(400).send('Missing OIDC session state');
      return;
    }

    const config = await getOidcConfig();
    const tokens = await client.authorizationCodeGrant(
      config,
      new URL(req.originalUrl, RP_ENTITY_ID),
      {
        pkceCodeVerifier: saved.codeVerifier,
        expectedState: saved.state,
        expectedNonce: saved.nonce,
        idTokenExpected: true,
      }
    );

    delete req.session.oidc;
    logRp('[RP-6]', 'ID トークン検証完了 -> クレームを返却', { sub: tokens.claims()?.sub });
    res.json({ claims: tokens.claims() });
  } catch (err) {
    logRp('[RP-ERR]', '/callback エラー', err);
    next(err);
  }
});

app.listen(PORT, () => {
  logRp('[INIT]', `RP サーバー起動完了: ${RP_ENTITY_ID} (port ${PORT})`);
});
