import express from 'express';
import * as jose from 'jose';
import { keys } from './keys.ts';

const app = express();
const PORT = Number(process.env.OP_PORT ?? 3001);
const OP_ORIGIN = `http://localhost:${PORT}`;
const OP_ISSUER = `${OP_ORIGIN}/op`;
const IA_ENTITY_ID = 'http://localhost:3003/ia';

const logOp = (step: string, message: string, detail?: unknown) => {
  const time = new Date().toISOString();
  if (detail !== undefined) {
    console.log(`[${time}] [OP] ${step} ${message}`, detail);
  } else {
    console.log(`[${time}] [OP] ${step} ${message}`);
  }
};

const authCodes = new Map<
  string,
  { redirectUri: string; nonce?: string; sub: string }
>();

// [OP-1] RP からの要求に応じて OP Entity Configuration を署名・返却（authority_hints に IA を記載）
app.get('/op/.well-known/openid-federation', async (_req, res) => {
  logOp('[OP-1]', 'GET /op/.well-known/openid-federation 受信 -> OP Entity Configuration を署名・返却', {
    authority_hints: [IA_ENTITY_ID],
  });
  const now = Math.floor(Date.now() / 1000);
  const jwt = await new jose.SignJWT({
    iss: OP_ISSUER,
    sub: OP_ISSUER,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [keys.op.jwk] },
    authority_hints: [IA_ENTITY_ID],
    metadata: {
      openid_provider: {
        issuer: OP_ISSUER,
        authorization_endpoint: `${OP_ISSUER}/authorize`,
        token_endpoint: `${OP_ISSUER}/token`,
        jwks_uri: `${OP_ISSUER}/jwks`,
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.op.jwk.kid, typ: 'entity-statement+jwt' })
    .sign(keys.op.privateKey);

  res.type('application/entity-statement+jwt').send(jwt);
});

// [OP-2] OIDC Discovery メタデータを返却
app.get('/op/.well-known/openid-configuration', (_req, res) => {
  logOp('[OP-2]', 'GET /op/.well-known/openid-configuration 受信 -> Discovery 返却');
  res.json({
    issuer: OP_ISSUER,
    authorization_endpoint: `${OP_ISSUER}/authorize`,
    token_endpoint: `${OP_ISSUER}/token`,
    jwks_uri: `${OP_ISSUER}/jwks`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    code_challenge_methods_supported: ['S256'],
  });
});

// [OP-5] RP が ID トークン署名検証用に取得する JWKS を返却
app.get('/op/jwks', (_req, res) => {
  logOp('[OP-5]', 'GET /op/jwks 受信 -> OP 公開鍵（JWKS）を返却', { kid: keys.op.jwk.kid });
  res.json({ keys: [keys.op.jwk] });
});

// [OP-3] 認可コードを発行し、RP の /callback へリダイレクト
app.get('/op/authorize', (req, res) => {
  const redirectUri = String(req.query.redirect_uri ?? '');
  const state = String(req.query.state ?? '');
  const nonce = typeof req.query.nonce === 'string' ? req.query.nonce : undefined;
  logOp('[OP-3]', 'GET /op/authorize 受信 -> 認可コード発行', {
    client_id: req.query.client_id,
    redirect_uri: redirectUri,
  });

  const code = crypto.randomUUID();
  authCodes.set(code, { redirectUri, nonce, sub: 'user-001' });

  const callbackUrl = new URL(redirectUri);
  callbackUrl.searchParams.set('code', code);
  if (state) callbackUrl.searchParams.set('state', state);

  res.redirect(callbackUrl.toString());
});

// [OP-4] 認可コードを id_token / access_token に交換
app.post('/op/token', express.urlencoded({ extended: false }), async (req, res) => {
  const code = String(req.body.code ?? '');
  const clientId = String(req.body.client_id ?? '');
  logOp('[OP-4]', 'POST /op/token 受信 -> トークン発行処理', { code, client_id: clientId });

  const entry = authCodes.get(code);
  authCodes.delete(code);

  if (!entry) {
    logOp('[OP-4]', '無効な認可コード -> 400 返却');
    res.status(400).json({ error: 'invalid_grant' });
    return;
  }

  const now = Math.floor(Date.now() / 1000);
  const idToken = await new jose.SignJWT({
    iss: OP_ISSUER,
    sub: entry.sub,
    aud: clientId,
    iat: now,
    exp: now + 600,
    ...(entry.nonce ? { nonce: entry.nonce } : {}),
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.op.jwk.kid, typ: 'JWT' })
    .sign(keys.op.privateKey);

  logOp('[OP-4]', 'id_token と access_token を返却完了', { sub: entry.sub });
  res.json({
    access_token: 'mock-access-token',
    token_type: 'Bearer',
    expires_in: 600,
    id_token: idToken,
  });
});

app.listen(PORT, () => {
  logOp('[INIT]', `OP サーバー起動完了: ${OP_ISSUER} (port ${PORT})`);
});
