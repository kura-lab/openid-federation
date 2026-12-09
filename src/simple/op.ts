import express from 'express';
import * as jose from 'jose';

const app = express();
const PORT = Number(process.env.OP_PORT ?? 3001);
const OP_ORIGIN = `http://localhost:${PORT}`;
const OP_ISSUER = `${OP_ORIGIN}/op`;

const logOp = (step: string, message: string, detail?: unknown) => {
  const time = new Date().toISOString();
  if (detail !== undefined) {
    console.log(`[${time}] [OP] ${step} ${message}`, detail);
  } else {
    console.log(`[${time}] [OP] ${step} ${message}`);
  }
};

// [1-1] OP起動時：OP署名鍵を生成（本番では永続化した鍵を使用）
logOp('[1-1]', 'OP署名鍵ペア（RS256）を生成中...');
const opKeys = await jose.generateKeyPair('RS256');
const opJwk = {
  ...(await jose.exportJWK(opKeys.publicKey)),
  kid: 'op-sig-1',
  use: 'sig',
  alg: 'RS256',
};
logOp('[1-1]', 'OP署名鍵を生成完了', { kid: opJwk.kid });

// [1-2] OP起動時：認可コードの一時保存ストアを初期化（デモ用メモリストア）
const authCodes = new Map<
  string,
  { redirectUri: string; nonce?: string; sub: string }
>();
logOp('[1-2]', '認可コードストアを初期化完了');

// [4] RPからの要求に応じて返却：OpenID Federation の OP Entity Configuration を生成・署名
app.get('/op/.well-known/openid-federation', async (_req, res) => {
  logOp('[4]', 'GET /op/.well-known/openid-federation 受信 -> OP Entity Configuration を生成・署名');
  const now = Math.floor(Date.now() / 1000);
  const jwt = await new jose.SignJWT({
    iss: OP_ISSUER,
    sub: OP_ISSUER,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [opJwk] },
    metadata: {
      openid_provider: {
        issuer: OP_ISSUER,
        authorization_endpoint: `${OP_ISSUER}/authorize`,
        token_endpoint: `${OP_ISSUER}/token`,
        jwks_uri: `${OP_ISSUER}/jwks`,
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'op-sig-1', typ: 'entity-statement+jwt' })
    .sign(opKeys.privateKey);

  logOp('[4]', 'OP Entity Configuration JWT を返却完了');
  res.type('application/entity-statement+jwt').send(jwt);
});

// [6] openid-clientのdiscovery要求に応じて返却：OIDC Discovery メタデータを返却
app.get('/op/.well-known/openid-configuration', (_req, res) => {
  logOp('[6]', 'GET /op/.well-known/openid-configuration 受信 -> OIDC Discovery メタデータを返却');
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

// [11] RPがIDトークン署名を検証する際に取得：OP公開鍵（JWKS）を返却
app.get('/op/jwks', (_req, res) => {
  logOp('[11]', 'GET /op/jwks 受信 -> OP公開鍵（JWKS）を返却', { kid: opJwk.kid });
  res.json({ keys: [opJwk] });
});

// [8] RPからのリダイレクトを受けて実行：認可エンドポイントで認可コードを発行し、RPの /callback へリダイレクト（デモ用に即座に認可コードを返却）
app.get('/op/authorize', (req, res) => {
  const redirectUri = String(req.query.redirect_uri ?? '');
  const state = String(req.query.state ?? '');
  const nonce = typeof req.query.nonce === 'string' ? req.query.nonce : undefined;
  logOp('[8]', 'GET /op/authorize 受信 -> 認可コードを発行', {
    client_id: req.query.client_id,
    redirect_uri: redirectUri,
    hasState: Boolean(state),
    hasNonce: Boolean(nonce),
  });

  const code = crypto.randomUUID();
  authCodes.set(code, { redirectUri, nonce, sub: 'user-001' });

  const callbackUrl = new URL(redirectUri);
  callbackUrl.searchParams.set('code', code);
  if (state) callbackUrl.searchParams.set('state', state);

  logOp('[8]', 'RPの /callback へリダイレクト送出', { code, location: callbackUrl.toString() });
  res.redirect(callbackUrl.toString());
});

// [10] RPの /callback から認可コードと交換で呼ばれる：トークンエンドポイントで id_token と access_token を発行
app.post('/op/token', express.urlencoded({ extended: false }), async (req, res) => {
  const code = String(req.body.code ?? '');
  const clientId = String(req.body.client_id ?? '');
  logOp('[10]', 'POST /op/token 受信 -> 認可コードを検証してトークンを発行', {
    code,
    client_id: clientId,
  });

  const entry = authCodes.get(code);
  authCodes.delete(code);

  if (!entry) {
    logOp('[10]', '認可コードが無効または使用済み -> invalid_grant を返却', { code });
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
    .setProtectedHeader({ alg: 'RS256', kid: 'op-sig-1', typ: 'JWT' })
    .sign(opKeys.privateKey);

  logOp('[10]', 'id_token と access_token を発行完了', { sub: entry.sub, aud: clientId });
  res.json({
    access_token: 'mock-access-token',
    token_type: 'Bearer',
    expires_in: 600,
    id_token: idToken,
  });
});

// [1-3] OP起動時：指定ポートでOPサーバーの待ち受けを開始
app.listen(PORT, () => {
  logOp('[1-3]', `OPサーバー起動完了: ${OP_ISSUER} (port ${PORT})`);
});
