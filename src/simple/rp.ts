import express from 'express';
import session from 'express-session';
import * as client from 'openid-client';
import * as jose from 'jose';

const app = express();
const PORT = Number(process.env.RP_PORT ?? 3000);

const RP_ENTITY_ID = `http://localhost:${PORT}`;
const REDIRECT_URI = `${RP_ENTITY_ID}/callback`;
const OP_ISSUER = process.env.OP_ISSUER ?? 'http://localhost:3001/op';

const logRp = (step: string, message: string, detail?: unknown) => {
  const time = new Date().toISOString();
  if (detail !== undefined) {
    console.log(`[${time}] [RP] ${step} ${message}`, detail);
  } else {
    console.log(`[${time}] [RP] ${step} ${message}`);
  }
};

// [2-1] RP起動時：RP署名鍵を生成（本番では永続化した鍵を使用）
logRp('[2-1]', 'RP署名鍵ペア（RS256）を生成中...');
const rpKeys = await jose.generateKeyPair('RS256');
const rpJwk = {
  ...(await jose.exportJWK(rpKeys.publicKey)),
  kid: 'rp-sig-1',
  use: 'sig',
  alg: 'RS256',
};
logRp('[2-1]', 'RP署名鍵を生成完了', { kid: rpJwk.kid });

// [2-2] RP起動時：Trust Anchorの公開鍵を読み込み（環境変数 TRUST_ANCHOR_JWK_JSON に JSON 文字列で渡す）
// 未指定時は OP の Entity Configuration 内の jwks をフォールバック検証するデモモード
const trustAnchorJwk: jose.JWK | null = process.env.TRUST_ANCHOR_JWK_JSON
  ? (JSON.parse(process.env.TRUST_ANCHOR_JWK_JSON) as jose.JWK)
  : null;
logRp('[2-2]', 'Trust Anchor 鍵設定を読み込み完了', {
  mode: trustAnchorJwk ? 'TRUST_ANCHOR_JWK_JSON指定' : 'デモモード（OP自己署名JWKSフォールバック）',
});

app.use(
  session({
    secret: 'rp-session-secret-change-me',
    resave: false,
    saveUninitialized: false,
  })
);

// [外部/OPから参照されるエンドポイント] OpenID Federation：RP の Entity Configuration を生成・署名して返却
app.get('/.well-known/openid-federation', async (_req, res) => {
  logRp('[FED-EC]', 'GET /.well-known/openid-federation 受信 -> RP Entity Configuration を生成・署名');
  const now = Math.floor(Date.now() / 1000);
  const jwt = await new jose.SignJWT({
    iss: RP_ENTITY_ID,
    sub: RP_ENTITY_ID,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [rpJwk] },
    metadata: {
      openid_relying_party: {
        client_name: 'Split Express RP',
        redirect_uris: [REDIRECT_URI],
        response_types: ['code'],
        grant_types: ['authorization_code'],
        token_endpoint_auth_method: 'none',
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'rp-sig-1', typ: 'entity-statement+jwt' })
    .sign(rpKeys.privateKey);

  logRp('[FED-EC]', 'RP Entity Configuration JWT を返却完了');
  res.type('application/entity-statement+jwt').send(jwt);
});

// [4] /login 処理（[3]）から呼ばれる：OPの Entity Configuration を取得し、Federation 署名を検証する関数
async function verifyOpFederation(opIssuer: string): Promise<void> {
  const ecUrl = `${opIssuer}/.well-known/openid-federation`;
  logRp('[4]', 'OP Entity Configuration を取得開始', { url: ecUrl });
  const res = await fetch(ecUrl);
  if (!res.ok) {
    throw new Error(`Failed to fetch OP entity configuration: HTTP ${res.status}`);
  }
  const jwt = (await res.text()).trim();
  logRp('[4]', 'OP Entity Configuration JWT を取得完了 -> 署名検証を実行');

  // [4-1] Trust Anchor 鍵が指定されていればそれで検証し、未指定のデモ時は JWT 内 jwks で自己署名を確認
  const decoded = jose.decodeJwt(jwt) as { jwks?: jose.JSONWebKeySet };
  const jwks: jose.JSONWebKeySet = trustAnchorJwk
    ? { keys: [trustAnchorJwk] }
    : decoded.jwks ?? { keys: [] };
  logRp('[4-1]', trustAnchorJwk ? 'Trust Anchor 公開鍵で検証中...' : 'JWT内 jwks で自己署名検証中...');

  await jose.jwtVerify(jwt, jose.createLocalJWKSet(jwks), {
    issuer: opIssuer,
    subject: opIssuer,
    typ: 'entity-statement+jwt',
  });
  logRp('[4]', 'OP Entity Configuration の署名検証に成功');
}

// [5] /login 処理（[3]）から呼ばれる：openid-client 設定の取得・キャッシュ（初回はOPのDiscoveryを取得）
let oidcConfig: client.Configuration | null = null;
async function getOidcConfig(): Promise<client.Configuration> {
  if (!oidcConfig) {
    logRp('[5]', 'OIDC Discovery を実行して設定を取得中...', { issuer: OP_ISSUER });
    oidcConfig = await client.discovery(
      new URL(OP_ISSUER),
      RP_ENTITY_ID,
      undefined,
      undefined,
      {
        // ローカル開発の http:// 接続を許可（本番環境では使用しない）
        execute: [client.allowInsecureRequests],
      }
    );
    logRp('[5]', 'OIDC Discovery 完了・設定をキャッシュ');
  } else {
    logRp('[5]', 'キャッシュ済みの OIDC 設定を再利用');
  }
  return oidcConfig;
}

// [3] ユーザーアクセスで開始：OIDC ログイン開始（Federation検証 [4] → Discovery [5] → PKCE/state/nonce生成 → OP認可画面へリダイレクト [7]）
app.get('/login', async (req, res, next) => {
  try {
    logRp('[3]', 'GET /login 受信 -> OIDC ログインフローを開始');
    await verifyOpFederation(OP_ISSUER);

    const config = await getOidcConfig();
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();
    const nonce = client.randomNonce();

    req.session.oidc = { codeVerifier, state, nonce };
    logRp('[3]', 'PKCE / state / nonce を生成してセッションへ保存', { state, nonce });

    const authUrl = client.buildAuthorizationUrl(config, {
      redirect_uri: REDIRECT_URI,
      scope: 'openid profile',
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    });

    // [7] 構築した認可URLへブラウザをリダイレクト（このあとOPの /op/authorize [8] へ遷移）
    logRp('[7]', 'OP 認可エンドポイントへリダイレクト送出', { authUrl: authUrl.href });
    res.redirect(authUrl.href);
  } catch (err) {
    logRp('[3/ERR]', '/login 処理中にエラーが発生', err);
    next(err);
  }
});

// [9] OPの /op/authorize [8] からリダイレクトされて実行：OIDC コールバック処理（認可コードとトークン交換 [10]・IDトークン検証 [11]・クレーム返却 [12]）
app.get('/callback', async (req, res, next) => {
  try {
    logRp('[9]', 'GET /callback 受信 -> コールバック処理を開始', { query: req.query });
    const saved = req.session.oidc;
    if (!saved) {
      logRp('[9]', 'セッションに OIDC 状態が存在しないため 400 を返却');
      res.status(400).send('Missing OIDC session state');
      return;
    }

    const config = await getOidcConfig();
    logRp('[10/11]', '認可コードをトークンへ交換し、IDトークンと JWKS 署名を検証中...');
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
    const claims = tokens.claims();
    logRp('[11]', 'IDトークン検証完了', { sub: claims?.sub, iss: claims?.iss });

    // [12] 検証済みのIDトークンクレームをレスポンスとして返却
    logRp('[12]', '検証済みクレームを JSON レスポンスとして返却');
    res.json({ claims });
  } catch (err) {
    logRp('[9/ERR]', '/callback 処理中にエラーが発生', err);
    next(err);
  }
});

// [2-3] RP起動時：指定ポートでRPサーバーの待ち受けを開始
app.listen(PORT, () => {
  logRp('[2-3]', `RPサーバー起動完了: ${RP_ENTITY_ID} (port ${PORT})`);
});