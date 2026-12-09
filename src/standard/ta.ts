import express from 'express';
import * as jose from 'jose';
import { keys } from './keys.ts';

const app = express();
const PORT = Number(process.env.TA_PORT ?? 3002);
const TA_ENTITY_ID = `http://localhost:${PORT}/ta`;
const IA_ENTITY_ID = 'http://localhost:3003/ia';

const logTa = (step: string, message: string, detail?: unknown) => {
  const time = new Date().toISOString();
  if (detail !== undefined) {
    console.log(`[${time}] [TA] ${step} ${message}`, detail);
  } else {
    console.log(`[${time}] [TA] ${step} ${message}`);
  }
};

// [TA-EC] Trust Anchor 自身の Entity Configuration（federation_fetch_endpoint を公開）
app.get('/ta/.well-known/openid-federation', async (_req, res) => {
  logTa('[TA-EC]', 'GET /ta/.well-known/openid-federation 受信 -> TA Entity Configuration を署名・返却');
  const now = Math.floor(Date.now() / 1000);
  const jwt = await new jose.SignJWT({
    iss: TA_ENTITY_ID,
    sub: TA_ENTITY_ID,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [keys.ta.jwk] },
    metadata: {
      federation_entity: {
        federation_fetch_endpoint: `${TA_ENTITY_ID}/fetch`,
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.ta.jwk.kid, typ: 'entity-statement+jwt' })
    .sign(keys.ta.privateKey);

  res.type('application/entity-statement+jwt').send(jwt);
});

// [TA-FETCH] Intermediate Authority (sub) に対する Subordinate Statement を TA 鍵で署名して返却
app.get('/ta/fetch', async (req, res) => {
  const iss = String(req.query.iss ?? '');
  const sub = String(req.query.sub ?? '');
  logTa('[TA-FETCH]', 'GET /ta/fetch 受信', { iss, sub });

  if (iss !== TA_ENTITY_ID || sub !== IA_ENTITY_ID) {
    logTa('[TA-FETCH]', '未許可の iss または sub -> 404 返却', { iss, sub });
    res.status(404).json({ error: 'not_found' });
    return;
  }

  const now = Math.floor(Date.now() / 1000);
  const subordinateJwt = await new jose.SignJWT({
    iss: TA_ENTITY_ID,
    sub: IA_ENTITY_ID,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [keys.ia.jwk] },
    metadata_policy: {
      openid_provider: {
        id_token_signing_alg_values_supported: { value: ['RS256'] },
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.ta.jwk.kid, typ: 'entity-statement+jwt' })
    .sign(keys.ta.privateKey);

  logTa('[TA-FETCH]', 'IA 向け Subordinate Statement を署名・返却完了', { sub: IA_ENTITY_ID });
  res.type('application/entity-statement+jwt').send(subordinateJwt);
});

app.listen(PORT, () => {
  logTa('[INIT]', `Trust Anchor 起動完了: ${TA_ENTITY_ID} (port ${PORT})`);
});
