import express from 'express';
import * as jose from 'jose';
import { keys } from './keys.ts';

const app = express();
const PORT = Number(process.env.IA_PORT ?? 3003);
const IA_ENTITY_ID = `http://localhost:${PORT}/ia`;
const TA_ENTITY_ID = 'http://localhost:3002/ta';
const OP_ENTITY_ID = 'http://localhost:3001/op';

const logIa = (step: string, message: string, detail?: unknown) => {
  const time = new Date().toISOString();
  if (detail !== undefined) {
    console.log(`[${time}] [IA] ${step} ${message}`, detail);
  } else {
    console.log(`[${time}] [IA] ${step} ${message}`);
  }
};

// [IA-EC] Intermediate Authority の Entity Configuration
// authority_hints に TA を指定し、federation_fetch_endpoint を公開
app.get('/ia/.well-known/openid-federation', async (_req, res) => {
  logIa('[IA-EC]', 'GET /ia/.well-known/openid-federation 受信 -> IA Entity Configuration を署名・返却');
  const now = Math.floor(Date.now() / 1000);
  const jwt = await new jose.SignJWT({
    iss: IA_ENTITY_ID,
    sub: IA_ENTITY_ID,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [keys.ia.jwk] },
    authority_hints: [TA_ENTITY_ID],
    metadata: {
      federation_entity: {
        federation_fetch_endpoint: `${IA_ENTITY_ID}/fetch`,
      },
    },
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.ia.jwk.kid, typ: 'entity-statement+jwt' })
    .sign(keys.ia.privateKey);

  res.type('application/entity-statement+jwt').send(jwt);
});

// [IA-FETCH] OP (sub) に対する Subordinate Statement を IA 鍵で署名して返却
app.get('/ia/fetch', async (req, res) => {
  const iss = String(req.query.iss ?? '');
  const sub = String(req.query.sub ?? '');
  logIa('[IA-FETCH]', 'GET /ia/fetch 受信', { iss, sub });

  if (iss !== IA_ENTITY_ID || sub !== OP_ENTITY_ID) {
    logIa('[IA-FETCH]', '未許可の iss または sub -> 404 返却', { iss, sub });
    res.status(404).json({ error: 'not_found' });
    return;
  }

  const now = Math.floor(Date.now() / 1000);
  const subordinateJwt = await new jose.SignJWT({
    iss: IA_ENTITY_ID,
    sub: OP_ENTITY_ID,
    iat: now,
    exp: now + 3600,
    jwks: { keys: [keys.op.jwk] },
  })
    .setProtectedHeader({ alg: 'RS256', kid: keys.ia.jwk.kid, typ: 'entity-statement+jwt' })
    .sign(keys.ia.privateKey);

  logIa('[IA-FETCH]', 'OP 向け Subordinate Statement を署名・返却完了', { sub: OP_ENTITY_ID });
  res.type('application/entity-statement+jwt').send(subordinateJwt);
});

app.listen(PORT, () => {
  logIa('[INIT]', `Intermediate Authority 起動完了: ${IA_ENTITY_ID} (port ${PORT})`);
});
