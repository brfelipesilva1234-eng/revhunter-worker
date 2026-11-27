
const PROJECT_ID = "gen-lang-client-09069058-2a321";
const DATABASE_ID = "revhunter";
const FIREBASE_API_KEY = "AIzaSyCDsSxAMZ3HD1wfI4Id8ONQFaYeZdO_gEY";

const ADMOB_AD_UNIT_ID = "3519786958";
const REWARD_AMOUNT = "2";
const REWARD_ITEM = "horas";
const REWARD_SECONDS = 7200;

const FIRESTORE =
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents`;

const encoder = new TextEncoder();

let cachedToken = null;
let cachedTokenExpiry = 0;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "POST, OPTIONS"
    }
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function decodeBase64(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

function decodeBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  return decodeBase64(
    normalized + "=".repeat((4 - normalized.length % 4) % 4)
  );
}

function derToRaw(der) {
  let i = 0;

  if (der[i++] !== 0x30) {
    throw new Error("Assinatura DER inválida");
  }

  const sequenceLength = der[i++];

  if (sequenceLength !== der.length - 2 || der[i++] !== 0x02) {
    throw new Error("Assinatura inválida");
  }

  const rLength = der[i++];
  const r = der.slice(i, i + rLength);
  i += rLength;

  if (der[i++] !== 0x02) {
    throw new Error("Assinatura inválida");
  }

  const sLength = der[i++];
  const s = der.slice(i, i + sLength);
  i += sLength;

  if (i !== der.length) {
    throw new Error("Assinatura inválida");
  }

  function pad(value) {
    while (value.length > 32 && value[0] === 0) {
      value = value.slice(1);
    }

    if (value.length > 32) {
      throw new Error("Assinatura inválida");
    }

    const result = new Uint8Array(32);
    result.set(value, 32 - value.length);
    return result;
  }

  const raw = new Uint8Array(64);
  raw.set(pad(r), 0);
  raw.set(pad(s), 32);

  return raw;
}

async function getGoogleKey(keyId) {
  const response = await fetch(
    "https://www.gstatic.com/admob/reward/verifier-keys.json"
  );

  if (!response.ok) {
    throw new Error("Não foi possível obter chaves do Google");
  }

  const data = await response.json();

  const key = data.keys.find(
    k => String(k.keyId) === String(keyId)
  );

  if (!key) {
    throw new Error("Chave do Google não encontrada");
  }

  return crypto.subtle.importKey(
    "spki",
    decodeBase64(key.base64),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}

async function verifyAdmobSignature(url) {
  const rawQuery = url.search.slice(1);

  const signatureMarker = "&signature=";
  const keyMarker = "&key_id=";

  const signatureIndex = rawQuery.lastIndexOf(signatureMarker);
  const keyIndex = rawQuery.lastIndexOf(keyMarker);

  if (signatureIndex < 0 || keyIndex <= signatureIndex) {
    throw new Error("Assinatura ausente ou inválida");
  }

  const signedData = rawQuery.slice(0, signatureIndex);

  const signatureText = rawQuery.slice(
    signatureIndex + signatureMarker.length,
    keyIndex
  );

  const keyId = rawQuery.slice(keyIndex + keyMarker.length);

  if (
    !signedData ||
    !signatureText ||
    !/^\d+$/.test(keyId)
  ) {
    throw new Error("Parâmetros de assinatura inválidos");
  }

  const publicKey = await getGoogleKey(keyId);
  const signature = derToRaw(decodeBase64url(signatureText));

  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    signature,
    encoder.encode(signedData)
  );

  if (!valid) {
    throw new Error("Assinatura do AdMob não confere");
  }

  return new URLSearchParams(rawQuery);
}

async function getAccessToken(env) {
  if (cachedToken && Date.now() < cachedTokenExpiry - 60000) {
    return cachedToken;
  }

  if (!env.FIREBASE_SERVICE_ACCOUNT) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT não configurado");
  }

  const account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);

  const pem = account.private_key
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    decodeBase64(pem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const now = Math.floor(Date.now() / 1000);

  const header = base64url(
    encoder.encode(JSON.stringify({
      alg: "RS256",
      typ: "JWT"
    }))
  );

  const claims = base64url(
    encoder.encode(JSON.stringify({
      iss: account.client_email,
      scope: "https://www.googleapis.com/auth/datastore",
      aud: "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600
    }))
  );

  const unsigned = `${header}.${claims}`;

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    encoder.encode(unsigned)
  );

  const assertion =
    `${unsigned}.${base64url(new Uint8Array(signature))}`;

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("Falha na autenticação com Firebase");
  }

  cachedToken = data.access_token;
  cachedTokenExpiry = Date.now() + data.expires_in * 1000;

  return cachedToken;
}

async function firestore(env, path, method = "GET", body = null) {
  const token = await getAccessToken(env);

  const endpoint = path.startsWith(":")
    ? `${FIRESTORE}${path}`
    : `${FIRESTORE}/${path}`;

  return fetch(endpoint, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: body ? JSON.stringify(body) : undefined
  });
}

async function prepareReward(request, env) {
  const authorization = request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    return json({ error: "Autenticação necessária" }, 401);
  }

  const idToken = authorization.slice(7);

  const authResponse = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_API_KEY}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ idToken })
    }
  );

  if (!authResponse.ok) {
    return json({ error: "Sessão Firebase inválida" }, 401);
  }

  const authData = await authResponse.json();
  const userId = authData.users?.[0]?.localId;

  if (!userId) {
    return json({ error: "Usuário não identificado" }, 401);
  }

  const nonce = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  const response = await firestore(
    env,
    `admob_pending?documentId=${nonce}`,
    "POST",
    {
      fields: {
        userId: { stringValue: userId },
        createdAt: { timestampValue: createdAt }
      }
    }
  );

  if (!response.ok) {
    throw new Error("Não foi possível criar recompensa pendente");
  }

  return json({ customData: nonce });
}

async function processReward(request, env) {
  const params = await verifyAdmobSignature(
    new URL(request.url)
  );

  if (
    params.get("ad_unit") !== ADMOB_AD_UNIT_ID ||
    params.get("reward_amount") !== REWARD_AMOUNT ||
    params.get("reward_item") !== REWARD_ITEM
  ) {
    return json({
      error: "Anúncio ou recompensa não autorizados"
    }, 400);
  }

  const transactionId = params.get("transaction_id");
  const nonce = params.get("custom_data");
  let timestamp = Number(params.get("timestamp"));

  if (
    !transactionId ||
    !/^[a-fA-F0-9]{16,128}$/.test(transactionId)
  ) {
    return json({ error: "Transação inválida" }, 400);
  }

  if (!nonce || !/^[a-f0-9-]{36}$/i.test(nonce)) {
    return json({
      error: "Identificador da recompensa inválido"
    }, 400);
  }

  // Compatibilidade com timestamp em microssegundos.
  if (timestamp > 1e14) {
    timestamp = Math.floor(timestamp / 1000);
  }

  if (
    !Number.isFinite(timestamp) ||
    Math.abs(Date.now() - timestamp) > 7 * 24 * 60 * 60 * 1000
  ) {
    return json({ error: "Data da recompensa inválida" }, 400);
  }

  const pendingResponse = await firestore(
    env,
    `admob_pending/${nonce}`
  );

  if (pendingResponse.status === 404) {
    return json({
      error: "Recompensa já utilizada ou inexistente"
    }, 200);
  }

  if (!pendingResponse.ok) {
    throw new Error("Falha ao consultar recompensa pendente");
  }

  const pending = await pendingResponse.json();

  const userId = pending.fields?.userId?.stringValue;

  const createdAt = Date.parse(
    pending.fields?.createdAt?.timestampValue || ""
  );

  if (
    !userId ||
    !Number.isFinite(createdAt) ||
    Date.now() - createdAt > 24 * 60 * 60 * 1000 ||
    createdAt > Date.now() + 5 * 60 * 1000
  ) {
    return json({ error: "Recompensa expirada" }, 200);
  }

  const userDocument =
    `projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents/users/${userId}`;

  const markerDocument =
    `projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents/admob_transactions/${transactionId}`;

  const pendingDocument =
    `projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents/admob_pending/${nonce}`;

  const commitResponse = await firestore(
    env,
    ":commit",
    "POST",
    {
      writes: [
        {
          transform: {
            document: userDocument,
            fieldTransforms: [
              {
                fieldPath: "remainingSeconds",
                increment: {
                  integerValue: String(REWARD_SECONDS)
                }
              },
              {
                fieldPath: "adsWatchedCount",
                increment: {
                  integerValue: "1"
                }
              },
              {
                fieldPath: "updatedAt",
                setToServerValue: "REQUEST_TIME"
              }
            ]
          },
          currentDocument: { exists: true }
        },
        {
          update: {
            name: markerDocument,
            fields: {
              userId: { stringValue: userId },
              rewardSeconds: {
                integerValue: String(REWARD_SECONDS)
              },
              transactionId: {
                stringValue: transactionId
              },
              createdAt: {
                timestampValue: new Date().toISOString()
              }
            }
          },
          currentDocument: { exists: false }
        },
        {
          delete: pendingDocument,
          currentDocument: { exists: true }
        }
      ]
    }
  );

  if (!commitResponse.ok) {
    const markerCheck = await firestore(
      env,
      `admob_transactions/${transactionId}`
    );

    if (markerCheck.ok) {
      return json({
        success: true,
        duplicate: true
      });
    }

    throw new Error("Falha ao gravar recompensa no Firestore");
  }

  return json({
    success: true,
    creditedSeconds: REWARD_SECONDS
  });
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      if (request.method === "OPTIONS") {
        return json({ success: true });
      }

      if (
        url.pathname === "/admob/prepare" &&
        request.method === "POST"
      ) {
        return await prepareReward(request, env);
      }

      if (
        url.pathname === "/admob/ssv" &&
        request.method === "GET"
      ) {
        return await processReward(request, env);
      }

      return json({ error: "Rota não encontrada" }, 404);

    } catch (error) {
      console.error("RevHunter Worker:", error.message);

      return json({
        error: "Erro interno ao processar solicitação"
      }, 500);
    }
  }
};
