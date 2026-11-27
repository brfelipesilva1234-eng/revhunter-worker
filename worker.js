
// RevHunter Worker - versão 5
// AdMob SSV + Firebase Firestore

const PROJECT_ID = "gen-lang-client-09069058-2a321";
const DATABASE_ID = "revhunter";
const FIREBASE_API_KEY = "AIzaSyCDsSxAMZ3HD1wfI4Id8ONQFaYeZdO_gEY";

const ADMOB_AD_UNIT_ID = "3519786958";
const REWARD_AMOUNT = "2";
const REWARD_ITEM = "Reward";
const REWARD_SECONDS = 7200;
const SSV_TEST_DATA = "REVHUNTER_SSV_TEST";

const FIRESTORE = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents`;
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const ADMOB_KEYS_URL = "https://www.gstatic.com/admob/reward/verifier-keys.json";

let cachedToken = null;
let tokenExpiration = 0;
let cachedAdmobKeys = null;
let admobKeysExpiration = 0;

// RESPOSTAS

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    }
  });
}

function text(data, status = 200) {
  return new Response(data, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8"
    }
  });
}

// BASE64

function base64UrlEncodeBytes(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlEncodeString(value) {
  return base64UrlEncodeBytes(
    new TextEncoder().encode(value)
  );
}

function base64UrlDecode(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized +
    "=".repeat((4 - normalized.length % 4) % 4);

  const binary = atob(padded);

  return Uint8Array.from(
    binary,
    c => c.charCodeAt(0)
  );
}

function pemToBytes(pem) {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(clean);

  return Uint8Array.from(
    binary,
    c => c.charCodeAt(0)
  );
}

// ECDSA DER PARA RAW

function derToRaw(der) {
  let offset = 0;

  function readLength() {
    let length = der[offset++];

    if (length < 128) return length;

    const count = length & 0x7f;

    if (count === 0 || count > 2) {
      throw new Error("Comprimento DER inválido");
    }

    length = 0;

    for (let i = 0; i < count; i++) {
      length = (length << 8) | der[offset++];
    }

    return length;
  }

  if (der[offset++] !== 0x30) {
    throw new Error("Assinatura DER inválida");
  }

  const sequenceLength = readLength();
  const sequenceEnd = offset + sequenceLength;

  if (der[offset++] !== 0x02) {
    throw new Error("Componente R inválido");
  }

  const rLength = readLength();
  const r = der.slice(offset, offset + rLength);
  offset += rLength;

  if (der[offset++] !== 0x02) {
    throw new Error("Componente S inválido");
  }

  const sLength = readLength();
  const s = der.slice(offset, offset + sLength);
  offset += sLength;

  if (offset !== sequenceEnd) {
    throw new Error("Assinatura DER incompleta");
  }

  function normalize(value) {
    while (value.length > 32 && value[0] === 0) {
      value = value.slice(1);
    }

    if (value.length > 32) {
      throw new Error("Componente ECDSA muito grande");
    }

    const out = new Uint8Array(32);
    out.set(value, 32 - value.length);
    return out;
  }

  const raw = new Uint8Array(64);
  raw.set(normalize(r), 0);
  raw.set(normalize(s), 32);

  return raw;
}

// FIREBASE SERVICE ACCOUNT

function getServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT) {
    throw new Error(
      "Secret FIREBASE_SERVICE_ACCOUNT não configurado"
    );
  }

  let account;

  try {
    account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  } catch {
    throw new Error("JSON da conta de serviço inválido");
  }

  if (!account.client_email || !account.private_key) {
    throw new Error("Conta de serviço incompleta");
  }

  return account;
}

// TOKEN GOOGLE

async function createGoogleAccessToken(env) {
  if (cachedToken && Date.now() < tokenExpiration) {
    return cachedToken;
  }

  const account = getServiceAccount(env);
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsigned =
    base64UrlEncodeString(JSON.stringify(header)) +
    "." +
    base64UrlEncodeString(JSON.stringify(payload));

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(account.private_key),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsigned)
  );

  const assertion =
    unsigned + "." +
    base64UrlEncodeBytes(new Uint8Array(signature));

  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type:
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error(
      "Falha na autenticação Google: " +
      JSON.stringify(data)
    );
  }

  cachedToken = data.access_token;
  tokenExpiration =
    Date.now() + (data.expires_in - 60) * 1000;

  return cachedToken;
}

// FIRESTORE

async function firestoreRequest(env, path, options = {}) {
  const token = await createGoogleAccessToken(env);

  return fetch(FIRESTORE + path, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });
}

async function getDocument(env, path) {
  const response = await firestoreRequest(env, path);

  if (response.status === 404) return null;

  if (!response.ok) {
    throw new Error(
      "Erro ao consultar Firestore: " +
      await response.text()
    );
  }

  return response.json();
}

function getStringField(document, field) {
  return document?.fields?.[field]?.stringValue || "";
}

function getTimestampField(document, field) {
  return document?.fields?.[field]?.timestampValue || "";
}

// VALIDAR USUÁRIO FIREBASE

async function getFirebaseUser(idToken) {
  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_API_KEY}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.users?.[0]) {
    throw new Error(
      "Token Firebase inválido: " +
      JSON.stringify(data)
    );
  }

  return data.users[0];
}

// PREPARAR RECOMPENSA

async function prepareReward(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    return json(
      { error: "Autenticação necessária" },
      401
    );
  }

  const user = await getFirebaseUser(
    authorization.slice(7)
  );

  const uid = user.localId;

  if (!uid || !/^[a-zA-Z0-9_-]+$/.test(uid)) {
    return json({ error: "UID inválido" }, 400);
  }

  const nonce = crypto.randomUUID();
  const now = new Date();

  const expires = new Date(
    now.getTime() + 60 * 60 * 1000
  );

  const documentName =
    `projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents/admob_pending/${nonce}`;

  const write = {
    update: {
      name: documentName,
      fields: {
        uid: { stringValue: uid },
        createdAt: {
          timestampValue: now.toISOString()
        },
        expiresAt: {
          timestampValue: expires.toISOString()
        }
      }
    },
    currentDocument: { exists: false }
  };

  const response = await firestoreRequest(
    env,
    ":commit",
    {
      method: "POST",
      body: JSON.stringify({
        writes: [write]
      })
    }
  );

  if (!response.ok) {
    const details = await response.text();

    console.error(
      "Firestore prepare error:",
      details
    );

    return json({
      error: "Falha ao preparar recompensa",
      details
    }, 500);
  }

  return json({
    customData: nonce,
    userId: uid,
    rewardSeconds: REWARD_SECONDS
  });
}

// CHAVES PÚBLICAS ADMOB

async function getAdmobPublicKey(keyId) {
  if (
    !cachedAdmobKeys ||
    Date.now() >= admobKeysExpiration
  ) {
    const response = await fetch(ADMOB_KEYS_URL);

    if (!response.ok) {
      throw new Error(
        "Falha ao obter chaves públicas do AdMob"
      );
    }

    const data = await response.json();

    cachedAdmobKeys = data.keys || [];
    admobKeysExpiration =
      Date.now() + 23 * 60 * 60 * 1000;
  }

  const key = cachedAdmobKeys.find(
    item => String(item.keyId) === String(keyId)
  );

  if (!key?.base64) {
    throw new Error("Chave pública AdMob não encontrada");
  }

  return key.base64;
}

// VERIFICAR ASSINATURA ADMOB

async function verifyAdmobSignature(url) {
  const rawQuery = url.search.startsWith("?")
    ? url.search.slice(1)
    : url.search;

  const signatureMarker = "&signature=";
  const signaturePosition =
    rawQuery.lastIndexOf(signatureMarker);

  if (signaturePosition < 0) {
    throw new Error("Parâmetro signature ausente");
  }

  const keyMarker = "&key_id=";
  const keyPosition = rawQuery.lastIndexOf(keyMarker);

  if (keyPosition <= signaturePosition) {
    throw new Error(
      "Parâmetro key_id ausente ou fora de ordem"
    );
  }

  if (
    rawQuery.indexOf("&signature=") !== signaturePosition ||
    rawQuery.indexOf("&key_id=") !== keyPosition
  ) {
    throw new Error(
      "Parâmetros de assinatura duplicados"
    );
  }

  const signedContent =
    rawQuery.slice(0, signaturePosition);

  const signatureText =
    rawQuery.slice(
      signaturePosition + signatureMarker.length,
      keyPosition
    );

  const keyIdText =
    rawQuery.slice(keyPosition + keyMarker.length);

  if (
    !signatureText ||
    !keyIdText ||
    keyIdText.includes("&")
  ) {
    throw new Error("Assinatura ou key_id inválido");
  }

  const publicKeyBase64 =
    await getAdmobPublicKey(
      decodeURIComponent(keyIdText)
    );

  const publicKeyBytes = Uint8Array.from(
    atob(publicKeyBase64),
    c => c.charCodeAt(0)
  );

  const publicKey = await crypto.subtle.importKey(
    "spki",
    publicKeyBytes,
    {
      name: "ECDSA",
      namedCurve: "P-256"
    },
    false,
    ["verify"]
  );

  const signatureRaw =
    derToRaw(base64UrlDecode(signatureText));

  const valid = await crypto.subtle.verify(
    {
      name: "ECDSA",
      hash: "SHA-256"
    },
    publicKey,
    signatureRaw,
    new TextEncoder().encode(signedContent)
  );

  if (!valid) {
    throw new Error("Assinatura AdMob inválida");
  }

  return true;
}

// PROCESSAR CALLBACK ADMOB

async function processAdmobCallback(url, env) {
  // A assinatura sempre precisa ser válida.
  await verifyAdmobSignature(url);

  const customData =
    url.searchParams.get("custom_data") || "";

  // TESTE DO ADMOB:
  // Não credita horas nem acessa o Firestore.
  if (customData === SSV_TEST_DATA) {
    console.log("AdMob SSV test validated");
    return "Teste SSV validado";
  }

  const adUnit = url.searchParams.get("ad_unit");
  const rewardAmount =
    url.searchParams.get("reward_amount");
  const rewardItem =
    url.searchParams.get("reward_item");
  const transactionId =
    url.searchParams.get("transaction_id");
  const callbackUserId =
    url.searchParams.get("user_id");
  const timestamp = Number(
    url.searchParams.get("timestamp")
  );

  if (adUnit !== ADMOB_AD_UNIT_ID) {
    throw new Error("Unidade de anúncio inválida");
  }

  if (
    rewardAmount !== REWARD_AMOUNT ||
    rewardItem !== REWARD_ITEM
  ) {
    throw new Error("Recompensa inválida");
  }

  if (
    !transactionId ||
    !/^[A-Fa-f0-9]{16,128}$/.test(transactionId)
  ) {
    throw new Error("ID de transação inválido");
  }

  if (
    !customData ||
    !/^[a-fA-F0-9-]{36}$/.test(customData)
  ) {
    throw new Error("Código de recompensa inválido");
  }

  if (!Number.isFinite(timestamp) || timestamp <= 0) {
    throw new Error("Horário inválido");
  }

  const eventTime = timestamp > 1e14
    ? timestamp / 1000
    : timestamp > 1e11
      ? timestamp
      : timestamp * 1000;

  if (eventTime > Date.now() + 5 * 60 * 1000) {
    throw new Error("Horário futuro inválido");
  }

  const markerPath =
    `/admob_transactions/${transactionId}`;

  if (await getDocument(env, markerPath)) {
    return "Recompensa já processada";
  }

  const pending = await getDocument(
    env,
    `/admob_pending/${customData}`
  );

  if (!pending) {
    throw new Error("Recompensa pendente não encontrada");
  }

  const uid = getStringField(pending, "uid");
  const expiresAt = getTimestampField(
    pending,
    "expiresAt"
  );

  if (!uid || !expiresAt) {
    throw new Error("Dados pendentes inválidos");
  }

  if (Date.parse(expiresAt) < Date.now()) {
    throw new Error("Recompensa expirada");
  }

  if (callbackUserId && callbackUserId !== uid) {
    throw new Error(
      "Usuário do callback não corresponde"
    );
  }

  const base =
    `projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents`;

  const userDocument = `${base}/users/${uid}`;
  const markerDocument =
    `${base}/admob_transactions/${transactionId}`;
  const pendingDocument =
    `${base}/admob_pending/${customData}`;

  const writes = [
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
      }
    },
    {
      update: {
        name: markerDocument,
        fields: {
          uid: { stringValue: uid },
          transactionId: {
            stringValue: transactionId
          },
          customData: {
            stringValue: customData
          },
          rewardSeconds: {
            integerValue: String(REWARD_SECONDS)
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
  ];

  const commit = await firestoreRequest(
    env,
    ":commit",
    {
      method: "POST",
      body: JSON.stringify({ writes })
    }
  );

  if (!commit.ok) {
    const details = await commit.text();

    console.error(
      "Firestore reward commit error:",
      details
    );

    const markerAfterFailure =
      await getDocument(env, markerPath);

    if (markerAfterFailure) {
      return "Recompensa já processada";
    }

    throw new Error(
      "Falha ao registrar recompensa no Firestore: " +
      details
    );
  }

  return "Recompensa creditada";
}

// WORKER PRINCIPAL

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers":
            "Authorization, Content-Type",
          "Access-Control-Allow-Methods":
            "GET, POST, OPTIONS"
        }
      });
    }

    const url = new URL(request.url);

    try {
      if (
        url.pathname === "/" &&
        request.method === "GET"
      ) {
        return json({
          status: "online",
          worker: "RevHunter",
          version: 5
        });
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
        const result =
          await processAdmobCallback(url, env);

        return text(result, 200);
      }

      return json(
        { error: "Rota não encontrada" },
        404
      );

    } catch (error) {
      console.error(
        "RevHunter Worker:",
        error.message,
        error.stack
      );

      return json(
        {
          error: error.message || "Erro interno"
        },
        400
      );
    }
  }
};
