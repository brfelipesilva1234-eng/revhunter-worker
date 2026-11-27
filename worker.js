
// RevHunter Worker - versão 4
// AdMob SSV + Firebase Firestore

const PROJECT_ID = "gen-lang-client-09069058-2a321";
const DATABASE_ID = "revhunter";
const FIREBASE_API_KEY = "AIzaSyCDsSxAMZ3HD1wfI4Id8ONQFaYeZdO_gEY";

const ADMOB_AD_UNIT_ID = "3519786958";

const REWARD_AMOUNT = "2";
const REWARD_ITEM = "Reward";
const REWARD_SECONDS = 7200;

const SSV_TEST_DATA = "REVHUNTER_SSV_TEST";

const FIRESTORE =
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents`;

const TOKEN_URL = "https://oauth2.googleapis.com/token";

const ADMOB_KEYS_URL =
  "https://www.gstatic.com/admob/reward/verifier-keys.json";

let cachedToken = null;
let tokenExpiration = 0;

// -----------------------------------------
// RESPOSTAS
// -----------------------------------------

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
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
      "Content-Type": "text/plain"
    }
  });
}

// -----------------------------------------
// BASE64 E JWT
// -----------------------------------------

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

  const padded =
    normalized + "=".repeat((4 - normalized.length % 4) % 4);

  const binary = atob(padded);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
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
    character => character.charCodeAt(0)
  );
}

// -----------------------------------------
// CONVERSÃO ECDSA DER PARA RAW
// -----------------------------------------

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
    throw new Error("Sequência DER inválida");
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

    const output = new Uint8Array(32);
    output.set(value, 32 - value.length);

    return output;
  }

  const raw = new Uint8Array(64);

  raw.set(normalize(r), 0);
  raw.set(normalize(s), 32);

  return raw;
}

// -----------------------------------------
// FIREBASE SERVICE ACCOUNT
// -----------------------------------------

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

// -----------------------------------------
// TOKEN GOOGLE
// -----------------------------------------

async function createGoogleAccessToken(env) {
  if (
    cachedToken &&
    Date.now() < tokenExpiration
  ) {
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

  const jwt =
    unsigned +
    "." +
    base64UrlEncodeBytes(new Uint8Array(signature));

  const result = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type:
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt
    })
  });

  const data = await result.json();

  if (!result.ok || !data.access_token) {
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

// -----------------------------------------
// FIRESTORE
// -----------------------------------------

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
  const result = await firestoreRequest(env, path);

  if (result.status === 404) {
    return null;
  }

  if (!result.ok) {
    const details = await result.text();

    throw new Error(
      "Erro ao consultar Firestore: " + details
    );
  }

  return result.json();
}

function getStringField(document, field) {
  return document?.fields?.[field]?.stringValue || "";
}

function getTimestampField(document, field) {
  return document?.fields?.[field]?.timestampValue || "";
}

// -----------------------------------------
// VALIDAR USUÁRIO FIREBASE
// -----------------------------------------

async function getFirebaseUser(idToken) {
  const result = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_API_KEY}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        idToken
      })
    }
  );

  const data = await result.json();

  if (
    !result.ok ||
    !data.users ||
    !data.users[0]
  ) {
    throw new Error(
      "Token Firebase inválido: " +
      JSON.stringify(data)
    );
  }

  return data.users[0];
}

// -----------------------------------------
// PREPARAR RECOMPENSA
// -----------------------------------------

async function prepareReward(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    return json(
      { error: "Autenticação necessária" },
      401
    );
  }

  const idToken = authorization.slice(7);

  const user = await getFirebaseUser(idToken);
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
        uid: {
          stringValue: uid
        },
        createdAt: {
          timestampValue: now.toISOString()
        },
        expiresAt: {
          timestampValue: expires.toISOString()
        }
      }
    },
    currentDocument: {
      exists: false
    }
  };

  const result = await firestoreRequest(
    env,
    ":commit",
    {
      method: "POST",
      body: JSON.stringify({
        writes: [write]
      })
    }
  );

  if (!result.ok) {
    const errorDetails = await result.text();

    console.error(
      "Firestore prepare error:",
      errorDetails
    );

    return json(
      {
        error: "Falha ao preparar recompensa",
        details: errorDetails
      },
      500
    );
  }

  return json({
    customData: nonce,
    userId: uid,
    rewardSeconds: REWARD_SECONDS
  });
}

// -----------------------------------------
// VERIFICAR ASSINATURA ADMOB
// -----------------------------------------

async function verifyAdmobSignature(url) {
  const rawQuery = url.search.startsWith("?")
    ? url.search.slice(1)
    : url.search;

  const signaturePosition =
    rawQuery.lastIndexOf("&signature=");

  const keyPosition =
    rawQuery.lastIndexOf("&key_id=");

  if (
    signaturePosition < 0 ||
    keyPosition < 0 ||
    keyPosition < signaturePosition
  ) {
    throw new Error("Parâmetros de assinatura ausentes");
  }

  const signedContent =
    rawQuery.slice(0, signaturePosition);

  const signatureText =
    url.searchParams.get("signature");

  const keyId =
    url.searchParams.get("key_id");

  if (!signatureText || !keyId) {
    throw new Error("Assinatura ou chave ausente");
  }

  const keysResponse = await fetch(ADMOB_KEYS_URL);

  if (!keysResponse.ok) {
    throw new Error("Falha ao obter chaves AdMob");
  }

  const keysData = await keysResponse.json();

  const keyData = keysData.keys?.find(
    key => String(key.keyId) === String(keyId)
  );

  if (!keyData?.base64) {
    throw new Error("Chave pública não encontrada");
  }

  const publicKeyBytes = Uint8Array.from(
    atob(keyData.base64),
    character => character.charCodeAt(0)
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

  const signatureDer =
    base64UrlDecode(signatureText);

  const signatureRaw =
    derToRaw(signatureDer);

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

// -----------------------------------------
// PROCESSAR CALLBACK ADMOB
// -----------------------------------------

async function processAdmobCallback(url, env) {
  // A assinatura precisa ser válida inclusive no teste.
  await verifyAdmobSignature(url);

  const adUnit =
    url.searchParams.get("ad_unit");

  const rewardAmount =
    url.searchParams.get("reward_amount");

  const rewardItem =
    url.searchParams.get("reward_item");

  const transactionId =
    url.searchParams.get("transaction_id");

  const customData =
    url.searchParams.get("custom_data");

  const callbackUserId =
    url.searchParams.get("user_id");

  const timestamp = Number(
    url.searchParams.get("timestamp")
  );

  // Verificar unidade de anúncio.

  if (adUnit !== ADMOB_AD_UNIT_ID) {
    throw new Error("Unidade de anúncio inválida");
  }

  // Verificar prêmio.

  if (
    rewardAmount !== REWARD_AMOUNT ||
    rewardItem !== REWARD_ITEM
  ) {
    throw new Error("Recompensa inválida");
  }

  // TESTE DO ADMOB:
  // Não consulta Firestore e não credita horas.
  // A assinatura e os dados do anúncio já foram validados.

  if (customData === SSV_TEST_DATA) {
    console.log("AdMob SSV test validated");

    return "Teste SSV validado";
  }

  // ---------------------------------------
  // A PARTIR DAQUI É RECOMPENSA REAL
  // ---------------------------------------

  if (
    !transactionId ||
    !/^[A-Za-z0-9_-]{16,256}$/.test(transactionId)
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

  // Verificar transação duplicada.

  const markerPath =
    `/admob_transactions/${transactionId}`;

  const existingMarker =
    await getDocument(env, markerPath);

  if (existingMarker) {
    return "Recompensa já processada";
  }

  // Consultar recompensa pendente.

  const pendingPath =
    `/admob_pending/${customData}`;

  const pending =
    await getDocument(env, pendingPath);

  if (!pending) {
    throw new Error("Recompensa pendente não encontrada");
  }

  const uid = getStringField(pending, "uid");

  const expiresAt =
    getTimestampField(pending, "expiresAt");

  if (!uid || !expiresAt) {
    throw new Error("Dados pendentes inválidos");
  }

  if (Date.parse(expiresAt) < Date.now()) {
    throw new Error("Recompensa expirada");
  }

  if (callbackUserId && callbackUserId !== uid) {
    throw new Error("Usuário do callback não corresponde");
  }

  const base =
    `projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents`;

  const userDocument =
    `${base}/users/${uid}`;

  const markerDocument =
    `${base}/admob_transactions/${transactionId}`;

  const pendingDocument =
    `${base}/admob_pending/${customData}`;

  // Commit atômico:
  // 1. Adiciona 7200 segundos.
  // 2. Incrementa anúncios assistidos.
  // 3. Cria marcador contra duplicidade.
  // 4. Exclui recompensa pendente.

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
          uid: {
            stringValue: uid
          },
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
      currentDocument: {
        exists: false
      }
    },
    {
      delete: pendingDocument,
      currentDocument: {
        exists: true
      }
    }
  ];

  const commit = await firestoreRequest(
    env,
    ":commit",
    {
      method: "POST",
      body: JSON.stringify({
        writes
      })
    }
  );

  if (!commit.ok) {
    const commitDetails = await commit.text();

    console.error(
      "Firestore reward commit error:",
      commitDetails
    );

    const markerAfterFailure =
      await getDocument(env, markerPath);

    if (markerAfterFailure) {
      return "Recompensa já processada";
    }

    throw new Error(
      "Falha ao registrar recompensa no Firestore: " +
      commitDetails
    );
  }

  return "Recompensa creditada";
}

// -----------------------------------------
// WORKER PRINCIPAL
// -----------------------------------------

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
      // Status do Worker.

      if (
        url.pathname === "/" &&
        request.method === "GET"
      ) {
        return json({
          status: "online",
          worker: "RevHunter",
          version: 4
        });
      }

      // Preparar recompensa.

      if (
        url.pathname === "/admob/prepare" &&
        request.method === "POST"
      ) {
        return await prepareReward(request, env);
      }

      // Callback oficial SSV do AdMob.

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
