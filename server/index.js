"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const https = require("https");
const express = require("express");
const bcrypt = require("bcryptjs");
const { exec } = require("child_process");

const app = express();
app.use(express.json({ limit: "48kb" }));

const dataFile = path.join(__dirname, "cuentas.json");
const tokensFile = path.join(__dirname, "reset_tokens.json");
const emailjsLocalPath = path.join(__dirname, "emailjs.local.json");

const TOKEN_TTL_MS = 60 * 60 * 1000;

function trimStr(v) {
  return String(v == null ? "" : v).trim();
}

function loadEmailJsConfig() {
  let fileCfg = {};
  try {
    const raw = fs.readFileSync(emailjsLocalPath, "utf8");
    fileCfg = JSON.parse(raw);
  } catch (err) {
    if (err.code !== "ENOENT") {
      console.error("No se pudo leer emailjs.local.json:", emailjsLocalPath, err.message);
    }
  }
  return {
    serviceId: trimStr(
      process.env.EMAILJS_SERVICE_ID || fileCfg.serviceId || fileCfg.service_id || ""
    ),
    templateId: trimStr(
      process.env.EMAILJS_TEMPLATE_ID || fileCfg.templateId || fileCfg.template_id || ""
    ),
    publicKey: trimStr(
      process.env.EMAILJS_PUBLIC_KEY || fileCfg.publicKey || fileCfg.public_key || ""
    ),
    privateKey: trimStr(
      process.env.EMAILJS_PRIVATE_KEY ||
        fileCfg.privateKey ||
        fileCfg.private_key ||
        ""
    )
  };
}

function loadUsers() {
  try {
    const raw = fs.readFileSync(dataFile, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveUsers(users) {
  fs.writeFileSync(dataFile, JSON.stringify(users, null, 2), "utf8");
}

function loadTokens() {
  try {
    const raw = fs.readFileSync(tokensFile, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveTokens(list) {
  fs.writeFileSync(tokensFile, JSON.stringify(list, null, 2), "utf8");
}

function normUser(name) {
  return String(name || "").trim().toLowerCase();
}

function normEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function sanitizeEmail(email) {
  return normEmail(email).replace(/[\u200B-\u200D\uFEFF]/g, "");
}

function isValidEmail(email) {
  if (!email || email.length > 120) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function getBaseUrl(req) {
  const envBase = process.env.PUBLIC_BASE_URL;
  if (envBase && String(envBase).trim()) {
    return String(envBase).replace(/\/$/, "");
  }
  const host = req.get("host") || "127.0.0.1:3000";
  const proto = req.headers["x-forwarded-proto"] || req.protocol || "http";
  return proto + "://" + host;
}

function sendEmailJs(templateParams) {
  const cfg = loadEmailJsConfig();
  if (!cfg.serviceId || !cfg.templateId || !cfg.publicKey) {
    return Promise.resolve({ ok: false, reason: "missing_config" });
  }

  const bodyObj = {
    service_id: cfg.serviceId,
    template_id: cfg.templateId,
    user_id: cfg.publicKey,
    template_params: templateParams
  };
  if (cfg.privateKey.length > 0) {
    bodyObj.accessToken = cfg.privateKey;
  }
  const payload = JSON.stringify(bodyObj);

  return new Promise(function (resolve) {
    const req = https.request(
      {
        hostname: "api.emailjs.com",
        path: "/api/v1.0/email/send",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload)
        }
      },
      function (res) {
        var body = "";
        res.on("data", function (c) {
          body += c;
        });
        res.on("end", function () {
          if (res.statusCode !== 200 && body) {
            console.error("EmailJS respuesta:", res.statusCode, body);
          }
          resolve({
            ok: res.statusCode === 200,
            status: res.statusCode,
            body: body
          });
        });
      }
    );
    req.on("error", function () {
      resolve({ ok: false, reason: "network" });
    });
    req.write(payload);
    req.end();
  });
}

function purgeExpiredTokens(list) {
  const now = Date.now();
  return list.filter(function (t) {
    return t.expiresAt > now;
  });
}

function takeToken(tokenHex) {
  const raw = String(tokenHex || "").trim();
  if (!raw || raw.length < 20) return null;
  let list = purgeExpiredTokens(loadTokens());
  const idx = list.findIndex(function (t) {
    return t.token === raw;
  });
  if (idx === -1) return null;
  const entry = list[idx];
  list.splice(idx, 1);
  saveTokens(list);
  if (entry.expiresAt <= Date.now()) return null;
  return entry;
}

app.post("/api/register", function (req, res) {
  const username = normUser(req.body.username);
  const password = String(req.body.password || "").trim();
  const email = normEmail(req.body.email);

  if (!username || password.length < 6) {
    return res.status(400).json({ error: "Usuario y contrasena invalidos." });
  }
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: "Correo electronico invalido." });
  }

  const users = loadUsers();
  if (users.some(function (u) { return u.username === username; })) {
    return res.status(409).json({ error: "Ese usuario ya existe." });
  }
  if (users.some(function (u) { return normEmail(u.email) === email; })) {
    return res.status(409).json({ error: "Ese correo ya esta registrado." });
  }

  const password_hash = bcrypt.hashSync(password, 10);
  users.push({
    username: username,
    email: email,
    password_hash: password_hash
  });
  try {
    saveUsers(users);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Error al guardar en la base de datos." });
  }

  return res.json({ ok: true });
});

app.post("/api/login", function (req, res) {
  const username = normUser(req.body.username);
  const password = String(req.body.password || "").trim();

  const users = loadUsers();
  const row = users.find(function (u) { return u.username === username; });

  if (!row || !bcrypt.compareSync(password, row.password_hash)) {
    return res.status(401).json({ error: "Usuario o contrasena incorrectos." });
  }

  return res.json({ ok: true, username: row.username });
});

app.post("/api/request-password-reset", async function (req, res) {
  const email = sanitizeEmail(req.body.email);
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: "Correo invalido." });
  }

  const cfg = loadEmailJsConfig();
  if (!cfg.serviceId || !cfg.templateId || !cfg.publicKey) {
    return res.status(503).json({
      error:
        "Email no configurado en el servidor. Crea server/emailjs.local.json (copia el .example) con serviceId, templateId y publicKey de EmailJS."
    });
  }

  if (!cfg.privateKey) {
    return res.status(503).json({
      error:
        "Falta la Private Key en server/emailjs.local.json (campo privateKey vacio). Sin ella EmailJS en modo strict no acepta el envio desde Node.",
      detail: "Archivo esperado en: " + path.resolve(emailjsLocalPath),
      hint:
        "Pega la Private Key del panel EmailJS (Account > API Keys), guarda el JSON y reinicia el servidor."
    });
  }

  const users = loadUsers();
  const user = users.find(function (u) {
    return u.email && normEmail(u.email) === email;
  });

  if (!user) {
    return res.json({
      ok: true,
      message:
        "Si existe una cuenta con ese correo, recibiras un enlace para restablecer la contrasena."
    });
  }

  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  let list = purgeExpiredTokens(loadTokens());
  list = list.filter(function (t) {
    return normEmail(t.email) !== email;
  });
  list.push({ token: token, email: email, expiresAt: expiresAt });
  try {
    saveTokens(list);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Error al guardar el enlace de recuperacion." });
  }

  const base = getBaseUrl(req);
  const resetUrl = base + "/restablecer.html?token=" + encodeURIComponent(token);

  var toName =
    (user.username && String(user.username).trim()) ||
    email.split("@")[0] ||
    "usuario";

  const sendResult = await sendEmailJs({
    to_email: email,
    user_email: email,
    email: email,
    to: email,
    recipient_email: email,
    email_id: email,
    userEmail: email,
    to_name: toName,
    name: toName,
    from_name: "CS 1.6 Reforged",
    reset_link: resetUrl,
    link: resetUrl,
    subject: "Restablecer contrasena - CS 1.6 Reforged",
    message:
      "Has solicitado restablecer tu contrasena. Abre este enlace en el navegador (valido 1 hora): " +
      resetUrl
  });

  if (!sendResult.ok) {
    var listAfterFail = loadTokens().filter(function (t) {
      return t.token !== token;
    });
    saveTokens(listAfterFail);
    console.error("EmailJS fallo:", sendResult.status, sendResult.body || sendResult.reason);
    var detailStr = String(sendResult.body || sendResult.reason || "");
    var hintTemplate =
      "Error 422 'recipients address': en EmailJS abre tu plantilla (" +
      (loadEmailJsConfig().templateId || "?") +
      ") y revisa el campo **To Email** (destinatario): debe ser UNA variable que nosotros rellenamos, " +
      "por ejemplo exactamente {{to_email}} o {{user_email}} o {{email}} (mismo nombre que en Contenido si usas variables). " +
      "No dejes el To vacio, ni un correo fijo mal escrito, ni {{nombre}} <{{email}}> si falta algun parametro. " +
      "En el cuerpo puedes usar {{{reset_link}}} como enlace. Prueba 'Test It' en EmailJS poniendo tu correo en las variables.";
    var hint =
      "En EmailJS > Security debe estar activada la API para no-navegador y privateKey en emailjs.local.json. " +
      hintTemplate;
    if (detailStr.toLowerCase().indexOf("recipient") !== -1 || sendResult.status === 422) {
      hint = hintTemplate;
    }
    return res.status(502).json({
      error: "No se pudo enviar el correo con EmailJS.",
      detail: detailStr || String(sendResult.status || ""),
      hint: hint
    });
  }

  return res.json({
    ok: true,
    message:
      "Si existe una cuenta con ese correo, recibiras un enlace para restablecer la contrasena."
  });
});

app.get("/api/reset-token-status", function (req, res) {
  const token = String(req.query.token || "").trim();
  if (!token) return res.json({ valid: false });
  const list = purgeExpiredTokens(loadTokens());
  const hit = list.find(function (t) {
    return t.token === token;
  });
  return res.json({ valid: Boolean(hit) });
});

app.post("/api/complete-password-reset", function (req, res) {
  const token = String(req.body.token || "").trim();
  const newPassword = String(req.body.newPassword || "").trim();
  const currentPassword = String(req.body.currentPassword || "").trim();

  if (!token || newPassword.length < 6) {
    return res.status(400).json({
      error: "Enlace invalido o nueva contrasena demasiado corta (minimo 6 caracteres)."
    });
  }

  const entry = takeToken(token);
  if (!entry) {
    return res.status(400).json({
      error: "Enlace caducado o invalido. Solicita un nuevo correo desde Olvide mi contrasena."
    });
  }

  const users = loadUsers();
  const idx = users.findIndex(function (u) {
    return u.email && normEmail(u.email) === normEmail(entry.email);
  });

  if (idx === -1) {
    return res.status(400).json({ error: "No se encontro la cuenta asociada a este enlace." });
  }

  if (currentPassword.length > 0) {
    if (!bcrypt.compareSync(currentPassword, users[idx].password_hash)) {
      return res.status(401).json({ error: "La contrasena actual no es correcta." });
    }
  }

  users[idx].password_hash = bcrypt.hashSync(newPassword, 10);
  try {
    saveUsers(users);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Error al guardar la nueva contrasena." });
  }

  return res.json({ ok: true });
});

app.get("/api/status", function (req, res) {
  res.json({ ok: true, mode: "cuentas-json" });
});

const projectRoot = path.join(__dirname, "..");
app.use(express.static(projectRoot));

const PORT = Number(process.env.PORT) || 3000;
const openUrl = "http://127.0.0.1:" + PORT;

app.listen(PORT, function () {
  console.log("Servidor: " + openUrl);
  console.log("Datos: " + dataFile);
  console.log("Tokens reset: " + tokensFile);
  try {
    const c = loadEmailJsConfig();
    if (c.serviceId && c.templateId && c.publicKey) {
      console.log("EmailJS archivo:", emailjsLocalPath);
      console.log(
        "EmailJS: claves cargadas. Private Key en peticion: " +
          (c.privateKey.length > 0 ? "si (" + c.privateKey.length + " caracteres)" : "NO — rellena privateKey o veras error strict mode")
      );
    } else {
      console.log("EmailJS: NO configurado — copia server/emailjs.local.example.json a emailjs.local.json");
    }
  } catch (e) {
    /* ignore */
  }
  if (process.env.NO_OPEN_BROWSER === "1") return;
  const cmd =
    process.platform === "win32"
      ? 'start "" "' + openUrl + '"'
      : process.platform === "darwin"
        ? "open " + JSON.stringify(openUrl)
        : "xdg-open " + JSON.stringify(openUrl);
  setTimeout(function () {
    exec(cmd, function () {
      /* ignore errors */
    });
  }, 400);
});
