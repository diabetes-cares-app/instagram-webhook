const express = require("express");
const crypto = require("node:crypto");

const app = express();

const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN;
const APP_SECRET = process.env.META_APP_SECRET;

// Keep the raw request body for Meta signature validation.
app.use(
  "/webhooks/instagram",
  express.raw({ type: "application/json" })
);

app.get("/webhooks/instagram", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && token === VERIFY_TOKEN) {
    return res.status(200).send(challenge);
  }

  return res.sendStatus(403);
});

app.post("/webhooks/instagram", (req, res) => {
  const signature = req.get("x-hub-signature-256");

  if (!signature || !isValidSignature(req.body, signature)) {
    return res.sendStatus(403);
  }

  let payload;
  try {
    payload = JSON.parse(req.body.toString("utf8"));
  } catch {
    return res.sendStatus(400);
  }

  // Acknowledge quickly; queue/process events asynchronously in production.
  console.log("Instagram webhook:", JSON.stringify(payload));
  return res.sendStatus(200);
});

function isValidSignature(rawBody, signatureHeader) {
  if (!APP_SECRET || !signatureHeader.startsWith("sha256=")) return false;

  const received = Buffer.from(signatureHeader.slice("sha256=".length), "hex");
  const expected = crypto
    .createHmac("sha256", APP_SECRET)
    .update(rawBody)
    .digest();

  return received.length === expected.length &&
    crypto.timingSafeEqual(received, expected);
}

app.listen(process.env.PORT || 3000, () => {
  console.log("Webhook server listening");
});
