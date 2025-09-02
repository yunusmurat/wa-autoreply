import express from "express";
import axios from "axios";
import crypto from "crypto";

const app = express();

// Webhook imza doğrulaması için RAW body sakla
app.use(express.json({
  verify: (req, res, buf) => { req.rawBody = buf }
}));

const VERIFY_TOKEN    = process.env.VERIFY_TOKEN;      // kendin seçtiğin doğrulama kelimesi
const WHATSAPP_TOKEN  = process.env.WHATSAPP_TOKEN;    // System User token (kalıcı)
const PHONE_NUMBER_ID = process.env.PHONE_NUMBER_ID;   // WhatsApp Phone Number ID
const META_APP_SECRET = process.env.META_APP_SECRET;   // App Dashboard → Settings → Basic → App Secret

// X-Hub-Signature-256 doğrulaması (Meta Webhooks güvenliği)
function isValidSignature(req) {
  const header = req.get("x-hub-signature-256") || "";
  const provided = header.split("sha256=")[1] || "";
  const expected = crypto
    .createHmac("sha256", META_APP_SECRET)
    .update(req.rawBody)
    .digest("hex");
  return provided && expected && crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected));
}

// GET /webhook — Meta doğrulama (hub.challenge)
app.get("/webhook", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];
  if (mode === "subscribe" && token === VERIFY_TOKEN) return res.status(200).send(challenge);
  return res.sendStatus(403);
});

// POST /webhook — Gelen mesajı yakala ve otomatik cevapla
app.post("/webhook", async (req, res) => {
  try {
    if (!isValidSignature(req)) return res.sendStatus(403);

    const change = req.body?.entry?.[0]?.changes?.[0];
    const msg = change?.value?.messages?.[0];
    const from = msg?.from;
    const text = msg?.text?.body;

    if (from && text) {
      const reply = "Merhaba 👋 Mesajınızı aldık; en kısa sürede dönüş yapacağız.";
      await axios.post(
        `https://graph.facebook.com/v21.0/${PHONE_NUMBER_ID}/messages`,
        {
          messaging_product: "whatsapp",
          to: from,
          type: "text",
          text: { body: reply }
        },
        { headers: { Authorization: `Bearer ${WHATSAPP_TOKEN}` } }
      );
    }
    return res.sendStatus(200); // WhatsApp yeniden denemesin
  } catch (e) {
    console.error(e);
    return res.sendStatus(200);
  }
});

app.listen(process.env.PORT || 3000, () => {
  console.log("Webhook listening on", process.env.PORT || 3000);
});
