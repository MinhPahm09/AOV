// Máy chủ nhỏ cho Support to the Top: tài khoản + like/dislike dùng chung cho mọi máy.
// Dữ liệu lưu trong Netlify Blobs (có sẵn, không cần cài đặt gì thêm).
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const USER_RE = /^[A-Za-z0-9._-]{3,24}$/;
const KEY_RE = /^[A-Za-z0-9 _-]{1,60}$/;

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });

const hashPass = (pass, salt) => crypto.scryptSync(pass, salt, 32).toString("hex");
const sameHex = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));

// Khoá bí mật để ký phiên đăng nhập: tự tạo một lần và lưu lại.
async function getSecret(meta) {
  let s = await meta.get("secret");
  if (!s) {
    await meta.set("secret", crypto.randomBytes(32).toString("hex"));
    s = await meta.get("secret");
  }
  return s;
}
const sign = (id, secret) => id + "." + crypto.createHmac("sha256", secret).update(id).digest("hex");
async function verify(header, meta) {
  const token = String(header || "").replace(/^Bearer\s+/i, "");
  const i = token.lastIndexOf(".");
  if (i < 1) return null;
  const id = token.slice(0, i);
  const expected = sign(id, await getSecret(meta));
  return token.length === expected.length && crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expected)) ? id : null;
}

export default async (req) => {
  const route = new URL(req.url).pathname.replace(/^\/api\/?/, "");
  const users = getStore({ name: "users", consistency: "strong" });
  const votes = getStore({ name: "votes", consistency: "strong" });
  const meta = getStore({ name: "meta", consistency: "strong" });

  try {
    // Lấy toàn bộ bình chọn: { "Thane-b0": { "minh": "like", ... }, ... }
    if (route === "votes" && req.method === "GET") {
      const { blobs } = await votes.list();
      const out = {};
      await Promise.all(
        blobs.map(async (b) => {
          const mine = await votes.get(b.key, { type: "json" });
          for (const [key, type] of Object.entries(mine || {})) (out[key] ??= {})[b.key] = type;
        })
      );
      return json(out);
    }

    if (req.method !== "POST") return json({ error: "Phương thức không hợp lệ." }, 405);
    const body = await req.json().catch(() => ({}));

    // Đăng ký / đăng nhập
    if (route === "register" || route === "login") {
      const name = String(body.user || "").trim();
      const pass = String(body.pass || "");
      if (!USER_RE.test(name)) return json({ error: "Tên tài khoản 3–24 ký tự: chữ không dấu, số, . _ -" }, 400);
      if (pass.length < 6) return json({ error: "Mật khẩu cần ít nhất 6 ký tự." }, 400);
      const id = name.toLowerCase();
      const rec = await users.get(id, { type: "json" });
      if (route === "register") {
        if (rec) return json({ error: "Tên tài khoản đã tồn tại." }, 409);
        const salt = crypto.randomBytes(16).toString("hex");
        await users.setJSON(id, { name, salt, hash: hashPass(pass, salt), created: Date.now() });
      } else if (!rec || !sameHex(hashPass(pass, rec.salt), rec.hash)) {
        return json({ error: "Tên tài khoản hoặc mật khẩu chưa đúng." }, 401);
      }
      return json({ user: rec ? rec.name : name, id, token: sign(id, await getSecret(meta)) });
    }

    // Bình chọn: type = "like" | "dislike" | null (bỏ bình chọn)
    if (route === "vote") {
      const id = await verify(req.headers.get("authorization"), meta);
      if (!id) return json({ error: "Phiên đăng nhập hết hạn, hãy đăng nhập lại." }, 401);
      const key = String(body.key || "");
      const type = body.type ?? null;
      if (!KEY_RE.test(key) || !["like", "dislike", null].includes(type)) return json({ error: "Dữ liệu không hợp lệ." }, 400);
      const mine = (await votes.get(id, { type: "json" })) || {};
      if (type) mine[key] = type;
      else delete mine[key];
      await votes.setJSON(id, mine);
      return json({ ok: true });
    }

    return json({ error: "Không tìm thấy." }, 404);
  } catch (e) {
    return json({ error: "Lỗi máy chủ: " + e.message }, 500);
  }
};

export const config = { path: "/api/*" };
