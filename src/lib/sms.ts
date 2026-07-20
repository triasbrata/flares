import type { Env } from "../env";

export interface Sms {
  send(args: { to: string; body: string }): Promise<void>;
}

/**
 * Logs instead of sending. Cloudflare has no SMS product, so unlike email
 * there is no in-platform backend — a deployment that wants real SMS has to
 * point at an external provider.
 */
const consoleSms: Sms = {
  async send({ to, body }) {
    console.log(`[sms:console] to=${to}\n${body}`);
  },
};

/**
 * Twilio's Messages REST API. Chosen because its request shape is the one most
 * other providers imitate; SMS_ACCOUNT_SID doubles as the HTTP username.
 */
function twilioSms(env: Env): Sms {
  const sid = env.SMS_ACCOUNT_SID;
  const token = env.SMS_AUTH_TOKEN;
  const from = env.SMS_FROM;
  if (!sid || !token || !from) {
    throw new Error("SMS_BACKEND=twilio requires SMS_ACCOUNT_SID, SMS_AUTH_TOKEN and SMS_FROM");
  }

  return {
    async send({ to, body }) {
      const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
        method: "POST",
        headers: {
          authorization: `Basic ${btoa(`${sid}:${token}`)}`,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ To: to, From: from, Body: body }),
      });
      if (!res.ok) {
        // The provider's body can carry the recipient's number; keep it out of
        // logs and surface only the status.
        throw new Error(`SMS provider rejected the message (status ${res.status})`);
      }
    },
  };
}

export function createSms(env: Env): Sms {
  return env.SMS_BACKEND === "twilio" ? twilioSms(env) : consoleSms;
}

export function renderSmsBody(code: string): string {
  return `Your verification code is ${code}`;
}

/**
 * Normalises to E.164-ish form: digits with a leading "+". Stored and compared
 * in this form so the same number cannot register twice under two spellings.
 */
export function normalizePhone(input: string): string {
  const trimmed = input.trim();
  const digits = trimmed.replace(/[^\d]/g, "");
  if (!digits) return "";
  return `+${digits}`;
}

export function isValidPhone(input: string): boolean {
  const normalized = normalizePhone(input);
  // E.164 allows at most 15 digits; below 7 is not a routable number.
  return /^\+\d{7,15}$/.test(normalized);
}
